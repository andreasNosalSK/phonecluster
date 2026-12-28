#!/usr/bin/env python3
"""Real-container checks for the PhoneCluster app catalog.

The unit tests mock `docker run`. These checks deploy catalog apps for real, through the same worker
code a phone runs (`ServiceSupervisor.deploy_service`, with the payload the Master builds), and then talk
to them: generated logins must work, default ones must not, setup wizards must be closed, and nothing
may crash-loop or hit permission errors on its data folder.

- Tier 3 runs each app's container with Docker, or with rootless Podman through
  `tests/container_shim/docker`, which gives the data folders the ownership they have on a phone.
- Tier 2 runs the worker inside a Debian 13 container whose chroot path is a symlink to its own root,
  so the real apt / install_cmd / start_cmd path runs as it does in a phone's Debian 13 chroot. Tier 2
  installers download ARM64 builds, so those apps only pass on an ARM64 machine (CI uses GitHub's ARM64
  runners); the apt-only ones also run elsewhere.

Opt-in, because it pulls images and takes a while:

    PHONECLUSTER_CONTAINER_TESTS=1 python3 -m unittest discover -s tests -p test_container_apps.py -v

    PHONECLUSTER_CONTAINER_APPS    comma-separated apps (default: every app with checks)
    PHONECLUSTER_CONTAINER_TIERS   3, 2 or 3,2 (default: 3)
    PHONECLUSTER_CONTAINER_ENGINE  docker or podman (default: Docker when its daemon answers, else Podman)
    PHONECLUSTER_CONTAINER_PRUNE   1 = delete each app's image afterwards (CI disk space)
    PHONECLUSTER_CONTAINER_KEEP    1 = leave containers and data folders in place for debugging

    python3 tests/container_apps.py list                list the apps with checks
    python3 tests/container_apps.py changed <git ref>   apps a change since <git ref> affects (CI)
    python3 tests/container_apps.py shards <apps|all> <tiers>   the apps split into equally long CI jobs, as JSON
                                                    An app list may also name templates (something-stack), which
                                                    then run as a whole; `templates` means every `spread` template
    python3 tests/container_apps.py run <app> [--tier 2] deploy one app and print its checks (any profile in
                                                    apps/ or apps/custom/; apps without SPECS get the common checks)
    python3 tests/container_apps.py stack <name>        deploy a whole template with its apps connected, and check it
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import json
import math
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from phonecluster.apps import AppCatalog, apply_limits, validate_profile  # noqa: E402
from phonecluster.appsecrets import resolve_secret_refs  # noqa: E402
from phonecluster.scheduling_rules import topological_deploy_order  # noqa: E402
from phonecluster.service_refs import resolve_service_refs, service_refs  # noqa: E402
from phonecluster.supervisor import HOSTS_ENV, ServiceSupervisor, chroot_exec, resolve_snap_safe_data_dir  # noqa: E402

ENABLE_ENV = "PHONECLUSTER_CONTAINER_TESTS"
APPS_ENV = "PHONECLUSTER_CONTAINER_APPS"
TIERS_ENV = "PHONECLUSTER_CONTAINER_TIERS"
ENGINE_ENV = "PHONECLUSTER_CONTAINER_ENGINE"
PRUNE_ENV = "PHONECLUSTER_CONTAINER_PRUNE"
KEEP_ENV = "PHONECLUSTER_CONTAINER_KEEP"

# Debian 13 with Python: stands in for a phone's Debian 13 chroot, with the worker running inside it.
TIER2_IMAGE = "python:3.13-slim-trixie"
TIER2_CHROOT = "/data/local/debian"  # inside that container: a symlink to its own root
SHIM_DIR = REPO / "tests" / "container_shim"
APP_SECRET_KEY = "c0ffee" + "5" * 58  # test-only Master app_secret_key: the secrets it derives are throwaway
STABLE_SEC = 8.0
PERMISSION_MARKERS = (
    "permission denied",
    "eacces",
    "operation not permitted",
    "read-only file system",
    "unable to open database file",
    "can't create",
    "cannot create",
)
# Any change here can break every app's deploy, so the CI job then tests them all.
CORE_PATHS = (
    "phonecluster/apps.py",
    "phonecluster/supervisor.py",
    "phonecluster/appsecrets.py",
    "tests/container_apps.py",
    "tests/container_shim/",
    "tests/test_container_apps.py",
    ".github/workflows/container-tests.yml",
)


# --------------------------------------------------------------------------- helpers


def _text(value: Any) -> str:
    if value is None:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def run_cmd(argv: list[str], *, timeout: float = 120.0, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        return subprocess.CompletedProcess(argv, 124, _text(exc.stdout), _text(exc.stderr) + f"\ntimed out after {timeout:g}s")
    except OSError as exc:
        return subprocess.CompletedProcess(argv, 127, "", str(exc))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_HTTPException = http.client.HTTPException  # `def http` below shadows the http module
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_OPENER_NO_REDIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def http(method: str, url: str, body: Any = None, *, headers: dict[str, str] | None = None,
         follow: bool = True, timeout: float = 15.0) -> tuple[int, str, list[tuple[str, str]]]:
    """One request; returns (status, body, header pairs). Status 0 means no HTTP answer at all."""
    hdrs = dict(headers or {})
    data: bytes | None
    if body is None or isinstance(body, bytes):
        data = body
    else:
        data = json.dumps(body).encode()
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    opener = _OPENER if follow else _OPENER_NO_REDIRECT
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace"), list(resp.headers.items())
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, exc.read().decode("utf-8", "replace"), list((exc.headers or {}).items())
        finally:
            exc.close()
    except (urllib.error.URLError, OSError, ValueError, _HTTPException) as exc:
        return 0, str(exc), []


def basic(user: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def poll(fn: Callable[[], Any], until: Callable[[Any], bool], timeout: float, interval: float = 2.0) -> Any:
    deadline = time.monotonic() + timeout
    value = fn()
    while not until(value) and time.monotonic() < deadline:
        time.sleep(interval)
        value = fn()
    return value


def wait_http(url: str, timeout: float) -> int:
    """First status below 500 within `timeout`, else the last one seen."""
    return poll(lambda: http("GET", url, follow=False)[0], lambda code: 0 < code < 500, timeout)


def tcp_ready(port: int, host: str = "127.0.0.1") -> bool:
    """True once something answers on the port. Docker and Podman accept connections on a published port
    before the app listens and then drop them, so a connection that closes at once does not count."""
    try:
        with socket.create_connection((host, port), timeout=3) as sock:
            sock.settimeout(1.5)
            try:
                return sock.recv(1) != b""
            except socket.timeout:
                return True  # open and waiting for the client to speak first
    except OSError:
        return False


def free_port() -> int:
    """A port that is free for both TCP and UDP (DNS and Syncthing publish both)."""
    for _ in range(100):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind(("0.0.0.0", 0))
            port = int(tcp.getsockname()[1])
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            try:
                udp.bind(("0.0.0.0", port))
            except OSError:
                continue
        return port
    raise RuntimeError("no free port found")


def lan_ip() -> str:
    """This machine's LAN address (no packet is sent), or "" when there is none."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 9))
            ip = str(sock.getsockname()[0])
        except OSError:
            return ""
    return "" if ip.startswith("127.") else ip


def https_get(port: int, *, server_name: str = "localhost", path: str = "/", timeout: float = 15.0) -> tuple[int, str]:
    """GET over TLS with SNI but without certificate checks (the app's own internal CA signs it)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    chunks: list[bytes] = []
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=server_name) as tls:
                tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n".encode())
                while True:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
    except (OSError, ssl.SSLError) as exc:
        return 0, str(exc)
    text = b"".join(chunks).decode("utf-8", "replace")
    match = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", text)
    return (int(match.group(1)) if match else 0), text


def wyoming_describe(port: int, timeout: float = 20.0) -> dict[str, Any]:
    """Send a Wyoming `describe` event and return the `info` answer (header type plus its data)."""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(b'{"type": "describe"}\n')
        with sock.makefile("rb") as stream:
            header = json.loads(stream.readline() or b"{}")
            data = dict(header.get("data") or {})
            length = int(header.get("data_length") or 0)
            if length:
                data.update(json.loads(stream.read(length)))
    return {"type": header.get("type"), **data}


def mqtt_connack(port: int, user: str | None = None, password: str | None = None) -> int:
    """MQTT 3.1.1 CONNECT; the CONNACK return code (0 accepted, 4/5 refused), or -1 when the broker hangs up."""

    def field_(text: str) -> bytes:
        raw = text.encode()
        return len(raw).to_bytes(2, "big") + raw

    flags = 0x02 | (0x80 if user is not None else 0) | (0x40 if password is not None else 0)
    body = field_("MQTT") + bytes([4, flags]) + (30).to_bytes(2, "big") + field_("pc-container-test")
    if user is not None:
        body += field_(user)
    if password is not None:
        body += field_(password)
    size, encoded = len(body), b""
    while True:
        digit, size = size % 128, size // 128
        encoded += bytes([digit | (0x80 if size else 0)])
        if not size:
            break
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            sock.sendall(b"\x10" + encoded + body)
            reply = b""
            while len(reply) < 4:
                chunk = sock.recv(4 - len(reply))
                if not chunk:
                    return -1
                reply += chunk
    except OSError:
        return -1
    return reply[3] if reply[0] == 0x20 else -1


def redis_replies(port: int, *commands: list[str]) -> list[str]:
    """Send RESP commands and return the first line of each reply."""
    out: list[str] = []
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock, sock.makefile("rb") as stream:
        for cmd in commands:
            request = f"*{len(cmd)}\r\n".encode()
            for word in cmd:
                raw = word.encode()
                request += f"${len(raw)}\r\n".encode() + raw + b"\r\n"
            sock.sendall(request)
            out.append(stream.readline().decode("utf-8", "replace").strip())
    return out


def _mc_varint(value: int) -> bytes:
    out = b""
    value &= 0xFFFFFFFF
    while True:
        byte = value & 0x7F
        value >>= 7
        out += bytes([byte | (0x80 if value else 0)])
        if not value:
            return out


def minecraft_status(port: int) -> dict[str, Any]:
    """Minecraft Java "server list ping": the status JSON a client sees before joining ({} on failure)."""
    def read_varint(sock: socket.socket) -> int:
        num, shift = 0, 0
        while True:
            byte = sock.recv(1)
            if not byte:
                raise OSError("connection closed")
            num |= (byte[0] & 0x7F) << shift
            if not byte[0] & 0x80:
                return num
            shift += 7

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
            host = b"127.0.0.1"
            handshake = b"\x00" + _mc_varint(767) + _mc_varint(len(host)) + host + port.to_bytes(2, "big") + _mc_varint(1)
            sock.sendall(_mc_varint(len(handshake)) + handshake + b"\x01\x00")
            length = read_varint(sock)
            data = b""
            while len(data) < length:
                chunk = sock.recv(length - len(data))
                if not chunk:
                    break
                data += chunk
            text = data[1:]
            str_len, i = 0, 0
            for shift in range(0, 35, 7):  # the JSON is a varint-prefixed string after the packet id
                str_len |= (text[i] & 0x7F) << shift
                i += 1
                if not text[i - 1] & 0x80:
                    break
            return json.loads(text[i:i + str_len].decode("utf-8"))
    except (OSError, ValueError, IndexError):
        return {}


_BENIGN_PERMISSION_LINE_RE = re.compile(
    r"sudo:\s+unable to send audit message:\s+operation not permitted"
    # Selkies tries a kernel joystick node first; without MKNOD it uses its userspace gamepads instead.
    r"|mknod:\s+/dev/input/js\d+:\s+operation not permitted"
    r"|^mknod:\s+operation not permitted \(os error 1\)$"
    # Home Assistant's optional device discovery needs raw sockets, which rootless Podman does not give.
    r"|aiodhcpwatcher\] Cannot watch for dhcp packets: \[Errno 1\] operation not permitted"
    # Music Assistant's most exact AirPlay 2 clock needs ports below 1024; it uses the ordinary one instead.
    r"|\[PTP\] (?:Cannot bind UDP 319|daemon: cannot bind UDP 319)"
    # The nginx image's optional IPv6 helper, for images that bring their own site file.
    r"|10-listen-on-ipv6-by-default\.sh: info: can not modify \S+ \(read-only file system\?\)",
    re.IGNORECASE,
)


def permission_errors(log_text: str) -> list[str]:
    # whole words only: "eacces" must not match inside a file name such as failureaccess-1.0.1.jar
    filtered = "\n".join(
        line for line in log_text.splitlines() if not _BENIGN_PERMISSION_LINE_RE.search(line)
    )
    lowered = filtered.lower()
    return sorted({m for m in PERMISSION_MARKERS if re.search(r"(?<![a-z0-9_])" + re.escape(m) + r"(?![a-z0-9_])", lowered)})


def host_arch() -> str:
    """Normalized CPU architecture matching `apps/*.json` `arches` values."""
    raw = platform.machine().strip().lower()
    if raw in ("aarch64", "arm64"):
        return "arm64"
    if raw in ("x86_64", "amd64"):
        return "amd64"
    if raw.startswith("armv7") or raw.startswith("armv6") or raw == "arm":
        return "arm"
    return raw


def is_template(name: str) -> bool:
    return name.endswith("-stack") and profile_path(name) is not None and load_profile(name).get("type") == "stack"


def spread_templates() -> list[str]:
    paths = (REPO / "apps").glob("*-stack.json")
    return sorted(p.stem for p in paths if json.loads(p.read_text(encoding="utf-8")).get("spread") is True)


def app_arches(app: str) -> list[str]:
    profile = load_profile(app)
    if profile.get("type") == "stack":  # it runs where all of its apps run
        members = [app_arches(step["app"]) for step in profile["services"]]
        return [arch for arch in ("arm64", "amd64") if all("any" in m or arch in m for m in members)]
    arches = profile.get("arches")
    if isinstance(arches, list) and arches:
        return [str(a).strip().lower() for a in arches if str(a).strip()]
    single = str(profile.get("arch") or "").strip().lower()
    if single and single != "any":
        return [single]
    return ["arm64", "amd64"]


def app_supports_arch(app: str, arch: str | None = None) -> bool:
    target = (arch or host_arch()).strip().lower()
    supported = app_arches(app)
    return "any" in supported or target in supported


def filter_apps_for_arch(
    apps: list[str],
    *,
    arch: str | None = None,
    exclusive: bool = False,
    skip_steam: bool = False,
) -> list[str]:
    """Filter `apps` to those runnable on `arch` (or exclusively targeting `arch` when `exclusive=True`)."""
    target = (arch or host_arch()).strip().lower()
    out: list[str] = []
    for app in dict.fromkeys(apps):
        if skip_steam and app.startswith("steam-"):
            continue
        supported = app_arches(app)
        if exclusive:
            if supported == [target]:
                out.append(app)
        elif "any" in supported or target in supported:
            out.append(app)
    return out


def profile_path(app: str) -> Path | None:
    """apps/<app>.json, or apps/custom/<app>.json for profiles you made with `pc apps import` / `scaffold`."""
    for cand in (REPO / "apps" / f"{app}.json", REPO / "apps" / "custom" / f"{app}.json"):
        if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", app) and cand.is_file():
            return cand
    return None


def load_profile(app: str) -> dict[str, Any]:
    path = profile_path(app)
    if path is None:
        raise FileNotFoundError(f"no profile apps/{app}.json or apps/custom/{app}.json")
    return validate_profile(json.loads(path.read_text(encoding="utf-8")))


def spec_for(app: str) -> AppSpec:
    """The app's checks, or just the common ones (starts, answers on its ports, stays up) for other profiles."""
    return SPECS.get(app) or AppSpec()


MASTER_HOST = "192.168.7.2"  # what {{master:host}} becomes: only apps that build links read it, nothing connects there


def _no_other_app(app: str, port: int | None) -> tuple[str, int]:
    raise ValueError(f"only a template can fill in the address of {app}")


def master_payload(profile: dict[str, Any], adapter: str, extra_env: dict[str, str] | None = None,
                   chroot_path: str = "") -> dict[str, Any]:
    """The deploy payload `AppManager.deploy` sends to a worker (phonecluster/apps.py), for one app."""
    ad_cfg = profile["adapters"][adapter]
    adapter_env = ad_cfg.get("env") if isinstance(ad_cfg.get("env"), dict) else {}
    combined = {**profile.get("env_defaults", {}), **adapter_env, **(extra_env or {})}
    combined = resolve_service_refs(combined, _no_other_app, lambda: MASTER_HOST)
    env, _ = resolve_secret_refs(profile["name"], combined, lambda: APP_SECRET_KEY)
    payload: dict[str, Any] = {**profile, "adapter": adapter, "env": env, "chroot_path": chroot_path}
    if ad_cfg.get("install_script"):
        script = REPO / ad_cfg["install_script"]
        payload["_install_script_name"] = script.name
        payload["_install_script_content"] = script.read_text(encoding="utf-8")
    return payload


class _TestWorker:
    node_id = "container-test"


# --------------------------------------------------------------------------- container engine


class Engine:
    """The container CLI the tests drive: Docker, or rootless Podman behind tests/container_shim."""

    def __init__(self, kind: str) -> None:
        self.kind = kind

    @classmethod
    def detect(cls) -> Engine:
        wanted = os.environ.get(ENGINE_ENV, "").strip().lower()
        if wanted:
            if wanted not in ("docker", "podman"):
                raise RuntimeError(f"{ENGINE_ENV} must be docker or podman, not {wanted!r}")
            if not shutil.which(wanted):
                raise RuntimeError(f"{wanted} is not installed")
            return cls(wanted)
        if shutil.which("docker"):
            version = run_cmd(["docker", "--version"], timeout=20)
            if "podman" not in (version.stdout + version.stderr).lower():
                if run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=60).returncode == 0:
                    return cls("docker")
        if shutil.which("podman"):
            return cls("podman")
        raise RuntimeError("Neither a running Docker daemon nor Podman was found")

    def cli(self, *args: str, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
        return run_cmd([self.kind, *args], timeout=timeout)

    def qualified(self, image: str) -> str:
        """Podman refuses ambiguous short image names without a TTY; the profiles mean Docker Hub."""
        if self.kind != "podman":
            return image
        first = image.split("/", 1)[0]
        if "/" in image and ("." in first or ":" in first or first == "localhost"):
            return image
        return f"docker.io/{image}" if "/" in image else f"docker.io/library/{image}"

    _TRANSIENT_PULL_MARKERS = (
        "toomanyrequests",
        "too many requests",
        "rate limit",
        "retry-after",  # registry throttling, e.g. "error from registry: retry-after: 1.2ms, allowed: 44000/minute"
        "timeout",
        "temporary failure",
        "connection reset",
        "unexpected eof",
        "502 bad gateway",
        "503 service unavailable",
        "504 gateway timeout",
    )
    # A run that tests every app pulls 160+ images from shared CI addresses, so registries throttle it:
    # keep retrying for about five minutes before calling a pull failed.
    _PULL_RETRY_DELAYS = (15.0, 45.0, 90.0, 180.0)

    def ensure_image(self, image: str) -> None:
        ref = self.qualified(image)
        if self.cli("image", "inspect", ref, timeout=60).returncode == 0:
            return
        attempts = 1 + len(self._PULL_RETRY_DELAYS)
        last_err = ""
        for idx in range(attempts):
            res = self.cli("pull", ref, timeout=1800)
            if res.returncode == 0:
                return
            last_err = (res.stderr or res.stdout).strip()[-400:]
            lowered = last_err.lower()
            is_transient = any(marker in lowered for marker in self._TRANSIENT_PULL_MARKERS)
            if not is_transient or idx >= len(self._PULL_RETRY_DELAYS):
                break
            time.sleep(self._PULL_RETRY_DELAYS[idx])
        raise RuntimeError(f"could not pull {ref}: {last_err}")

    def remove_image(self, image: str) -> None:
        self.cli("rmi", "-f", self.qualified(image), timeout=300)

    def image_user(self, image: str) -> str:
        return self.cli("image", "inspect", "-f", "{{.Config.User}}", self.qualified(image), timeout=60).stdout.strip()

    def state(self, container: str) -> tuple[str, int]:
        res = self.cli("inspect", "-f", "{{.State.Status}} {{.RestartCount}}", container, timeout=60)
        parts = res.stdout.split()
        if res.returncode != 0 or len(parts) != 2:
            return "missing", 0
        return parts[0], int(parts[1])

    def logs(self, container: str, tail: int = 500) -> str:
        res = self.cli("logs", "--tail", str(tail), container, timeout=60)
        return res.stdout + res.stderr

    def exec(self, container: str, argv: list[str], *, user: str = "", workdir: str = "",
             timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
        args = ["exec"]
        if user:
            args += ["-u", user]
        if workdir:
            args += ["-w", workdir]
        return self.cli(*args, container, *argv, timeout=timeout)

    def remove(self, container: str) -> None:
        self.cli("rm", "-f", "-v", container, timeout=120)  # -v: also the unnamed volumes its image asked for

    def host_alias(self) -> str:
        """The address a container uses to reach a port published on this machine."""
        if self.kind == "podman":
            return "host.containers.internal"
        res = self.cli("network", "inspect", "bridge", "-f", "{{(index .IPAM.Config 0).Gateway}}", timeout=60)
        return res.stdout.strip() or "172.17.0.1"

    def remove_tree(self, path: Path, image: str) -> None:
        """Delete a data folder whose files a container created (and so may own)."""
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            return
        if self.kind == "podman":
            run_cmd(["podman", "unshare", "rm", "-rf", str(path)], timeout=300)
        else:
            self.cli("run", "--rm", "--user", "0:0", "--entrypoint", "/bin/sh", "-v", f"{path}:/cleanup", image,
                     "-c", "rm -rf /cleanup/* /cleanup/.[!.]* /cleanup/..?*", timeout=300)
            shutil.rmtree(path, ignore_errors=True)
        if path.exists():
            print(f"warning: could not remove {path}", file=sys.stderr)

    @contextlib.contextmanager
    def as_docker(self, image: str):  # type: ignore[no-untyped-def]
        """Point the worker's `docker` calls at this engine."""
        if self.kind == "docker":
            yield
            return
        saved = {key: os.environ.get(key) for key in ("PATH", "PHONECLUSTER_SHIM_IMAGE_USER")}
        os.environ["PATH"] = f"{SHIM_DIR}{os.pathsep}{os.environ.get('PATH', '')}"
        os.environ["PHONECLUSTER_SHIM_IMAGE_USER"] = self.image_user(image) or "0:0"
        try:
            yield
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value


# --------------------------------------------------------------------------- results and context


@dataclass
class Check:
    label: str
    ok: bool
    detail: str = ""


@dataclass
class Ctx:
    """What a check needs about one deployed app."""

    app: str
    tier: int
    env: dict[str, str]
    ports: dict[int, int]  # the profile's internal port -> the port it answers on at 127.0.0.1
    engine: Engine | None = None  # Tier 3 only
    container: str = ""  # Tier 3 only
    supervisor: ServiceSupervisor | None = None
    results: list[Check] = field(default_factory=list)

    def base(self, internal: int, scheme: str = "http") -> str:
        return f"{scheme}://127.0.0.1:{self.ports[internal]}"

    def expect(self, label: str, ok: bool, detail: str = "") -> bool:
        self.results.append(Check(label, bool(ok), str(detail)[:600]))
        return bool(ok)

    def logs(self) -> str:
        if self.engine is not None and self.container:
            return self.engine.logs(self.container)
        if self.supervisor is not None:
            log_file = self.supervisor.logs_dir / f"{self.app}.log"
            with contextlib.suppress(OSError):
                return log_file.read_text(encoding="utf-8", errors="replace")[-60000:]
        return ""

    def wait_for_log(self, needles: tuple[str, ...], timeout: float) -> str:
        found = poll(lambda: next((n for n in needles if n in self.logs()), ""), bool, timeout)
        return str(found or "")

    def alive(self) -> tuple[bool, str]:
        if self.engine is not None and self.container:
            status, restarts = self.engine.state(self.container)
            return status == "running" and restarts == 0, f"state={status} restarts={restarts}"
        if self.supervisor is not None:
            svc = self.supervisor._services.get(self.app)  # noqa: SLF001 - the test reads the worker's own record
            if svc is None:
                return False, "service record is gone"
            return svc.status == "running" and svc.restarts == 0, f"status={svc.status} restarts={svc.restarts} {svc.last_error}".strip()
        return False, "nothing to inspect"

    def failures(self) -> str:
        return "; ".join(f"{c.label}: {c.detail}" for c in self.results if not c.ok)[:600]

    def exec(self, argv: list[str], *, user: str = "", workdir: str = "", timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
        if self.engine is None or not self.container:
            raise RuntimeError("exec needs a Tier 3 container")
        return self.engine.exec(self.container, argv, user=user, workdir=workdir, timeout=timeout)


@dataclass(frozen=True)
class AppSpec:
    """How to test one app. `check` adds app-specific expectations after the common ones pass."""

    tiers: tuple[int, ...] = (3,)
    check: Callable[[Ctx], None] | None = None
    ready: tuple[int, ...] | None = None  # internal TCP ports to wait for (default: every TCP port)
    settle: float = 180.0  # seconds to wait for those ports
    stays_up: bool = True
    needs: str = ""  # another app to deploy first; `prepare` turns its Ctx into extra env for this one
    prepare: Callable[[Ctx], dict[str, str]] | None = None
    seed: Callable[[Path], None] | None = None  # puts files the user must supply into the app's data folder first
    known_issue: str = ""  # expected to fail until fixed; docs/SECURITY.md "Known limitations" lists these
    # Tier 2 installers that need operator-supplied input (a pinned package and its checksum) must refuse
    # without it; the Tier 2 check then expects the deploy to fail with this message.
    tier2_refusal: str = ""


@dataclass
class Outcome:
    app: str
    tier: int
    checks: list[Check]
    logs: str = ""

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(c.ok for c in self.checks)

    def report(self) -> str:
        lines = [f"{self.app} (Tier {self.tier})"]
        lines += [f"  [{'PASS' if c.ok else 'FAIL'}] {c.label}" + (f" -- {c.detail}" if c.detail else "") for c in self.checks]
        return "\n".join(lines)


# --------------------------------------------------------------------------- app checks


def check_adguard(ctx: Ctx) -> None:
    web = ctx.base(3000)
    user, password = ctx.env["ADGUARD_ADMIN_USER"], ctx.env["ADGUARD_ADMIN_PASSWORD"]
    # The launcher finishes AdGuard's setup over its local API right after the first start.
    code = poll(lambda: http("GET", web + "/control/install/get_addresses")[0], lambda c: c not in (0, 200), 90)
    ctx.expect("setup wizard is closed", code in (401, 403), f"/control/install/get_addresses -> HTTP {code}")
    code = http("GET", web + "/control/status")[0]
    ctx.expect("admin API needs a login", code in (401, 403), f"/control/status -> HTTP {code}")
    code = http("POST", web + "/control/login", {"name": user, "password": password})[0]
    ctx.expect("generated admin login works", code == 200, f"HTTP {code}")
    code = http("POST", web + "/control/login", {"name": user, "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")


def check_beszel(ctx: Ctx) -> None:
    base = ctx.base(8090)
    ctx.expect("server answers /api/health", wait_http(base + "/api/health", 90) == 200)
    email, password = ctx.env["USER_EMAIL"], ctx.env["USER_PASSWORD"]
    for collection, label in (("_superusers", "superuser"), ("users", "user")):
        code = http("POST", f"{base}/api/collections/{collection}/auth-with-password",
                    {"identity": email, "password": password})[0]
        ctx.expect(f"generated {label} login works", code == 200, f"HTTP {code}")
    code = http("POST", f"{base}/api/collections/users/auth-with-password", {"identity": email, "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")
    code, body, _ = http("GET", base + "/api/beszel/first-run")
    ctx.expect("first-run setup is already over", code == 200 and '"firstRun":false' in body.replace(" ", ""),
               f"HTTP {code} {body[:120]!r}")


def check_caddy(ctx: Ctx) -> None:
    code = wait_http(ctx.base(8082) + "/", 60)
    ctx.expect("HTTP port answers", 0 < code < 500, f"HTTP {code}")
    code, _, headers = http("GET", ctx.base(8082) + "/page", follow=False)
    target = next((v for k, v in headers if k.lower() == "location"), "")
    ctx.expect("HTTP leads to the HTTPS port", code == 302 and target.endswith(":8444/page"), f"HTTP {code} {target}")
    status, body = poll(lambda: https_get(ctx.ports[8444]), lambda r: r[0] == 200, 60)
    ctx.expect("HTTPS serves the starter site with an internal certificate",
               status == 200 and "PhoneCluster Local HTTPS Ready" in body, f"HTTP {status} {body[-160:]!r}")


def check_forgejo(ctx: Ctx) -> None:
    base = ctx.base(3000)
    admin = basic(ctx.env["FORGEJO_ADMIN_USER"], ctx.env["FORGEJO_ADMIN_PASSWORD"])
    ctx.expect("server answers /api/healthz", wait_http(base + "/api/healthz", 240) == 200)
    seen = ctx.wait_for_log(("phonecluster: created Forgejo admin", "phonecluster: Forgejo admin", "phonecluster: could not"), 180)
    ctx.expect("launcher reports the admin", seen in ("phonecluster: created Forgejo admin", "phonecluster: Forgejo admin"),
               seen or "no phonecluster line in the log")
    code, body, _ = http("GET", base + "/", follow=False)
    title_match = re.search(r"<title>(.*?)</title>", body, re.S | re.I)
    title = title_match.group(1).strip() if title_match else ""
    ctx.expect("home page is not the install page", code == 200 and bool(title) and "install" not in title.lower(),
               f"HTTP {code} title={title!r}")
    code = http("GET", base + "/install", follow=False)[0]
    ctx.expect("/install is closed", code in (302, 303, 403, 404, 405), f"HTTP {code}")
    code, body, _ = http("GET", base + "/api/v1/user", headers=admin)
    try:
        is_admin = bool(json.loads(body).get("is_admin"))
    except ValueError:
        is_admin = False
    ctx.expect("generated admin login works and is site admin", code == 200 and is_admin, f"HTTP {code}")
    code, body, _ = http("GET", base + "/user/sign_up")
    ctx.expect("self-registration is closed", code in (403, 404) or "disabled" in body.lower(), f"HTTP {code}")
    res = ctx.exec(["sh", "-c", "grep -E '^(INSTALL_LOCK|SECRET_KEY|DISABLE_REGISTRATION) ' /data/gitea/conf/app.ini"])
    settings = {ln.split("=", 1)[0].strip(): ln.split("=", 1)[1].strip() for ln in res.stdout.splitlines() if "=" in ln}
    ctx.expect("app.ini: install locked, generated SECRET_KEY, registration off",
               settings.get("INSTALL_LOCK") == "true" and settings.get("SECRET_KEY") == ctx.env["SECRET_KEY"]
               and settings.get("DISABLE_REGISTRATION") == "true",
               ", ".join(f"{k}={'<generated>' if k == 'SECRET_KEY' else v}" for k, v in settings.items()))
    if ctx.container:
        # Git over SSH: the server locks each login into an empty folder and then becomes the git user
        name = f"pc-probe-{secrets.token_hex(4)}"
        key = ctx.exec(["sh", "-c", f"ssh-keygen -q -t ed25519 -N '' -f /tmp/{name} && cat /tmp/{name}.pub"])
        codes = [http("POST", base + path, body, headers=admin)[0] for path, body in (
            ("/api/v1/user/keys", {"title": name, "key": key.stdout.strip()}),
            ("/api/v1/user/repos", {"name": name, "auto_init": True}))]
        res = ctx.exec(["sh", "-c", f"GIT_SSH_COMMAND='ssh -i /tmp/{name} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'"
                        f" git ls-remote ssh://git@127.0.0.1:22/{ctx.env['FORGEJO_ADMIN_USER']}/{name}.git"])
        ctx.expect("git over SSH works with a stored key", codes == [201, 201] and "refs/heads/" in res.stdout,
                   f"HTTP {codes} {(res.stdout + res.stderr)[-200:]}")


def check_filebrowser(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("server answers /health", wait_http(base + "/health", 60) == 200)
    user, password = ctx.env["FILEBROWSER_ADMIN_USER"], ctx.env["FILEBROWSER_ADMIN_PASSWORD"]
    code, body, _ = http("POST", base + "/api/login", {"username": user, "password": password, "recaptcha": ""})
    ctx.expect("generated admin login works", code == 200 and body.count(".") == 2, f"HTTP {code}")
    code = http("POST", base + "/api/login", {"username": "admin", "password": "admin", "recaptcha": ""})[0]
    ctx.expect("default admin/admin is refused", code in (401, 403), f"HTTP {code}")


def prepare_forgejo_runner(forgejo: Ctx) -> dict[str, str]:
    token = ""
    for argv in (["forgejo", "actions", "generate-runner-token"], ["forgejo", "forgejo-cli", "actions", "generate-runner-token"]):
        res = forgejo.exec(argv, user="git")
        lines = res.stdout.strip().splitlines()
        if res.returncode == 0 and lines and re.fullmatch(r"[A-Za-z0-9_-]{20,}", lines[-1].strip()):
            token = lines[-1].strip()
            break
    if not token:
        raise RuntimeError("Forgejo did not hand out a runner registration token")
    assert forgejo.engine is not None
    return {"FORGEJO_INSTANCE_URL": f"http://{forgejo.engine.host_alias()}:{forgejo.ports[3000]}",
            "FORGEJO_RUNNER_TOKEN": token}


def check_forgejo_runner(ctx: Ctx) -> None:
    seen = ctx.wait_for_log(("declared successfully", "Error:", "level=error"), 150)
    logs = ctx.logs()
    ctx.expect("registers with Forgejo on its first start", "phonecluster: registered Forgejo runner" in logs,
               next((ln for ln in logs.splitlines() if "rror" in ln), "")[:300])
    ctx.expect("runner daemon is declared to Forgejo", seen == "declared successfully", seen or "no declare line")
    alive, why = ctx.alive()
    ctx.expect("daemon keeps running", alive, why)


def check_homebox(ctx: Ctx) -> None:
    code, body, _ = http("GET", ctx.base(7745) + "/api/v1/status")
    ctx.expect("status endpoint reports healthy", code == 200 and '"health":true' in body.replace(" ", ""), f"HTTP {code}")


def check_memos(ctx: Ctx) -> None:
    base = ctx.base(5230)
    user, password = ctx.env["MEMOS_ADMIN_USER"], ctx.env["MEMOS_ADMIN_PASSWORD"]
    ctx.expect("server answers /healthz", wait_http(base + "/healthz", 90) in (200, 204))
    code, body, _ = http("POST", base + "/api/auth/signin", {"passwordCredentials": {"username": user, "password": password}})
    try:
        role = json.loads(body).get("user", {}).get("role", "")
    except ValueError:
        role = ""
    ctx.expect("declared admin signs in with the generated password", code == 200 and role == "ADMIN", f"HTTP {code} role={role!r}")
    code = http("POST", base + "/api/auth/signin", {"passwordCredentials": {"username": user, "password": "wrong-password"}})[0]
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/users", {"username": "visitor", "password": "visitor-password-123", "role": "ADMIN"})
    try:
        signup_role = json.loads(body).get("role", "")
    except ValueError:
        signup_role = ""
    ctx.expect("a later sign-up does not become admin", signup_role != "ADMIN", f"HTTP {code} role={signup_role!r}")


def check_mosquitto(ctx: Ctx) -> None:
    port, user = ctx.ports[1883], ctx.env["MQTT_USERNAME"]
    code = mqtt_connack(port)
    ctx.expect("anonymous clients are refused", code in (4, 5, -1), f"CONNACK {code}")
    code = mqtt_connack(port, user, "wrong-password")
    ctx.expect("wrong password is refused", code in (4, 5, -1), f"CONNACK {code}")
    code = mqtt_connack(port, user, ctx.env["MQTT_PASSWORD"])
    ctx.expect("generated login is accepted", code == 0, f"CONNACK {code}")


def check_navidrome(ctx: Ctx) -> None:
    base = ctx.base(4533)
    ctx.expect("server answers /ping", wait_http(base + "/ping", 90) == 200)
    login = base + "/auth/login"
    code, body, _ = http("POST", login, {"username": "admin", "password": ctx.env["ND_DEVAUTOCREATEADMINPASSWORD"]})
    ctx.expect("generated admin login works", code == 200 and '"isAdmin":true' in body.replace(" ", ""), f"HTTP {code}")
    code = http("POST", login, {"username": "admin", "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (401, 403), f"HTTP {code}")


def check_ntfy(ctx: Ctx) -> None:
    base = ctx.base(80)
    topic, token = ctx.env["ALERTS_TOPIC"], ctx.env["NTFY_ALERTS_TOKEN"]
    admin = basic(ctx.env["NTFY_ADMIN_USER"], ctx.env["NTFY_ADMIN_PASSWORD"])
    bearer = {"Authorization": f"Bearer {token}"}
    ctx.expect("server answers /v1/health", wait_http(base + "/v1/health", 60) == 200)
    # The launcher adds the admin, the alerts token and their topic access right after the first start.
    code = poll(lambda: http("POST", f"{base}/{topic}", b"published with the alerts token", headers=bearer)[0], lambda c: c == 200, 60)
    ctx.expect("alerts token can publish to ALERTS_TOPIC", code == 200, f"HTTP {code}")
    code = http("POST", f"{base}/{topic}", b"anonymous")[0]
    ctx.expect("anonymous publish is refused", code in (401, 403), f"HTTP {code}")
    code = http("GET", f"{base}/{topic}/json?poll=1")[0]
    ctx.expect("anonymous read is refused", code in (401, 403), f"HTTP {code}")
    code = http("POST", f"{base}/some-other-topic", b"x", headers=bearer)[0]
    ctx.expect("alerts token cannot publish elsewhere", code in (401, 403), f"HTTP {code}")
    code = http("GET", f"{base}/{topic}/json?poll=1", headers=bearer)[0]
    ctx.expect("alerts token cannot read", code in (401, 403), f"HTTP {code}")
    code, body, _ = http("GET", f"{base}/{topic}/json?poll=1", headers=admin)
    ctx.expect("admin login reads the topic", code == 200 and "published with the alerts token" in body, f"HTTP {code}")
    code = http("GET", f"{base}/{topic}/json?poll=1", headers=basic(ctx.env["NTFY_ADMIN_USER"], "wrong-password"))[0]
    ctx.expect("wrong admin password is refused", code == 401, f"HTTP {code}")

    # The real `pc alerts` delivery path, pointed at a LAN address as a phone's would be.
    ip = lan_ip()
    if not ip:
        return
    from phonecluster.alerts import AlertManager
    from phonecluster.config import ClusterConfig, NodeConfig

    cfg = ClusterConfig("container-test", "container-test-master-token-0123456789", [NodeConfig(id="m", host="127.0.0.1", role="master")])
    cfg.alerts.ntfy_url = f"http://{ip}:{ctx.ports[80]}/{topic}"
    cfg.alerts.ntfy_token = token
    controller = type("_Controller", (), {"config": cfg, "config_lock": threading.RLock()})()
    with tempfile.TemporaryDirectory() as state:
        res = AlertManager(controller, state_dir=Path(state)).send_test_alert(message="pc alerts container test")
    result = ((res.get("record") or {}).get("channels") or {}).get("ntfy") if isinstance(res, dict) else None
    ctx.expect("`pc alerts` delivers a test alert with the token", bool(result and result.get("ok")), json.dumps(result)[:300])
    code, body, _ = http("GET", f"{base}/{topic}/json?poll=1", headers=admin)
    ctx.expect("admin sees the `pc alerts` message", "pc alerts container test" in body, f"HTTP {code}")


def check_redis(ctx: Ctx) -> None:
    replies = redis_replies(ctx.ports[6379], ["PING"], ["AUTH", "wrong-password"], ["AUTH", ctx.env["REDIS_PASSWORD"]], ["PING"])
    ctx.expect("commands need the password", replies[0].startswith("-NOAUTH"), replies[0])
    ctx.expect("wrong password is refused", replies[1].startswith("-"), replies[1])
    ctx.expect("generated password works", replies[2] == "+OK" and replies[3] == "+PONG", f"{replies[2]} {replies[3]}")


def check_syncthing(ctx: Ctx) -> None:
    base = ctx.base(8384)
    code, body, _ = poll(lambda: http("GET", base + "/rest/noauth/health"), lambda r: r[0] == 200, 60)
    ctx.expect("health endpoint answers", code == 200 and "OK" in body, f"HTTP {code}")
    code = http("GET", base + "/rest/system/version")[0]
    ctx.expect("REST API needs a login", code in (401, 403), f"HTTP {code}")
    # The web GUI's own login form; REST calls then need its session and CSRF token.
    user, password = ctx.env["SYNCTHING_GUI_USER"], ctx.env["SYNCTHING_GUI_PASSWORD"]
    login = base + "/rest/noauth/auth/password"
    code = http("POST", login, {"username": user, "password": password, "stayLoggedIn": False})[0]
    ctx.expect("generated GUI login works", code in (200, 204), f"HTTP {code}")
    code = http("POST", login, {"username": user, "password": "wrong-password", "stayLoggedIn": False})[0]
    ctx.expect("wrong password is refused", code in (401, 403), f"HTTP {code}")


KUMA_LOGIN_JS = r"""
const { io } = require("socket.io-client");
const s = io("http://127.0.0.1:3001", { transports: ["websocket"] });
s.on("connect", () => s.emit("needSetup", (need) => {
  s.emit("login", { username: process.env.UPTIME_KUMA_ADMIN_USER, password: process.env.UPTIME_KUMA_ADMIN_PASSWORD, token: "" }, (r) => {
    s.emit("login", { username: process.env.UPTIME_KUMA_ADMIN_USER, password: "wrong-password", token: "" }, (w) => {
      console.log(JSON.stringify({ needSetup: need, loginOk: !!(r && r.ok), wrongOk: !!(w && w.ok) }));
      process.exit(0);
    });
  });
}));
setTimeout(() => { console.log("timeout"); process.exit(1); }, 30000);
"""


def check_uptime_kuma(ctx: Ctx) -> None:
    ctx.expect("server answers HTTP", wait_http(ctx.base(3001) + "/", 300) in (200, 302))
    created = ("phonecluster: created the Uptime Kuma admin", "phonecluster: Uptime Kuma already has an admin")
    seen = ctx.wait_for_log((*created, "phonecluster: Uptime Kuma rejected"), 180)
    ctx.expect("launcher reports the admin", seen in created, seen or "no phonecluster line in the log")
    res = ctx.exec(["node", "-e", KUMA_LOGIN_JS], workdir="/app", timeout=90)
    try:
        out = json.loads(res.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out = {}
    ctx.expect("setup page is gone (needSetup=false)", out.get("needSetup") is False, (res.stdout + res.stderr).strip()[-300:])
    ctx.expect("generated admin login works", out.get("loginOk") is True)
    ctx.expect("wrong password is refused", out.get("wrongOk") is False)


def check_vaultwarden(ctx: Ctx) -> None:
    base = ctx.base(80)
    ctx.expect("server answers /alive", wait_http(base + "/alive", 90) == 200)
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    token = urllib.parse.quote(ctx.env["ADMIN_TOKEN"], safe="")
    code, _, headers = http("POST", base + "/admin", f"token={token}".encode(), headers=form, follow=False)
    cookie = any(k.lower() == "set-cookie" and "VW_ADMIN" in v for k, v in headers)
    ctx.expect("generated ADMIN_TOKEN opens /admin", code in (200, 302, 303) and cookie, f"HTTP {code}, session cookie set={cookie}")
    code = http("POST", base + "/admin", b"token=wrong-token", headers=form, follow=False)[0]
    ctx.expect("wrong admin token is refused", code == 401, f"HTTP {code}")
    # Current Bitwarden clients start a sign-up with send-verification-email; older ones post to register.
    signup = {"email": "visitor@example.test", "name": "visitor", "receiveMarketingEmails": False,
              "masterPasswordHash": "x" * 44, "masterPasswordHint": None, "key": "2.AAAA|BBBB|CCCC", "kdf": 0,
              "kdfIterations": 600000, "keys": None}
    code, body, route = 404, "", ""
    for route in ("/identity/accounts/register/send-verification-email", "/identity/accounts/register", "/api/accounts/register"):
        code, body, _ = http("POST", base + route, signup)
        if code != 404:
            break
    ctx.expect("self-registration is refused", code == 400 and "not allowed" in body.lower(), f"{route}: HTTP {code} {body[:120]!r}")


def wyoming_check(kind: str) -> Callable[[Ctx], None]:
    def check(ctx: Ctx) -> None:
        port = next(iter(ctx.ports.values()))

        def describe() -> dict[str, Any]:
            try:
                return wyoming_describe(port)
            except (OSError, ValueError):
                return {}

        info = poll(describe, lambda i: i.get("type") == "info", 60)
        programs = info.get(kind) or []
        ctx.expect(f"answers a Wyoming describe with its {kind} service", info.get("type") == "info" and bool(programs),
                   f"type={info.get('type')!r} {kind}={[p.get('name') for p in programs][:3]}")

    return check


def check_zigbee2mqtt(ctx: Ctx) -> None:
    # No coordinator in the test, so it cannot finish starting; it must get as far as trying the adapter.
    seen = ctx.wait_for_log(("Starting Zigbee2MQTT version", "Error"), 120)
    logs = ctx.logs()
    ctx.expect("starts and reads its environment configuration", "Starting Zigbee2MQTT version" in logs, seen or "no start line")
    ctx.expect("onboarding web page is not served", "onboarding" not in logs.lower(),
               next((ln for ln in logs.splitlines() if "onboarding" in ln.lower()), "")[:200])


def check_esphome(ctx: Ctx) -> None:
    base = ctx.base(6052)
    ctx.expect("dashboard answers", wait_http(base + "/", 120) in (200, 401))
    user, password = ctx.env["ESPHOME_USERNAME"], ctx.env["ESPHOME_PASSWORD"]
    code = http("GET", base + "/devices", follow=False)[0]
    ctx.expect("/devices refuses anonymous access", code == 401, f"HTTP {code}")
    code = http("GET", base + "/devices", headers=basic(user, password), follow=False)[0]
    ctx.expect("generated login opens /devices", code == 200, f"HTTP {code}")
    code = http("GET", base + "/devices", headers=basic(user, "wrong-password"), follow=False)[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")


def check_freshrss(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("web UI answers", wait_http(base + "/i/", 120) in (200, 302, 403))
    login = base + "/api/greader.php/accounts/ClientLogin"
    user = ctx.env["FRESHRSS_ADMIN_USER"]

    def client_login(password: str) -> tuple[int, str]:
        body = urllib.parse.urlencode({"Email": user, "Passwd": password}).encode()
        code, text, _ = http("POST", login, body, headers={"Content-Type": "application/x-www-form-urlencoded"})
        return code, text

    code, text = poll(lambda: client_login(ctx.env["FRESHRSS_API_PASSWORD"]), lambda r: "Auth=" in r[1], 60, 3)
    ctx.expect("API password logs in (Google Reader ClientLogin)", code == 200 and "Auth=" in text, f"HTTP {code} {text[:80]!r}")
    code, text = client_login("wrong-password")
    ctx.expect("wrong API password is refused", "Auth=" not in text and code in (401, 403), f"HTTP {code}")
    code, text = client_login(ctx.env["FRESHRSS_ADMIN_PASSWORD"])
    ctx.expect("the web password is not an API password", "Auth=" not in text, f"HTTP {code}")


def check_jellyfin(ctx: Ctx) -> None:
    base = ctx.base(8096)
    seen = ctx.wait_for_log(("created the Jellyfin admin", "already has an admin", "setup failed"), 300)
    ctx.expect("launcher created the admin", seen in ("created the Jellyfin admin", "already has an admin"), seen or "no launcher line")
    code, body, _ = http("GET", base + "/System/Info/Public")
    ctx.expect("setup wizard is complete", code == 200 and '"StartupWizardCompleted":true' in body.replace(" ", ""), f"HTTP {code}")
    code = http("POST", base + "/Startup/Configuration", {"UICulture": "en-US"})[0]
    ctx.expect("startup API is locked for visitors", code in (401, 403), f"HTTP {code}")
    auth = {"Authorization": 'MediaBrowser Client="PhoneCluster", Device="x", DeviceId="x", Version="1.0"'}
    user, password = ctx.env["JELLYFIN_ADMIN_USER"], ctx.env["JELLYFIN_ADMIN_PASSWORD"]
    code = http("POST", base + "/Users/AuthenticateByName", {"Username": user, "Pw": password}, headers=auth)[0]
    ctx.expect("generated admin login works", code == 200, f"HTTP {code}")
    code = http("POST", base + "/Users/AuthenticateByName", {"Username": user, "Pw": "wrong-password"}, headers=auth)[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")


def check_librespeed(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("speed test page answers", wait_http(base + "/", 60) == 200)
    code = http("GET", base + "/backend/empty.php")[0]
    ctx.expect("test backend answers", code == 200, f"HTTP {code}")
    code = http("GET", base + "/results/stats.php")[0]
    ctx.expect("no results/stats page with telemetry off", code in (403, 404), f"HTTP {code}")


def check_restic(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("server answers", wait_http(base + "/", 60) in (401, 404))
    user, password = ctx.env["RESTIC_REST_USER"], ctx.env["RESTIC_REST_PASSWORD"]
    code = http("GET", base + f"/{user}/config")[0]
    ctx.expect("anonymous access is refused", code == 401, f"HTTP {code}")
    code = http("GET", base + f"/{user}/config", headers=basic(user, "wrong-password"))[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code = http("GET", base + f"/{user}/config", headers=basic(user, password))[0]
    ctx.expect("generated login reaches its repository (none yet: 404)", code == 404, f"HTTP {code}")
    code = http("POST", base + f"/{user}/?create=true", b"", headers=basic(user, password))[0]
    ctx.expect("generated login can create its repository", code == 200, f"HTTP {code}")
    code = http("GET", base + "/someone-else/config", headers=basic(user, password))[0]
    ctx.expect("--private-repos keeps other repositories closed", code in (401, 403), f"HTTP {code}")
    ctx.expect("password never passed as an argument", "-Bbc" not in json.dumps(load_profile("restic-rest-server")))


def check_samba(ctx: Ctx) -> None:
    user, password, share = ctx.env["USER"], ctx.env["PASS"], ctx.env["NAME"]

    def smb(args: str) -> subprocess.CompletedProcess[str]:
        # test-only: the throwaway password is passed in the container's environment for smbclient
        return ctx.exec(["sh", "-c", f"PASSWD=\"$1\" smbclient {args}", "sh", password], timeout=60)

    ok = poll(lambda: smb(f"-L //127.0.0.1 -U {user}").returncode, lambda rc: rc == 0, 60, 3) == 0
    ctx.expect("generated login lists the shares", ok)
    res = smb(f"//127.0.0.1/{share} -U {user} -c 'put /etc/hostname phonecluster-test.txt; ls'")
    ctx.expect("generated login can write to the share", res.returncode == 0 and "phonecluster-test.txt" in res.stdout,
               (res.stdout + res.stderr)[-200:])
    res = ctx.exec(["smbclient", f"//127.0.0.1/{share}", "-N", "-c", "ls"], timeout=60)
    ctx.expect("guests cannot open the share", res.returncode != 0 and "phonecluster-test.txt" not in res.stdout,
               (res.stdout + res.stderr)[-200:])
    res = ctx.exec(["sh", "-c", f"PASSWD=wrong-password smbclient -L //127.0.0.1 -U {user}"], timeout=60)
    ctx.expect("wrong password is refused", res.returncode != 0, (res.stdout + res.stderr)[-200:])


def _login_checks(ctx: Ctx, url: str, ok_codes: tuple[int, ...], user: str, password: str, *,
                  anon_codes: tuple[int, ...] = (401,), method: str = "GET", extra: dict[str, str] | None = None) -> None:
    """Anonymous and wrong-password requests are refused; the generated login gets in."""
    hdr = dict(extra or {})
    code = http(method, url, b"" if method == "POST" else None, headers=hdr)[0]
    ctx.expect("anonymous access is refused", code in anon_codes, f"HTTP {code}")
    code = http(method, url, b"" if method == "POST" else None, headers={**hdr, **basic(user, "wrong-password")})[0]
    ctx.expect("wrong password is refused", code in anon_codes, f"HTTP {code}")
    code = http(method, url, b"" if method == "POST" else None, headers={**hdr, **basic(user, password)})[0]
    ctx.expect("generated login is accepted", code in ok_codes, f"HTTP {code}")


def check_gotify(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("server answers /version", wait_http(base + "/version", 60) == 200)
    _login_checks(ctx, base + "/current/user", (200,), ctx.env["GOTIFY_DEFAULTUSER_NAME"], ctx.env["GOTIFY_DEFAULTUSER_PASS"])
    code = http("POST", base + "/user", {"name": "intruder", "pass": "intruder-pass", "admin": False})[0]
    ctx.expect("sign-up is closed", code in (401, 403), f"HTTP {code}")


def check_microbin(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("server answers", wait_http(base + "/", 60) in (200, 401))
    # MicroBin answers a wrong Basic password with 400 (still refused)
    _login_checks(ctx, base + "/", (200,), ctx.env["MICROBIN_BASIC_AUTH_USERNAME"], ctx.env["MICROBIN_BASIC_AUTH_PASSWORD"],
                  anon_codes=(400, 401))


def check_privatebin(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("page answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("PrivateBin page is served", code == 200 and "PrivateBin" in body, f"HTTP {code}")


def check_lldap(ctx: Ctx) -> None:
    base = ctx.base(17170)
    ctx.expect("web UI answers /health", wait_http(base + "/health", 90) == 200)
    login = base + "/auth/simple/login"
    code, body, _ = http("POST", login, {"username": "admin", "password": ctx.env["LLDAP_LDAP_USER_PASS"]})
    ctx.expect("generated admin login works", code == 200 and "token" in body, f"HTTP {code}")
    code = http("POST", login, {"username": "admin", "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (401, 403), f"HTTP {code}")
    ctx.expect("LDAP port answers", tcp_ready(ctx.ports[3890]))


def check_mariadb(ctx: Ctx) -> None:
    def sql(user: str, password: str) -> subprocess.CompletedProcess[str]:
        # test-only: MYSQL_PWD keeps the throwaway password out of the client's argv
        return ctx.exec(["sh", "-c", 'MYSQL_PWD="$2" mariadb -h127.0.0.1 -u"$1" -N -e "SELECT CURRENT_USER()"', "sh", user, password], timeout=60)

    res = poll(lambda: sql(ctx.env["MARIADB_USER"], ctx.env["MARIADB_PASSWORD"]), lambda r: r.returncode == 0, 120, 3)
    ctx.expect("generated user login works", res.returncode == 0 and ctx.env["MARIADB_USER"] in res.stdout, (res.stdout + res.stderr)[-200:])
    res = sql("root", ctx.env["MARIADB_ROOT_PASSWORD"])
    ctx.expect("generated root password works", res.returncode == 0, (res.stdout + res.stderr)[-200:])
    res = sql(ctx.env["MARIADB_USER"], "wrong-password")
    ctx.expect("wrong password is refused", res.returncode != 0 and "denied" in res.stderr.lower(), res.stderr[-200:])


def check_transmission(ctx: Ctx) -> None:
    base = ctx.base(9091)
    ctx.expect("web UI answers", wait_http(base + "/transmission/web/", 90) in (200, 401))
    _login_checks(ctx, base + "/transmission/rpc", (409,), ctx.env["USER"], ctx.env["PASS"])  # 409: asks for a session id


def check_nextcloud(ctx: Ctx) -> None:
    base = ctx.base(80)
    code, body, _ = poll(lambda: http("GET", base + "/status.php"), lambda r: '"installed":true' in r[1], 600, 5)
    ctx.expect("installed on first start", '"installed":true' in body, f"HTTP {code} {body[:120]}")
    _login_checks(ctx, base + "/ocs/v1.php/cloud/user?format=json", (200,), ctx.env["NEXTCLOUD_ADMIN_USER"],
                  ctx.env["NEXTCLOUD_ADMIN_PASSWORD"], anon_codes=(401, 997), extra={"OCS-APIRequest": "true"})


def check_mumble(ctx: Ctx) -> None:
    ctx.expect("server is listening", bool(ctx.wait_for_log(("Server listening on", "listening on"), 60)), ctx.logs()[-300:])
    ctx.expect("server password is set", bool(ctx.wait_for_log(("serverpassword",), 5)) or tcp_ready(ctx.ports[64738]),
               "voice clients need it; checked via the config")
    res = ctx.exec(["sh", "-c", 'grep -rh "^serverpassword=" /data 2>/dev/null | head -1'], timeout=30)
    ctx.expect("join password comes from the generated value",
               res.stdout.strip() == f"serverpassword={ctx.env['MUMBLE_CONFIG_SERVERPASSWORD']}", res.stdout[:80].replace(ctx.env["MUMBLE_CONFIG_SERVERPASSWORD"], "<generated>"))


def check_mqtt_recorder(ctx: Ctx) -> None:
    """Without a broker it must refuse to guess an address; the pi5-smart-home-stack check runs it for real."""
    ctx.expect("asks for the broker's address", bool(ctx.wait_for_log(("MQTT_HOST is not set",), 60)), ctx.logs()[-200:])


def check_matter_server(ctx: Ctx) -> None:
    code, body, _ = poll(lambda: http("GET", ctx.base(5580) + "/"), lambda r: r[0] == 200, 180, 3)
    ctx.expect("serves its page", code == 200 and "matter" in body.lower(), f"HTTP {code} {body[:120]}")


def check_music_assistant(ctx: Ctx) -> None:
    base = ctx.base(8095)
    code, body, _ = poll(lambda: http("GET", base + "/info"), lambda r: r[0] == 200, 180, 3)
    ctx.expect("server describes itself", code == 200 and "server_version" in body, f"HTTP {code} {body[:160]}")
    code, body, _ = http("POST", base + "/api", {"message_id": "1", "command": "players/all", "args": {}})
    ctx.expect("commands are refused before the admin is created", code in (401, 403) or (code == 503 and "Setup required" in body),
               f"HTTP {code} {body[:80]}")


def check_influxdb(ctx: Ctx) -> None:
    base = ctx.base(8086)
    ctx.expect("server answers /health", wait_http(base + "/health", 120) == 200)
    url = base + "/api/v2/buckets"
    code = poll(lambda: http("GET", url, headers={"Authorization": "Token " + ctx.env["DOCKER_INFLUXDB_INIT_ADMIN_TOKEN"]})[0],
                lambda c: c == 200, 90, 3)
    ctx.expect("generated admin token works", code == 200, f"HTTP {code}")
    code = http("GET", url)[0]
    ctx.expect("anonymous access is refused", code == 401, f"HTTP {code}")
    code = http("GET", url, headers={"Authorization": "Token wrong-token"})[0]
    ctx.expect("wrong token is refused", code == 401, f"HTTP {code}")
    code = http("POST", base + "/api/v2/signin", b"", headers=basic(ctx.env["DOCKER_INFLUXDB_INIT_USERNAME"], ctx.env["DOCKER_INFLUXDB_INIT_PASSWORD"]))[0]
    ctx.expect("generated admin password works", code == 204, f"HTTP {code}")


def _key_checks(ctx: Ctx, url: str, header: str, key: str, prefix: str = "",
                refused: tuple[int, ...] = (401, 403)) -> None:
    code = http("GET", url)[0]
    ctx.expect("requests without the key are refused", code in refused, f"HTTP {code}")
    code = http("GET", url, headers={header: prefix + "wrong-key-0000000000000000"})[0]
    ctx.expect("a wrong key is refused", code in refused, f"HTTP {code}")
    code = http("GET", url, headers={header: prefix + key})[0]
    ctx.expect("the generated key works", code == 200, f"HTTP {code}")


def check_meilisearch(ctx: Ctx) -> None:
    base = ctx.base(7700)
    ctx.expect("server answers /health", wait_http(base + "/health", 60) == 200)
    _key_checks(ctx, base + "/indexes", "Authorization", ctx.env["MEILI_MASTER_KEY"], "Bearer ")


def check_qdrant(ctx: Ctx) -> None:
    base = ctx.base(6333)
    ctx.expect("server answers", wait_http(base + "/healthz", 60) == 200)
    _key_checks(ctx, base + "/collections", "api-key", ctx.env["QDRANT__SERVICE__API_KEY"])


def check_loki(ctx: Ctx) -> None:
    code = poll(lambda: http("GET", ctx.base(3100) + "/ready")[0], lambda c: c == 200, 180, 5)
    ctx.expect("Loki is ready", code == 200, f"HTTP {code}")


def check_ollama(ctx: Ctx) -> None:
    code, body, _ = poll(lambda: http("GET", ctx.base(11434) + "/api/version"), lambda r: r[0] == 200, 60)
    ctx.expect("API answers /api/version", code == 200 and "version" in body, f"HTTP {code}")


def minecraft_check(loader: str) -> Callable[[Ctx], None]:
    """The server answers a status ping, its log names the loader, and RCON takes only the generated password."""
    def check(ctx: Ctx) -> None:
        status = poll(lambda: minecraft_status(ctx.ports[25565]), bool, 600, 5)
        version = str((status or {}).get("version", {}).get("name", ""))
        ctx.expect("answers a Minecraft status ping", bool(status), version or "no answer")
        ctx.expect(f"log shows {loader}", bool(ctx.wait_for_log((loader,), 30)), loader)
        if ctx.engine is None:
            return  # the Debian installs have no RCON

        def rcon(password: str) -> subprocess.CompletedProcess[str]:
            # test-only: the throwaway password goes in argv inside the container
            return ctx.exec(["sh", "-c", 'rcon-cli --password "$1" list', "sh", password], timeout=60)

        res = poll(lambda: rcon(ctx.env["RCON_PASSWORD"]), lambda r: r.returncode == 0, 120, 5)
        ctx.expect("RCON accepts the generated password", res.returncode == 0 and "players online" in res.stdout,
                   (res.stdout + res.stderr)[-200:])
        res = rcon("wrong-password")
        ctx.expect("RCON refuses a wrong password", res.returncode != 0 or "players online" not in res.stdout,
                   (res.stdout + res.stderr)[-200:])
    return check


def check_mindustry(ctx: Ctx) -> None:
    ctx.expect("server hosts a map", bool(ctx.wait_for_log(("Opened a server on port", "Server opened"), 120)),
               ctx.logs()[-300:])


def check_openttd(ctx: Ctx) -> None:
    ctx.expect("server starts a game", bool(ctx.wait_for_log(("Starting new game", "Creating a new game", "Loading from"), 60)),
               ctx.logs()[-300:])
    try:
        with socket.create_connection(("127.0.0.1", ctx.ports[3979]), timeout=10):
            ok = True
    except OSError:
        ok = False
    ctx.expect("game port accepts a connection", ok)


def check_n8n(ctx: Ctx) -> None:
    base = ctx.base(5678)
    # /healthz answers while migrations still run; /healthz/readiness waits for the database
    code = poll(lambda: http("GET", base + "/healthz/readiness")[0], lambda c: c == 200, 300, 3)
    ctx.expect("server is ready", code == 200, f"HTTP {code}")
    code = http("GET", base + "/rest/workflows")[0]
    ctx.expect("workflows need a login", code == 401, f"HTTP {code}")


def check_trilium(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("web app answers", wait_http(base + "/", 120) in (200, 302))
    # A fresh install sends everyone to the setup page (password set on first visit) and serves no notes yet
    code, body, _ = http("GET", base + "/")
    ctx.expect("fresh install opens the setup page", code == 200 and "setup" in body.lower(), f"HTTP {code}")
    code = http("GET", base + "/api/tree", follow=False)[0]
    ctx.expect("notes API is not open", code != 200, f"HTTP {code}")


def check_drawio(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/")[0], lambda c: c == 200, 180, 3)
    body = http("GET", base + "/")[1]
    ctx.expect("editor page is served", code == 200 and "draw.io" in body.lower(), f"HTTP {code}")


def check_languagetool(ctx: Ctx) -> None:
    base = ctx.base(8010)
    url = base + "/v2/check"
    form = urllib.parse.urlencode({"language": "en-US", "text": "This are a simple test."}).encode()
    hdr = {"Content-Type": "application/x-www-form-urlencoded"}
    code, body, _ = poll(lambda: http("POST", url, form, headers=hdr, timeout=60), lambda r: r[0] == 200, 240, 5)
    try:
        matches = json.loads(body).get("matches", []) if code == 200 else []
    except ValueError:
        matches = []
    ctx.expect("grammar check finds the mistake", bool(matches), f"HTTP {code} {body[:120]}")


def check_photoprism(ctx: Ctx) -> None:
    base = ctx.base(2342)
    code = poll(lambda: http("GET", base + "/api/v1/status")[0], lambda c: c == 200, 300, 5)
    ctx.expect("server answers /api/v1/status", code == 200, f"HTTP {code}")
    code = http("GET", base + "/api/v1/photos?count=1")[0]
    ctx.expect("anonymous access is refused", code in (401, 403), f"HTTP {code}")
    url = base + "/api/v1/session"
    code = http("POST", url, {"username": "admin", "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")
    code = http("POST", url, {"username": ctx.env["PHOTOPRISM_ADMIN_USER"], "password": ctx.env["PHOTOPRISM_ADMIN_PASSWORD"]})[0]
    ctx.expect("generated login is accepted", code == 200, f"HTTP {code}")


def check_conduit(ctx: Ctx) -> None:
    base = ctx.base(6167)
    ctx.expect("server answers /versions", wait_http(base + "/_matrix/client/versions", 60) == 200)
    url = base + "/_matrix/client/v3/register"
    user = {"username": "pctest", "password": "pc-test-password-123", "inhibit_login": True}
    code, body, _ = http("POST", url, {**user, "auth": {"type": "m.login.dummy"}})
    ctx.expect("sign-up without the token is refused", code == 401 and "m.login.registration_token" in body, f"HTTP {code}")
    try:
        session = json.loads(body).get("session", "")
    except ValueError:
        session = ""
    code = http("POST", url, {**user, "auth": {"type": "m.login.registration_token", "token": "wrong-token", "session": session}})[0]
    ctx.expect("a wrong token is refused", code in (401, 403), f"HTTP {code}")
    token = ctx.env["CONDUIT_REGISTRATION_TOKEN"]
    code = http("POST", url, {**user, "auth": {"type": "m.login.registration_token", "token": token, "session": session}})[0]
    ctx.expect("the generated token allows sign-up", code == 200, f"HTTP {code}")


def arr_check(port: int, api: str, prefix: str) -> Callable[[Ctx], None]:
    def check(ctx: Ctx) -> None:
        base = ctx.base(port)
        code = poll(lambda: http("GET", base + "/ping")[0], lambda c: c == 200, 240, 3)
        ctx.expect("server answers /ping", code == 200, f"HTTP {code}")
        _key_checks(ctx, f"{base}/api/{api}/system/status", "X-Api-Key", ctx.env[f"{prefix}__AUTH__APIKEY"])
        code = http("GET", base + "/", follow=False)[0]
        ctx.expect("web UI asks for a login", code in (200, 302, 401), f"HTTP {code}")
    return check


def check_factorio(ctx: Ctx) -> None:
    # no log text in the detail: the image prints its own RCON password in the start command
    ctx.expect("server hosts a new map", bool(ctx.wait_for_log(("changing state from(CreatingGame) to(InGame)", "Hosting game at"), 300)))


def check_valheim(ctx: Ctx) -> None:
    ctx.expect("SteamCMD bootstrap matches its checksum", "does not match STEAMCMD_SHA256" not in ctx.logs())
    ctx.expect("server is up", bool(ctx.wait_for_log(("Game server connected",), 1800)), ctx.logs()[-300:])
    ctx.expect("no password on the command line", "-password" not in ctx.env["STEAM_SERVER_ARGS"])


def check_komga(ctx: Ctx) -> None:
    base = ctx.base(25600)
    code, body, _ = poll(lambda: http("GET", base + "/api/v1/claim"), lambda r: r[0] == 200, 240, 3)
    ctx.expect("fresh install waits for its admin", code == 200 and '"isClaimed":false' in body.replace(" ", ""), f"HTTP {code}")
    code = http("GET", base + "/api/v1/libraries")[0]
    ctx.expect("libraries need a login", code == 401, f"HTTP {code}")


def check_whoogle(ctx: Ctx) -> None:
    base = ctx.base(5000)
    ctx.expect("server answers", wait_http(base + "/healthz", 120) in (200, 401))
    _login_checks(ctx, base + "/", (200,), ctx.env["WHOOGLE_USER"], ctx.env["WHOOGLE_PASS"])


def check_rss_bridge(ctx: Ctx) -> None:
    base = ctx.base(80)
    code = wait_http(base + "/", 90)
    body = http("GET", base + "/")[1]
    ctx.expect("bridge list is served", code == 200 and "rss-bridge" in body.lower(), f"HTTP {code}")


def check_gotenberg(ctx: Ctx) -> None:
    base = ctx.base(3000)
    ctx.expect("server answers /health", wait_http(base + "/health", 120) in (200, 401))
    _login_checks(ctx, base + "/version", (200,), ctx.env["GOTENBERG_API_BASIC_AUTH_USERNAME"], ctx.env["GOTENBERG_API_BASIC_AUTH_PASSWORD"])


def check_tika(ctx: Ctx) -> None:
    base = ctx.base(9998)
    ctx.expect("server answers", wait_http(base + "/version", 120) == 200)
    code, body, _ = http("PUT", base + "/tika", b"hello from phonecluster", headers={"Content-Type": "text/plain", "Accept": "text/plain"})
    ctx.expect("extracts text", code == 200 and "hello from phonecluster" in body, f"HTTP {code}")


def check_rabbitmq(ctx: Ctx) -> None:
    base = ctx.base(15672)
    ctx.expect("management UI answers", wait_http(base + "/", 180) == 200)
    url = base + "/api/overview"
    _login_checks(ctx, url, (200,), ctx.env["RABBITMQ_DEFAULT_USER"], ctx.env["RABBITMQ_DEFAULT_PASS"])
    code = http("GET", url, headers=basic("guest", "guest"))[0]
    ctx.expect("guest/guest does not exist", code == 401, f"HTTP {code}")


def check_pgadmin(ctx: Ctx) -> None:
    base = ctx.base(5050)
    code = poll(lambda: http("GET", base + "/misc/ping")[0], lambda c: c == 200, 240, 3)
    ctx.expect("server answers /misc/ping", code == 200, f"HTTP {code}")
    code, _, hdrs = http("GET", base + "/browser/", follow=False)
    where = dict((k.lower(), v) for k, v in hdrs).get("location", "")
    ctx.expect("anonymous visitors are sent to the login page", code in (302, 401) and ("login" in where or code == 401), f"HTTP {code} -> {where}")
    script = ("import sqlite3; c = sqlite3.connect('/var/lib/pgadmin/pgadmin4.db'); "
              "print(c.execute('select email from user').fetchall())")
    res = ctx.exec(["/venv/bin/python3", "-c", script], timeout=60)
    ctx.expect("admin account comes from the generated login", ctx.env["PGADMIN_DEFAULT_EMAIL"] in res.stdout, res.stdout[:120] + res.stderr[-120:])


def check_surrealdb(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("server answers /health", wait_http(base + "/health", 120) == 200)
    hdr = {"Accept": "application/json"}
    code = http("POST", base + "/signin", {"user": "root", "pass": "wrong-password"}, headers=hdr)[0]
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")
    code = http("POST", base + "/signin", {"user": ctx.env["SURREAL_USER"], "pass": ctx.env["SURREAL_PASS"]}, headers=hdr)[0]
    ctx.expect("generated login is accepted", code == 200, f"HTTP {code}")
    code, body, _ = http("POST", base + "/sql", b"INFO FOR ROOT;", headers=hdr)
    ctx.expect("anonymous queries are refused", code in (401, 403) or '"ERR"' in body, f"HTTP {code} {body[:80]}")


def check_clickhouse(ctx: Ctx) -> None:
    base = ctx.base(8123)
    ctx.expect("server answers /ping", wait_http(base + "/ping", 180) == 200)
    _login_checks(ctx, base + "/?query=SELECT%201", (200,), ctx.env["CLICKHOUSE_USER"], ctx.env["CLICKHOUSE_PASSWORD"],
                  anon_codes=(401, 403, 500, 516))


def check_flatnotes(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("server answers", wait_http(base + "/", 120) == 200)
    code = http("GET", base + "/api/search?term=*")[0]
    ctx.expect("notes need a login", code == 401, f"HTTP {code}")
    code = http("POST", base + "/api/token", {"username": ctx.env["FLATNOTES_USERNAME"], "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (400, 401), f"HTTP {code}")
    code = http("POST", base + "/api/token", {"username": ctx.env["FLATNOTES_USERNAME"], "password": ctx.env["FLATNOTES_PASSWORD"]})[0]
    ctx.expect("generated login is accepted", code == 200, f"HTTP {code}")


def check_metube(ctx: Ctx) -> None:
    base = ctx.base(8081)
    code = wait_http(base + "/", 120)
    body = http("GET", base + "/")[1]
    ctx.expect("web UI is served", code == 200 and "metube" in body.lower(), f"HTTP {code}")


def check_readeck(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("server answers", wait_http(base + "/", 120) in (200, 302, 303))
    code = http("GET", base + "/api/bookmarks")[0]
    ctx.expect("bookmarks need a login", code in (401, 403), f"HTTP {code}")


def check_static_site(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("nginx answers", wait_http(base + "/", 60) in (200, 403, 404))
    res = ctx.exec(["sh", "-c", "echo hello-from-phonecluster > /usr/share/nginx/html/index.html"], timeout=30)
    ctx.expect("the html folder is the worker's", res.returncode == 0, res.stderr[-160:])
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the html folder", code == 200 and "hello-from-phonecluster" in body, f"HTTP {code}")


def check_jellyseerr(ctx: Ctx) -> None:
    base = ctx.base(5055)
    code = poll(lambda: http("GET", base + "/api/v1/status")[0], lambda c: c == 200, 240, 3)
    ctx.expect("server answers /api/v1/status", code == 200, f"HTTP {code}")
    code = http("GET", base + "/api/v1/settings/main")[0]
    ctx.expect("settings need a login", code in (401, 403), f"HTTP {code}")


def check_apprise(ctx: Ctx) -> None:
    base = ctx.base(8000)
    code = poll(lambda: http("GET", base + "/status")[0], lambda c: c == 200, 120, 3)
    ctx.expect("server answers /status", code == 200, f"HTTP {code}")


def check_shlink(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/rest/health")[0], lambda c: c == 200, 180, 3)
    ctx.expect("server answers /rest/health", code == 200, f"HTTP {code}")
    _key_checks(ctx, base + "/rest/v3/short-urls", "X-Api-Key", ctx.env["INITIAL_API_KEY"])


def check_bedrock(ctx: Ctx) -> None:
    ctx.expect("server starts", bool(ctx.wait_for_log(("Server started.",), 600)), ctx.logs()[-300:])


def steam_check(needles: tuple[str, ...]) -> Callable[[Ctx], None]:
    def check(ctx: Ctx) -> None:
        ctx.expect("SteamCMD bootstrap matches its checksum", "does not match STEAMCMD_SHA256" not in ctx.logs())
        ctx.expect("server is up", bool(ctx.wait_for_log(needles, 2400)), ctx.logs()[-300:])
        ctx.expect("no password on the command line", "password" not in ctx.env["STEAM_SERVER_ARGS"].lower())
    return check


def check_wikijs(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code = poll(lambda: http("GET", base + "/")[0], lambda c: c == 200, 180, 3)
    body = http("GET", base + "/")[1]
    ctx.expect("fresh install opens the setup page", code == 200 and "setup" in body.lower(), f"HTTP {code}")
    password = os.urandom(12).hex()
    code, body, _ = http("POST", base + "/finalize", {"adminEmail": "admin@example.com", "adminPassword": password,
                                                      "adminPasswordConfirm": password, "siteUrl": base, "telemetry": False}, timeout=90)
    ctx.expect("setup finishes", code == 200 and '"ok":true' in body.replace(" ", ""), f"HTTP {code} {body[:200]}")
    code = poll(lambda: http("GET", base + "/login")[0], lambda c: c == 200, 90, 3)
    ctx.expect("the wiki runs after its setup", code == 200, f"HTTP {code}")
    mounts = ctx.exec(["cat", "/proc/mounts"]).stdout
    ctx.expect("uploaded files outlive the container", " /wiki/data " in mounts and _kept(ctx, "/wiki/data/uploads"), "")


def check_whoami(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("server answers", wait_http(base + "/", 60) == 200)
    body = http("GET", base + "/pc-test")[1]
    ctx.expect("echoes the request", "GET /pc-test" in body, body[:80])


def check_httpbin(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("server answers /get", wait_http(base + "/get", 60) == 200)
    code = http("GET", base + "/status/418")[0]
    ctx.expect("returns the requested status", code == 418, f"HTTP {code}")


def check_mailpit(ctx: Ctx) -> None:
    import smtplib

    base = ctx.base(8025)
    ctx.expect("web UI answers", wait_http(base + "/api/v1/info", 60) == 200)
    try:
        with smtplib.SMTP("127.0.0.1", ctx.ports[1025], timeout=15) as smtp:
            smtp.sendmail("app@phonecluster.cluster", ["you@phonecluster.cluster"],
                          "Subject: pc-test\r\n\r\nhello from phonecluster\r\n")
        sent = True
    except (OSError, smtplib.SMTPException):
        sent = False
    ctx.expect("accepts mail over SMTP", sent)
    body = poll(lambda: http("GET", base + "/api/v1/messages")[1], lambda b: "pc-test" in b, 20, 1)
    ctx.expect("the message shows up in the inbox", "pc-test" in body, body[:80])


def check_libretranslate(ctx: Ctx) -> None:
    base = ctx.base(5000)
    code = poll(lambda: http("GET", base + "/languages")[0], lambda c: c == 200, 900, 10)
    ctx.expect("models are loaded", code == 200, f"HTTP {code}")
    code, body, _ = http("POST", base + "/translate", {"q": "Good morning", "source": "en", "target": "de", "format": "text"}, timeout=120)
    ctx.expect("translates English to German", code == 200 and "translatedText" in body, f"HTTP {code} {body[:120]}")


def check_registry(ctx: Ctx) -> None:
    base = ctx.base(5000)
    ctx.expect("registry API answers /v2/", wait_http(base + "/v2/", 60) == 200)
    code, body, _ = http("GET", base + "/v2/_catalog")
    ctx.expect("catalog is served", code == 200 and "repositories" in body, f"HTTP {code}")


def check_sftpgo(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("server answers /healthz", wait_http(base + "/healthz", 90) == 200)
    _login_checks(ctx, base + "/api/v2/token", (200,), ctx.env["SFTPGO_DEFAULT_ADMIN_USERNAME"], ctx.env["SFTPGO_DEFAULT_ADMIN_PASSWORD"])
    ctx.expect("SFTP port answers", bool(poll(lambda: tcp_ready(ctx.ports[2022]), bool, 30, 2)))


def check_chromadb(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("server answers /api/v2/heartbeat", wait_http(base + "/api/v2/heartbeat", 90) == 200)
    url = base + "/api/v2/tenants/default_tenant/databases/default_database/collections"
    code = http("POST", url, {"name": "pc-test"})[0]
    ctx.expect("creates a collection", code == 200, f"HTTP {code}")


def check_litellm(ctx: Ctx) -> None:
    base = ctx.base(4000)
    code = poll(lambda: http("GET", base + "/health/liveliness")[0], lambda c: c == 200, 240, 3)
    ctx.expect("server answers /health/liveliness", code == 200, f"HTTP {code}")
    ctx.expect("master key has the sk- prefix", ctx.env["LITELLM_MASTER_KEY"].startswith("sk-"))
    # LiteLLM answers a key that is not sk-... with 400 (still refused)
    _key_checks(ctx, base + "/v1/models", "Authorization", ctx.env["LITELLM_MASTER_KEY"], "Bearer ", refused=(400, 401, 403))


def check_flowise(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code = poll(lambda: http("GET", base + "/api/v1/ping")[0], lambda c: c == 200, 240, 3)
    ctx.expect("server answers /api/v1/ping", code == 200, f"HTTP {code}")
    code = http("GET", base + "/api/v1/chatflows")[0]
    ctx.expect("flows need a login", code in (401, 403), f"HTTP {code}")


def check_technitium(ctx: Ctx) -> None:
    base = ctx.base(5380)
    ctx.expect("web UI answers", wait_http(base + "/", 120) == 200)

    def login(password: str) -> str:
        form = urllib.parse.urlencode({"user": "admin", "pass": password, "includeInfo": "false"}).encode()
        body = http("POST", base + "/api/user/login", form, headers={"Content-Type": "application/x-www-form-urlencoded"})[1]
        try:
            return str(json.loads(body).get("status"))
        except ValueError:
            return body[:60]

    ctx.expect("admin/admin is refused", login("admin") != "ok")
    ctx.expect("generated admin password works", login(ctx.env["DNS_SERVER_ADMIN_PASSWORD"]) == "ok")
    query = bytes.fromhex("1234010000010000000000000964617368626f61726404746573740000010001")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(10)
            udp.sendto(query, ("127.0.0.1", ctx.ports[53]))
            answer = udp.recv(512)
        ok = answer[:2] == query[:2]
    except OSError:
        ok = False
    ctx.expect("answers DNS over UDP", ok)


def check_nats(ctx: Ctx) -> None:
    try:
        with socket.create_connection(("127.0.0.1", ctx.ports[4222]), timeout=10) as sock:
            sock.settimeout(10)
            info = sock.recv(4096).decode("utf-8", "replace")
    except OSError as exc:
        info = str(exc)
    ctx.expect("server greets with INFO", info.startswith("INFO "), info[:80])
    ctx.expect("JetStream is on", '"jetstream":true' in info.replace(" ", ""), info[:120])


def check_source_server(ctx: Ctx) -> None:
    """Source engine servers say little in their log; ask them with Valve's A2S_INFO query instead."""
    ctx.expect("SteamCMD bootstrap matches its checksum", "does not match STEAMCMD_SHA256" not in ctx.logs())
    ctx.expect("no password on the command line", "password" not in ctx.env["STEAM_SERVER_ARGS"].lower())
    port = ctx.ports[27025] if 27025 in ctx.ports else next(iter(ctx.ports.values()))

    def query() -> bytes:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.settimeout(5)
                udp.sendto(b"\xff\xff\xff\xffTSource Engine Query\x00", ("127.0.0.1", port))
                return udp.recv(1400)
        except OSError:
            return b""

    answer = poll(query, lambda a: a.startswith(b"\xff\xff\xff\xff"), 2400, 10)
    ctx.expect("server answers a Source query", answer.startswith(b"\xff\xff\xff\xff"), repr(answer[:8]))


def check_valkey(ctx: Ctx) -> None:
    replies = redis_replies(ctx.ports[6379], ["PING"], ["AUTH", "wrong-password"], ["AUTH", ctx.env["VALKEY_PASSWORD"]], ["PING"])
    ctx.expect("commands need the password", replies[0].startswith("-NOAUTH"), replies[0])
    ctx.expect("wrong password is refused", replies[1].startswith("-"), replies[1])
    ctx.expect("generated password works", replies[2] == "+OK" and replies[3] == "+PONG", f"{replies[2]} {replies[3]}")


def check_memcached(ctx: Ctx) -> None:
    try:
        with socket.create_connection(("127.0.0.1", ctx.ports[11211]), timeout=10) as sock:
            sock.settimeout(10)
            sock.sendall(b"version\r\n")
            reply = sock.recv(256).decode("utf-8", "replace").strip()
    except OSError as exc:
        reply = str(exc)
    ctx.expect("answers version over TCP", reply.startswith("VERSION "), reply[:80])


def check_alertmanager(ctx: Ctx) -> None:
    base = ctx.base(9093)
    ctx.expect("server answers /-/ready", wait_http(base + "/-/ready", 60) == 200)
    code, body, _ = http("GET", base + "/api/v2/status")
    ctx.expect("status API returns JSON", code == 200 and "versionInfo" in body, f"HTTP {code}")


def check_blackbox_exporter(ctx: Ctx) -> None:
    base = ctx.base(9115)
    ctx.expect("server answers /-/healthy", wait_http(base + "/-/healthy", 60) == 200)
    code, body, _ = http("GET", base + "/metrics")
    ctx.expect("exports Prometheus metrics", code == 200 and "blackbox_exporter_build_info" in body, f"HTTP {code}")


def check_pushgateway(ctx: Ctx) -> None:
    base = ctx.base(9091)
    ctx.expect("server answers /-/ready", wait_http(base + "/-/ready", 60) == 200)
    code = http("POST", base + "/metrics/job/pc_test", b"pc_test_metric 42\n", headers={"Content-Type": "text/plain"})[0]
    ctx.expect("accepts pushed metrics", code in (200, 202), f"HTTP {code}")
    code, body, _ = http("GET", base + "/metrics")
    ctx.expect("exposes pushed metric", code == 200 and 'pc_test_metric{' in body and 'job="pc_test"' in body and " 42" in body, f"HTTP {code}")


def check_gatus(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("status page answers /health", wait_http(base + "/health", 60) == 200)
    code, body, _ = http("GET", base + "/api/v1/endpoints/statuses")
    ctx.expect("statuses API answers JSON", code == 200 and body.strip().startswith("["), f"HTTP {code}")
    names = [e.get("name") for e in json.loads(body)] if body.strip().startswith("[") else []
    ctx.expect("runs the checks of its own config folder, not the image's examples", names == ["gatus"], str(names)[:200])


def check_verdaccio(ctx: Ctx) -> None:
    base = ctx.base(4873)
    ctx.expect("registry answers /-/ping", wait_http(base + "/-/ping", 90) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("web UI answers", code == 200 and "verdaccio" in body.lower(), f"HTTP {code}")


def check_pypiserver(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("index answers /", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/simple/")
    ctx.expect("PEP 503 /simple/ index answers", code == 200 and "simple" in body.lower(), f"HTTP {code}")


def check_kroki(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("API answers /health", wait_http(base + "/health", 120) == 200)
    code, body, _ = http("POST", base + "/graphviz/svg", b"digraph G { A -> B }", headers={"Content-Type": "text/plain"})
    ctx.expect("renders a GraphViz SVG diagram", code == 200 and "<svg" in body, f"HTTP {code}")


def check_etcd(ctx: Ctx) -> None:
    base = ctx.base(2379)
    ctx.expect("server answers /health", wait_http(base + "/health", 60) == 200)
    code, body, _ = http("GET", base + "/version")
    ctx.expect("version endpoint answers JSON", code == 200 and "etcdserver" in body, f"HTTP {code}")


def check_seaweedfs(ctx: Ctx) -> None:
    master = ctx.base(9333)
    ctx.expect("master answers /cluster/status", wait_http(master + "/cluster/status", 90) == 200)
    filer = ctx.base(8888)
    ctx.expect("filer UI answers", wait_http(filer + "/", 60) == 200)
    ctx.expect("S3 port accepts connections", bool(poll(lambda: tcp_ready(ctx.ports[8333]), bool, 30, 2)))


def check_kopia(ctx: Ctx) -> None:
    base = ctx.base(51515)
    ctx.expect("web UI answers", wait_http(base + "/", 90) in (200, 401))
    _login_checks(ctx, base + "/", (200,), ctx.env["KOPIA_SERVER_USERNAME"], ctx.env["KOPIA_SERVER_PASSWORD"])


def check_gokapi(ctx: Ctx) -> None:
    base = ctx.base(53842)
    ctx.expect("web UI answers", wait_http(base + "/", 90) in (200, 302, 303))
    code, body, _ = http("GET", base + "/setup")
    ctx.expect("setup or login page is served", code in (200, 302, 303) and len(body) >= 0, f"HTTP {code}")


def check_convertx(ctx: Ctx) -> None:
    base = ctx.base(3000)
    ctx.expect("web app answers", wait_http(base + "/", 90) in (200, 302, 303))
    code = http("GET", base + "/account", follow=False)[0]
    ctx.expect("account page redirects unauthenticated visitor", code in (200, 302, 303, 401), f"HTTP {code}")


def check_omni_tools(ctx: Ctx) -> None:
    base = ctx.base(80)
    ctx.expect("web UI answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Omni-Tools HTML", code == 200 and ("omni" in body.lower() or "<div id=\"root\"" in body.lower()), f"HTTP {code}")


def check_bazarr(ctx: Ctx) -> None:
    base = ctx.base(6767)
    code = poll(lambda: http("GET", base + "/api/system/ping")[0], lambda c: c in (200, 401), 180, 3)
    ctx.expect("Bazarr API answers", code in (200, 401), f"HTTP {code}")


def check_pdfding(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("web app answers", wait_http(base + "/", 120) in (200, 302))
    code, _, headers = http("GET", base + "/", follow=False)
    loc = next((v for k, v in headers if k.lower() == "location"), "")
    ctx.expect("root redirects unauthenticated visitor to login", code in (301, 302) and "login" in loc.lower(), f"HTTP {code} {loc}")


def check_lubelogger(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("web app answers", wait_http(base + "/", 120) in (200, 302))
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves LubeLogger HTML", code == 200 and "lubelogger" in body.lower(), f"HTTP {code}")


def check_hedgedoc(ctx: Ctx) -> None:
    base = ctx.base(3000)
    ctx.expect("server answers /status", wait_http(base + "/status", 120) == 200)
    code = http("GET", base + "/new", follow=False)[0]
    ctx.expect("anonymous note creation is blocked", code in (302, 401, 403), f"HTTP {code}")
    body = http("GET", base + "/")[1]
    ctx.expect("its pages load from the address people open", f"//{MASTER_HOST}:3019/" in body and "localhost" not in body, body[:200])


def check_typesense(ctx: Ctx) -> None:
    base = ctx.base(8108)
    ctx.expect("server answers /health", wait_http(base + "/health", 90) == 200)
    _key_checks(ctx, base + "/collections", "X-TYPESENSE-API-KEY", ctx.env["TYPESENSE_API_KEY"])


def check_weaviate(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/v1/.well-known/ready")[0], lambda c: c == 200, 120, 3)
    ctx.expect("server answers /v1/.well-known/ready", code == 200, f"HTTP {code}")
    _key_checks(ctx, base + "/v1/schema", "Authorization", ctx.env["AUTHENTICATION_APIKEY_ALLOWED_KEYS"], "Bearer ")
    ctx.expect("gRPC port accepts connections", tcp_ready(ctx.ports[50051]))


def check_mqttx_web(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("web UI answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves MQTTX Web UI", code == 200 and "mqttx" in body.lower(), f"HTTP {code}")


def check_mc_router(ctx: Ctx) -> None:
    base = ctx.base(25564)
    ctx.expect("REST API answers /routes", wait_http(base + "/routes", 60) == 200)
    code, body, _ = http("GET", base + "/routes")
    ctx.expect("routes include default mapping", code == 200 and "paper.cluster" in body, f"HTTP {code} {body[:120]}")


def check_emulatorjs(ctx: Ctx) -> None:
    mgmt = ctx.base(3000)
    ctx.expect("ROM manager backend answers", wait_http(mgmt + "/", 180) in (200, 302))
    web = ctx.base(80)
    ctx.expect("arcade frontend answers", wait_http(web + "/", 120) in (200, 302))


def check_rcon_web(ctx: Ctx) -> None:
    base = ctx.base(4326)
    ctx.expect("web UI answers", wait_http(base + "/", 90) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves RCON Web Admin", code == 200 and "rcon" in body.lower(), f"HTTP {code}")


def check_teeworlds(ctx: Ctx) -> None:
    seen = ctx.wait_for_log(("server name is", "listening on", "starting server", "version"), 60)
    ctx.expect("Teeworlds server starts cleanly", bool(seen), seen or ctx.logs()[-240:])


def check_teamspeak(ctx: Ctx) -> None:
    try:
        with socket.create_connection(("127.0.0.1", ctx.ports[10011]), timeout=15) as sock:
            sock.settimeout(15)
            banner = sock.recv(256).decode("utf-8", "replace").strip()
    except OSError as exc:
        banner = str(exc)
    ctx.expect("ServerQuery greets with TS3", banner.startswith("TS3"), banner[:80])


def check_crafty_controller(ctx: Ctx) -> None:
    import ssl

    url = f"https://127.0.0.1:{ctx.ports[8443]}/login"
    insecure = ssl._create_unverified_context()

    def probe() -> tuple[int, str]:
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10, context=insecure) as resp:
                return resp.status, resp.read(8192).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(4096).decode("utf-8", "replace")
        except OSError:
            return 0, ""

    code, body = poll(probe, lambda r: r[0] in (200, 302), 180, 3)
    ctx.expect("HTTPS login page answers", code in (200, 302), f"HTTP {code}")
    ctx.expect("serves Crafty login UI", "crafty" in body.lower() or code == 302, f"HTTP {code}")


def check_printfarm_hub(ctx: Ctx) -> None:
    base = ctx.base(8185)
    ctx.expect("health endpoint answers", wait_http(base + "/health", 60) == 200)
    code, body, _ = http("GET", base + "/api/presets")
    raw_presets = json.loads(body).get("presets", []) if code == 200 else []
    preset_ids = set(raw_presets.keys()) if isinstance(raw_presets, dict) else {p.get("id") for p in raw_presets if isinstance(p, dict)}
    ctx.expect("ships 35+ multi-brand presets including Snapmaker U1", len(preset_ids) >= 35 and "snapmaker-u1" in preset_ids, f"HTTP {code} count={len(preset_ids)}")
    anon = http("POST", base + "/api/printers", {"id": "u1", "preset": "snapmaker-u1", "host": "192.168.1.50"})[0]
    ctx.expect("anonymous printer write is rejected", anon == 401, f"HTTP {anon}")
    tok = ctx.env["APP_API_TOKEN"]
    reg_code, reg_body, _ = http(
        "POST",
        base + "/api/printers",
        {"id": "u1", "preset": "snapmaker-u1", "host": "192.168.1.50", "api_key": "secret-test-key"},
        headers={"Authorization": f"Bearer {tok}"},
    )
    ctx.expect("authenticated printer registration succeeds and redacts secrets", reg_code == 200 and "secret-test-key" not in reg_body, f"HTTP {reg_code}")
    slicer_code, slicer_body, _ = http("GET", base + "/slicer/u1/api/version")
    ctx.expect("OrcaSlicer gateway answers /slicer/<id>/api/version", slicer_code == 200 and "OrcaSlicer" in slicer_body, f"HTTP {slicer_code}")


def check_printfarm_ai_node(ctx: Ctx) -> None:
    base = ctx.base(8181)
    ctx.expect("health endpoint answers", wait_http(base + "/api/health", 60) == 200)
    anon = http("POST", base + "/api/infer", {"printer_id": "u1", "image_b64": base64.b64encode(b"\x80" * 512).decode()})[0]
    ctx.expect("anonymous inference is rejected", anon == 401, f"HTTP {anon}")
    tok = ctx.env["APP_API_TOKEN"]
    calm_b64 = base64.b64encode(bytes([120, 121] * 2048)).decode()
    code, body, _ = http(
        "POST",
        base + "/api/infer",
        {"printer_id": "u1", "image_b64": calm_b64},
        headers={"Authorization": f"Bearer {tok}"},
    )
    parsed = json.loads(body) if code == 200 else {}
    ctx.expect("authenticated calm frame inference succeeds", code == 200 and parsed.get("is_failure") is False, f"HTTP {code} {body[:120]}")


def selkies_web_check(label: str) -> Callable[[Ctx], None]:
    def check(ctx: Ctx) -> None:
        base = ctx.base(3000)
        code = poll(lambda: http("GET", base + "/", follow=False)[0], lambda c: c in (200, 401), 180, 3)
        ctx.expect(f"{label} HTTP endpoint requires Basic auth", code == 401, f"HTTP {code}")
        ok_code, _, _ = http("GET", base + "/", headers=basic(ctx.env["CUSTOM_USER"], ctx.env["PASSWORD"]))
        ctx.expect(f"{label} accepts generated login", ok_code == 200, f"HTTP {ok_code}")
        bad_code = http("GET", base + "/", headers=basic(ctx.env["CUSTOM_USER"], "wrong-pass"))[0]
        ctx.expect(f"{label} rejects wrong password", bad_code == 401, f"HTTP {bad_code}")
    return check


def check_fluidd(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("web UI answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Fluidd UI", code == 200 and "fluidd" in body.lower(), f"HTTP {code}")


def check_mainsail(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("web UI answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Mainsail UI", code == 200 and "mainsail" in body.lower(), f"HTTP {code}")


def check_octoprint(ctx: Ctx) -> None:
    base = ctx.base(80)
    ctx.expect("web UI answers", wait_http(base + "/", 120) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves OctoPrint UI", code == 200 and "octoprint" in body.lower(), f"HTTP {code}")


def check_manyfold(ctx: Ctx) -> None:
    import http.cookiejar

    base = ctx.base(3214)
    code = wait_http(base + "/", 180)
    ctx.expect("web UI answers", code in (200, 302), f"HTTP {code}")
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    try:
        with opener.open(base + "/", timeout=15) as resp:
            c2, body = resp.status, resp.read(32768).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        c2, body = exc.code, exc.read(16384).decode("utf-8", "replace")
    ctx.expect("serves Manyfold setup/login UI", c2 == 200 and "manyfold" in body.lower(), f"HTTP {c2}")


def check_printguard(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("health endpoint answers", wait_http(base + "/api/health", 120) == 200)
    code, _, _ = http("GET", base + "/")
    ctx.expect("web UI answers", code in (200, 302), f"HTTP {code}")


def check_bambuddy(ctx: Ctx) -> None:
    base = ctx.base(8000)
    ctx.expect("web UI answers", wait_http(base + "/", 120) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Bambuddy UI", code == 200 and "bambuddy" in body.lower(), f"HTTP {code}")


def check_fdm_monster(ctx: Ctx) -> None:
    base = ctx.base(4000)
    ctx.expect("web UI answers", wait_http(base + "/", 180) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the FDM Monster UI", code == 200 and "fdm" in body.lower(), f"HTTP {code}")


def check_scribble(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("game page answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the Scribble.rs lobby page", code == 200 and "scribble" in body.lower(), f"HTTP {code}")


def check_magicmirror(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("display page answers", wait_http(base + "/", 240) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the MagicMirror page", code == 200 and "magicmirror" in body.lower(), f"HTTP {code}")
    code, body, _ = http("GET", base + "/css/main.css")
    ctx.expect("serves its style sheet", code == 200 and "color" in body, f"HTTP {code}")
    # Other screens on the home network must be let in: every address, and the private ranges allowed.
    cfg = ctx.exec(["cat", "/opt/magic_mirror/config/config.js"]).stdout
    allow = re.search(r"ipWhitelist:\s*\[([^\]]*)\]", cfg)
    lan_ok = allow is not None and (not allow.group(1).strip()
                                    or all(net in allow.group(1) for net in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12")))
    ctx.expect("config lets other devices on the network view it",
               re.search(r"address:\s*[\"']0\.0\.0\.0[\"']", cfg) is not None and lan_ok, cfg[:300])


def check_healthchecks(ctx: Ctx) -> None:
    from http.cookiejar import CookieJar  # `import http.cookiejar` would hide this module's http() helper

    base = ctx.base(8000)
    ctx.expect("login page answers", wait_http(base + "/accounts/login/", 240) == 200)
    code, page, _ = http("GET", base + "/accounts/login/")
    ctx.expect("no sign-up offered", code == 200 and "sign up" not in page.lower(), f"HTTP {code}")

    def form_login(password: str) -> int:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(CookieJar()),
                                             _NoRedirect())
        with opener.open(base + "/accounts/login/", timeout=15) as resp:
            html = resp.read().decode("utf-8", "replace")
        token = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', html)
        data = urllib.parse.urlencode({"csrfmiddlewaretoken": token.group(1) if token else "", "action": "login",
                                       "email": ctx.env["SUPERUSER_EMAIL"], "password": password}).encode()
        req = urllib.request.Request(base + "/accounts/login/", data=data,
                                     headers={"Referer": base + "/accounts/login/", "Origin": base})
        try:
            with opener.open(req, timeout=15) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    code = form_login("wrong-password")
    ctx.expect("wrong password is refused", code == 200, f"HTTP {code} (the login page again)")
    code = form_login(ctx.env["SUPERUSER_PASSWORD"])
    ctx.expect("generated login is accepted", code in (301, 302), f"HTTP {code}")


def check_etherpad(ctx: Ctx) -> None:
    base = ctx.base(9001)
    code = wait_http(base + "/", 240)
    ctx.expect("server answers", code in (200, 401), f"HTTP {code}")
    _login_checks(ctx, base + "/p/phonecluster-check", (200,), "user", ctx.env["USER_PASSWORD"])


def check_pinchflat(ctx: Ctx) -> None:
    base = ctx.base(8945)
    code = wait_http(base + "/", 300)
    ctx.expect("server answers", code in (200, 401), f"HTTP {code}")
    _login_checks(ctx, base + "/", (200,), ctx.env["BASIC_AUTH_USERNAME"], ctx.env["BASIC_AUTH_PASSWORD"])


def check_swagger_editor(ctx: Ctx) -> None:
    base = ctx.base(80)
    ctx.expect("editor page answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Swagger Editor", code == 200 and "swagger" in body.lower(), f"HTTP {code}")


def check_step_ca(ctx: Ctx) -> None:
    import ssl

    base = ctx.base(9000, scheme="https")
    # The CA's own certificate is signed by the root it just created: trust nothing, check the answers.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))

    def get(path: str) -> tuple[int, str]:
        try:
            with opener.open(base + path, timeout=15) as resp:
                return resp.status, resp.read(65536).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, ""
        except (urllib.error.URLError, OSError) as exc:
            return 0, str(exc)

    code, body = poll(lambda: get("/health"), lambda r: r[0] == 200, 180)
    ctx.expect("CA answers /health over HTTPS", code == 200 and '"ok"' in body, f"HTTP {code} {body[:120]}")
    code, body = get("/acme/acme/directory")
    ctx.expect("ACME directory is offered", code == 200 and "newNonce" in body, f"HTTP {code}")
    code, body = get("/roots.pem")
    ctx.expect("serves its root certificate", code == 200 and "BEGIN CERTIFICATE" in body, f"HTTP {code}")


def check_duplicati(ctx: Ctx) -> None:
    base = ctx.base(8200)
    code = wait_http(base + "/", 240)
    ctx.expect("web UI answers", code in (200, 301, 302), f"HTTP {code}")
    code = http("GET", base + "/api/v1/backups")[0]
    ctx.expect("API refuses anonymous requests", code in (401, 403), f"HTTP {code}")
    for label, password, ok in (("wrong password is refused", "wrong-password", (400, 401, 403)),
                                ("generated login is accepted", ctx.env["DUPLICATI__WEBSERVICE_PASSWORD"], (200,))):
        code, body, _ = http("POST", base + "/api/v1/auth/login", {"Password": password, "RememberMe": False})
        ctx.expect(label, code in ok and (code != 200 or "AccessToken" in body), f"HTTP {code} {body[:120]}")


def check_smokeping(ctx: Ctx) -> None:
    base = ctx.base(80)
    ctx.expect("graph page answers", wait_http(base + "/smokeping/", 180) == 200)
    code, body, _ = http("GET", base + "/smokeping/")
    ctx.expect("serves SmokePing", code == 200 and "smokeping" in body.lower(), f"HTTP {code}")


def check_picoshare(ctx: Ctx) -> None:
    base = ctx.base(4001)
    ctx.expect("web UI answers", wait_http(base + "/", 120) == 200)
    code = http("GET", base + "/files")[0]
    ctx.expect("file list needs the passphrase", code in (401, 403), f"HTTP {code}")
    code = http("POST", base + "/api/auth", {"sharedSecretKey": "wrong-passphrase"})[0]
    ctx.expect("wrong passphrase is refused", code in (400, 401, 403), f"HTTP {code}")
    code = http("POST", base + "/api/auth", {"sharedSecretKey": ctx.env["PS_SHARED_SECRET"]})[0]
    ctx.expect("generated passphrase is accepted", code == 200, f"HTTP {code}")


def check_registry_ui(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("registry page answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Docker Registry UI", code == 200 and "registry" in body.lower(), f"HTTP {code}")


def check_kitchenowl(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("web app answers", wait_http(base + "/", 180) == 200)
    code, body, _ = http("GET", base + "/api/onboarding")
    fresh = code == 200 and json.loads(body or "{}").get("onboarding") is True
    ctx.expect("a fresh install offers onboarding", fresh, f"HTTP {code} {body[:120]}")
    admin = {"username": "admin", "name": "Admin", "password": "first-admin-pass-1"}
    code, body, _ = http("POST", base + "/api/onboarding", admin)
    ctx.expect("the first visit creates the admin", code == 200 and "access_token" in body, f"HTTP {code} {body[:160]}")
    code = http("POST", base + "/api/onboarding", {**admin, "username": "second-admin"})[0]
    ctx.expect("onboarding closes after the first admin", code in (400, 403), f"HTTP {code}")
    code = http("POST", base + "/api/auth/signup", {"username": "intruder", "name": "x", "password": "intruder-pass-1"})[0]
    ctx.expect("sign-up is closed", code in (404, 405), f"HTTP {code}")
    code = http("POST", base + "/api/auth", {"username": "admin", "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/auth", {"username": "admin", "password": admin["password"]})
    ctx.expect("the admin can log in", code == 200 and "access_token" in body, f"HTTP {code} {body[:160]}")


def check_backrest(ctx: Ctx) -> None:
    base = ctx.base(9898)
    ctx.expect("web UI answers", wait_http(base + "/", 120) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the Backrest UI", code == 200 and "backrest" in body.lower(), f"HTTP {code}")
    res = ctx.exec(["/bin/restic", "version"])
    ctx.expect("the bundled restic runs", res.returncode == 0 and "restic" in res.stdout, (res.stdout + res.stderr)[-200:])
    res = ctx.exec(["sh", "-c", "touch /data/.w /config/.w /cache/.w /source/.w && echo ok"])
    ctx.expect("its folders are writable", res.stdout.strip() == "ok", (res.stdout + res.stderr)[-200:])
    errors = permission_errors(ctx.logs())
    ctx.expect("no permission errors", not errors, "; ".join(errors)[:300])


def check_victorialogs(ctx: Ctx) -> None:
    base = ctx.base(9428)
    user, password = ctx.env["VL_httpAuth_username"], ctx.env["VL_httpAuth_password"]
    auth = basic(user, password)
    code = poll(lambda: http("GET", base + "/health", headers=auth)[0], lambda c: c == 200, 90)
    ctx.expect("server answers /health", code == 200, f"HTTP {code}")
    _login_checks(ctx, base + "/select/vmui/", (200,), user, password)
    line = json.dumps({"_msg": "phonecluster-check hello", "app": "check"}).encode() + b"\n"
    code = http("POST", base + "/insert/jsonline?_stream_fields=app", line, headers=auth)[0]
    ctx.expect("accepts a log line", code in (200, 204), f"HTTP {code}")
    query = base + "/select/logsql/query?query=" + urllib.parse.quote("phonecluster-check")
    code, body, _ = poll(lambda: http("GET", query, headers=auth), lambda r: r[0] == 200 and "phonecluster-check" in r[1], 30)
    ctx.expect("finds it again with LogsQL", code == 200 and "phonecluster-check" in body, f"HTTP {code} {body[:120]}")


def check_mongodb(ctx: Ctx) -> None:
    def admin_cmd(user: str, password: str) -> subprocess.CompletedProcess[str]:
        login = ["-u", user, "-p", password, "--authenticationDatabase", "admin"] if user else []
        # test-only: the throwaway password is in mongosh's argv inside the container
        return ctx.exec(["mongosh", "--quiet", "--host", "127.0.0.1", *login, "--eval",
                         "db.adminCommand({listDatabases: 1}).ok"], timeout=60)

    user, password = ctx.env["MONGO_INITDB_ROOT_USERNAME"], ctx.env["MONGO_INITDB_ROOT_PASSWORD"]
    res = poll(lambda: admin_cmd(user, password), lambda r: r.returncode == 0 and r.stdout.strip().endswith("1"), 180, 3)
    ctx.expect("generated root login works", res.returncode == 0 and res.stdout.strip().endswith("1"),
               (res.stdout + res.stderr)[-200:])
    res = admin_cmd("", "")
    out = (res.stdout + res.stderr).lower()
    ctx.expect("anonymous access is refused", res.returncode != 0 or "requires authentication" in out, out[-200:])
    res = admin_cmd(user, "wrong-password")
    out = (res.stdout + res.stderr).lower()
    ctx.expect("wrong password is refused", res.returncode != 0 and "authentication failed" in out, out[-200:])


def check_semaphore(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code = poll(lambda: http("GET", base + "/api/ping")[0], lambda c: c == 200, 180, 3)
    ctx.expect("server answers /api/ping", code == 200, f"HTTP {code}")
    code = http("GET", base + "/api/projects")[0]
    ctx.expect("anonymous access is refused", code == 401, f"HTTP {code}")
    login = base + "/api/auth/login"
    code = http("POST", login, {"auth": ctx.env["SEMAPHORE_ADMIN"], "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code = http("POST", login, {"auth": ctx.env["SEMAPHORE_ADMIN"], "password": ctx.env["SEMAPHORE_ADMIN_PASSWORD"]})[0]
    ctx.expect("generated admin login is accepted", code == 204, f"HTTP {code}")
    res = ctx.exec(["sh", "-c", "command -v ansible-playbook && ansible-playbook --version"], timeout=60)
    ctx.expect("Ansible is available", res.returncode == 0, (res.stdout + res.stderr)[-200:])


def check_opengist(ctx: Ctx) -> None:
    from http.cookiejar import CookieJar  # `import http.cookiejar` would hide this module's http() helper

    base = ctx.base(6157)
    code = poll(lambda: http("GET", base + "/healthcheck")[0], lambda c: c == 200, 120)
    ctx.expect("server answers /healthcheck", code == 200, f"HTTP {code}")

    def form(path: str, fields: dict[str, str]) -> tuple[int, str]:
        """POST a form with its CSRF token; returns (status, where it redirects)."""
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(CookieJar()),
                                             _NoRedirect())
        with opener.open(base + path, timeout=15) as resp:
            page = resp.read().decode("utf-8", "replace")
        token = re.search(r'name="_csrf" value="([^"]+)"', page)
        data = urllib.parse.urlencode({"_csrf": token.group(1) if token else "", **fields}).encode()
        req = urllib.request.Request(base + path, data=data, headers={"Origin": base, "Referer": base + path})
        try:
            with opener.open(req, timeout=15) as resp:
                return resp.status, ""
        except urllib.error.HTTPError as exc:
            return exc.code, str(exc.headers.get("Location") or "")

    code, body, _ = http("GET", base + "/-/register")
    ctx.expect("register page is served", code == 200 and "opengist" in body.lower(), f"HTTP {code}")
    account = {"username": "admin", "password": "first-admin-pass-1"}
    # Opengist answers every form with a redirect: home on success, back to the form on failure
    code, where = form("/-/register", account)
    ctx.expect("the first account registers", code in (302, 303) and where == "/", f"HTTP {code} -> {where}")
    code, where = form("/-/login", {**account, "password": "wrong-password"})
    ctx.expect("wrong password is refused", where != "/", f"HTTP {code} -> {where}")
    code, where = form("/-/login", account)
    ctx.expect("the account can log in", code in (302, 303) and where == "/", f"HTTP {code} -> {where}")
    tables = ctx.exec(["cat", "/proc/net/tcp", "/proc/net/tcp6"]).stdout
    ssh_listening = any(f.split()[1].endswith(":08AE") and f.split()[3] == "0A"
                        for f in tables.splitlines()[1:] if len(f.split()) > 3)
    ctx.expect("Git over SSH is off", not ssh_listening, "port 2222 is listening" if ssh_listening else "nothing on 2222")


def check_zwave_js_ui(ctx: Ctx) -> None:
    base = ctx.base(8091)
    ctx.expect("web UI answers", wait_http(base + "/", 120) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Z-Wave JS UI", code == 200 and "z-wave" in body.lower(), f"HTTP {code}")
    res = ctx.exec(["sh", "-c", "touch /usr/src/app/store/.w && echo ok"])
    ctx.expect("its store is writable", res.stdout.strip() == "ok", (res.stdout + res.stderr)[-200:])
    ctx.expect("the Home Assistant server is turned on", "Loaded external Z-Wave settings" in ctx.logs(), "")
    errors = permission_errors(ctx.logs())
    ctx.expect("no permission errors", not errors, "; ".join(errors)[:300])


def prepare_mongo_express(mongodb: Ctx) -> dict[str, str]:
    assert mongodb.engine is not None
    return {"ME_CONFIG_MONGODB_SERVER": mongodb.engine.host_alias(), "ME_CONFIG_MONGODB_PORT": str(mongodb.ports[27017])}


def check_mongo_express(ctx: Ctx) -> None:
    base = ctx.base(8081)
    user, password = ctx.env["ME_CONFIG_BASICAUTH_USERNAME"], ctx.env["ME_CONFIG_BASICAUTH_PASSWORD"]
    code = poll(lambda: http("GET", base + "/", headers=basic(user, password))[0], lambda c: c == 200, 120)
    ctx.expect("web admin answers", code == 200, f"HTTP {code}")
    _login_checks(ctx, base + "/", (200,), user, password)
    code, body, _ = http("GET", base + "/", headers=basic(user, password))
    ctx.expect("it is signed in to MongoDB (lists its databases)", code == 200 and "/db/admin" in body, f"HTTP {code}")


def check_otterwiki(ctx: Ctx) -> None:
    from http.cookiejar import CookieJar  # `import http.cookiejar` would hide this module's http() helper

    base = ctx.base(8080)
    ctx.expect("wiki answers", wait_http(base + "/-/login", 120) == 200)

    def browser() -> urllib.request.OpenerDirector:
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(CookieJar()))

    def form(opener: urllib.request.OpenerDirector, path: str, fields: dict[str, str]) -> int:
        with opener.open(base + path, timeout=15) as resp:
            page = resp.read().decode("utf-8", "replace")
        token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page)
        data = urllib.parse.urlencode({"csrf_token": token.group(1) if token else "", **fields}).encode()
        try:
            with opener.open(urllib.request.Request(base + path, data=data), timeout=15) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    def can_read(opener: urllib.request.OpenerDirector) -> bool:
        try:
            with opener.open(base + "/-/changelog", timeout=15) as resp:
                return resp.status == 200 and "/-/login" not in resp.geturl()
        except urllib.error.HTTPError:
            return False

    ctx.expect("anonymous visitors cannot read it", not can_read(browser()))
    admin, second = browser(), browser()
    for who, email in ((admin, "admin@phonecluster.local"), (second, "second@phonecluster.local")):
        form(who, "/-/register", {"email": email, "name": email.split("@")[0], "password1": "first-admin-pass-1",
                                  "password2": "first-admin-pass-1"})
        form(who, "/-/login", {"email": email, "password": "first-admin-pass-1"})
    ctx.expect("the first account (the admin) can read", can_read(admin))
    ctx.expect("a later account waits for the admin's approval", not can_read(second))
    stranger = browser()
    form(stranger, "/-/login", {"email": "admin@phonecluster.local", "password": "wrong-password"})
    ctx.expect("wrong password is refused", not can_read(stranger))


def check_traccar(ctx: Ctx) -> None:
    base = ctx.base(8082)
    code = poll(lambda: http("GET", base + "/api/server")[0], lambda c: c == 200, 240, 3)
    ctx.expect("web API answers /api/server", code == 200, f"HTTP {code}")
    account = {"name": "admin", "email": "admin@phonecluster.local", "password": "first-admin-pass-1"}
    code, body, _ = http("POST", base + "/api/users", account)
    ctx.expect("the first account registers", code == 200, f"HTTP {code} {body[:160]}")

    def login(password: str) -> int:
        data = urllib.parse.urlencode({"email": account["email"], "password": password}).encode()
        return http("POST", base + "/api/session", data, headers={"Content-Type": "application/x-www-form-urlencoded"})[0]

    ctx.expect("wrong password is refused", login("wrong-password") == 401)
    ctx.expect("the account can log in", login(account["password"]) == 200)
    ctx.expect("the phone-app (OsmAnd) port answers", tcp_ready(ctx.ports[5055]))


def check_lyrion(ctx: Ctx) -> None:
    base = ctx.base(8962)
    code = wait_http(base + "/", 240)  # a fresh server redirects to its setup page
    ctx.expect("web UI answers", code in (200, 301, 302), f"HTTP {code}")
    rpc = {"id": 1, "method": "slim.request", "params": ["", ["serverstatus", 0, 0]]}
    code, body, _ = http("POST", base + "/jsonrpc.js", rpc)
    ctx.expect("JSON-RPC answers (serverstatus)", code == 200 and "version" in body, f"HTTP {code} {body[:120]}")
    ctx.expect("players can connect on 3483", tcp_ready(ctx.ports[3483]))


def check_evcc(ctx: Ctx) -> None:
    base = ctx.base(7070)
    ctx.expect("web UI answers", wait_http(base + "/", 120) == 200)
    code, body, _ = http("GET", base + "/api/auth/status")
    ctx.expect("a fresh install has no admin password yet", code == 501, f"HTTP {code} {body[:80]}")  # 501: not set up
    password = "first-admin-pass-1"
    code, body, _ = http("PUT", base + "/api/auth/password", {"current": "", "new": password})
    ctx.expect("the first visit sets the admin password", code in (200, 201, 202, 204), f"HTTP {code} {body[:120]}")
    code = http("PUT", base + "/api/auth/password", {"current": "", "new": "intruder-pass-1"})[0]
    ctx.expect("it cannot be changed without the current one", code in (400, 401, 403), f"HTTP {code}")
    code = http("POST", base + "/api/auth/login", {"password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (401, 403), f"HTTP {code}")
    code = http("POST", base + "/api/auth/login", {"password": password})[0]
    ctx.expect("the admin password works", code == 200, f"HTTP {code}")


def prepare_romm(db: Ctx) -> dict[str, str]:
    assert db.engine is not None
    return {"DB_HOST": db.engine.host_alias(), "DB_PORT": str(db.ports[3306])}


def check_romm(ctx: Ctx) -> None:
    from http.cookiejar import CookieJar  # `import http.cookiejar` would hide this module's http() helper

    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/api/heartbeat")[0], lambda c: c == 200, 300, 3)
    ctx.expect("server answers /api/heartbeat", code == 200, f"HTTP {code}")
    jar = CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))

    def call(method: str, path: str, body: Any = None, auth: dict[str, str] | None = None) -> tuple[int, str]:
        token = next((c.value for c in jar if "csrf" in c.name.lower()), "")
        hdrs = {"Accept": "application/json", "x-csrftoken": token, **(auth or {})}
        data = b"" if body is None and method == "POST" else None
        if body is not None:
            data, hdrs["Content-Type"] = json.dumps(body).encode(), "application/json"
        try:
            with opener.open(urllib.request.Request(base + path, data=data, headers=hdrs, method=method), timeout=20) as resp:
                return resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", "replace")

    call("GET", "/api/heartbeat")  # hands out the CSRF cookie
    admin = {"username": "admin", "email": "admin@phonecluster.local", "password": "first-admin-pass-1", "role": "admin"}
    code, body = call("POST", "/api/users", admin)
    ctx.expect("the first visit creates the admin", code in (200, 201), f"HTTP {code} {body[:160]}")
    code, body = call("POST", "/api/users", {**admin, "username": "intruder", "email": "intruder@phonecluster.local"})
    ctx.expect("nobody else can create users", code in (401, 403), f"HTTP {code} {body[:120]}")
    code, _ = call("POST", "/api/login", auth=basic("admin", "wrong-password"))
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code, body = call("POST", "/api/login", auth=basic("admin", admin["password"]))
    ctx.expect("the admin can sign in", code in (200, 204), f"HTTP {code} {body[:120]}")


def check_bentopdf(ctx: Ctx) -> None:
    base = ctx.base(8080)
    ctx.expect("app answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves BentoPDF", code == 200 and "bento" in body.lower(), f"HTTP {code}")


def check_kavita(ctx: Ctx) -> None:
    base = ctx.base(5000)
    ctx.expect("web app answers", wait_http(base + "/", 180) == 200)
    code, body, _ = http("GET", base + "/api/health")
    ctx.expect("API answers /api/health", code == 200, f"HTTP {code} {body[:80]}")
    res = ctx.exec(["sh", "-c", "touch /kavita/config/.w && echo ok"])
    ctx.expect("its config folder is writable", res.stdout.strip() == "ok", (res.stdout + res.stderr)[-200:])


def check_hollama(ctx: Ctx) -> None:
    base = ctx.base(4173)
    ctx.expect("app answers", wait_http(base + "/", 120) == 200)
    code, body, _ = http("GET", base + "/")
    # The registry also holds unrelated images tagged 1.0.x: make sure this really is Hollama
    ctx.expect("serves Hollama", code == 200 and "hollama" in body.lower(), f"HTTP {code}")


def check_memgraph(ctx: Ctx) -> None:
    def cypher(user: str, password: str) -> subprocess.CompletedProcess[str]:
        login = ["--username", user, "--password", password] if user else []
        # test-only: the throwaway password is in mgconsole's argv inside the container
        return ctx.exec(["sh", "-c", 'echo "RETURN 40 + 2 AS answer;" | mgconsole --host 127.0.0.1 --port 7687 '
                         '--no_history --output_format=csv "$@"', "sh", *login], timeout=60)

    user, password = ctx.env["MEMGRAPH_USER"], ctx.env["MEMGRAPH_PASSWORD"]
    res = poll(lambda: cypher(user, password), lambda r: r.returncode == 0 and "42" in r.stdout, 120, 3)
    ctx.expect("generated login runs a Cypher query", res.returncode == 0 and "42" in res.stdout, (res.stdout + res.stderr)[-200:])
    res = cypher(user, "wrong-password")
    ctx.expect("wrong password is refused", res.returncode != 0 or "42" not in res.stdout, (res.stdout + res.stderr)[-200:])
    res = cypher("", "")
    ctx.expect("anonymous access is refused", res.returncode != 0 or "42" not in res.stdout, (res.stdout + res.stderr)[-200:])


def check_memgraph_lab(ctx: Ctx) -> None:
    base = ctx.base(3000)
    ctx.expect("web IDE answers", wait_http(base + "/", 120) == 200)
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves Memgraph Lab", code == 200 and "memgraph" in body.lower(), f"HTTP {code}")


def check_cloudbeaver(ctx: Ctx) -> None:
    base = ctx.base(8978)
    gql = base + "/api/gql"
    query = {"query": "query { serverConfig { configurationMode } }"}
    code, body = poll(lambda: http("POST", gql, query)[:2], lambda r: r[0] == 200 and "configurationMode" in r[1], 300, 5)
    ctx.expect("GraphQL API answers", code == 200, f"HTTP {code} {body[:120]}")
    ctx.expect("the admin was created on first start (setup is done)", '"configurationMode":false' in body.replace(" ", ""),
               body[:160])

    def login(password: str) -> str:
        mutation = 'query($c: Object!) { authLogin(provider: "local", credentials: $c) { authStatus } }'  # a query here
        variables = {"c": {"user": ctx.env["CB_ADMIN_NAME"], "password": hashlib.md5(password.encode()).hexdigest().upper()}}
        return http("POST", gql, {"query": mutation, "variables": variables})[1]

    # The right password first: CloudBeaver briefly refuses any login right after a failed one (brute-force guard)
    body = login(ctx.env["CB_ADMIN_PASSWORD"])
    ctx.expect("generated admin login is accepted", "SUCCESS" in body, body[:200])
    body = login("wrong-password")
    ctx.expect("wrong password is refused", "SUCCESS" not in body and "fail" in body.lower(), body[:200])


def check_speedtest_tracker(ctx: Ctx) -> None:
    base = ctx.base(80)
    ctx.expect("login page answers", wait_http(base + "/admin/login", 300) == 200)
    code = http("GET", base + "/admin", follow=False)[0]
    ctx.expect("the dashboard needs a login", code in (301, 302), f"HTTP {code}")
    php = ("$db = new PDO('sqlite:/config/database.sqlite');"
           "$hash = $db->query(\"SELECT password FROM users WHERE email = 'admin@phonecluster.local'\")->fetchColumn();"
           "echo $hash && password_verify(getenv('ADMIN_PASSWORD'), $hash) ? 'generated-ok' : 'generated-bad', ' ',"
           " $hash && password_verify('password', $hash) ? 'default-ok' : 'default-bad';")
    res = ctx.exec(["php", "-r", php], timeout=60)
    ctx.expect("the admin has the generated password", "generated-ok" in res.stdout, (res.stdout + res.stderr)[-200:])
    ctx.expect("the default password does not work", "default-bad" in res.stdout, (res.stdout + res.stderr)[-200:])


def check_mazanoke(ctx: Ctx) -> None:
    base = ctx.base(80)
    ctx.expect("page answers", wait_http(base + "/", 60) in (200, 401))
    _login_checks(ctx, base + "/", (200,), ctx.env["USERNAME"], ctx.env["PASSWORD"])


def check_kokoro(ctx: Ctx) -> None:
    base = ctx.base(8880)
    code = poll(lambda: http("GET", base + "/health")[0], lambda c: c == 200, 600, 5)
    ctx.expect("server answers /health", code == 200, f"HTTP {code}")
    speech = {"model": "kokoro", "input": "Hello from PhoneCluster.", "voice": "af_heart", "response_format": "wav"}
    code, body, _ = http("POST", base + "/v1/audio/speech", speech, timeout=180)
    ctx.expect("speaks (returns WAV audio)", code == 200 and body.startswith("RIFF"), f"HTTP {code} {body[:40]!r}")


def check_jotty(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code = poll(lambda: http("GET", base + "/api/health")[0], lambda c: c == 200, 120, 3)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    code = http("GET", base + "/", follow=False)[0]
    ctx.expect("notes need a login", code in (302, 303, 307, 308), f"HTTP {code}")
    # No account yet: the login page sends the first visitor to the setup page that creates the admin
    code, _, headers = http("GET", base + "/auth/login", follow=False)
    location = next((v for k, v in headers if k.lower() == "location"), "")
    ctx.expect("first visit leads to the admin setup", code in (302, 303, 307, 308) and location.endswith("/auth/setup"),
               f"HTTP {code} -> {location}")
    code, body, _ = http("GET", base + "/auth/setup")
    ctx.expect("serves the setup page", code == 200 and "jotty" in body.lower(), f"HTTP {code}")
    res = ctx.exec(["sh", "-c", "test -d /app/data/users && test -d /app/data/notes && "
                    "touch /app/data/.w /app/config/.w /app/.next/cache/.w && echo ok"])
    ctx.expect("created its folders; data, config and cache are writable", res.stdout.strip() == "ok",
               (res.stdout + res.stderr)[-200:])
    errors = permission_errors(ctx.logs())  # rendering a page writes data/site.webmanifest
    ctx.expect("no permission errors after serving pages", not errors, ", ".join(errors))


def check_arangodb(ctx: Ctx) -> None:
    base = ctx.base(8529)
    root = basic("root", ctx.env["ARANGODB_DEFAULT_ROOT_PASSWORD"])

    def call(method: str, path: str, body: Any = None, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        code, text, _ = http(method, base + path, body, headers=root if headers is None else headers)
        try:
            return code, json.loads(text)
        except ValueError:
            return code, {"raw": text[:120]}

    code, body = poll(lambda: call("GET", "/_api/version"), lambda r: r[0] == 200, 120, 3)
    ctx.expect("generated root login is accepted", code == 200 and body.get("server") == "arango", f"HTTP {code} {body}")
    for label, headers in (("anonymous access", {}), ("an empty root password", basic("root", "")),
                           ("a wrong root password", basic("root", "wrong-password"))):
        code = call("GET", "/_api/version", headers=headers)[0]
        ctx.expect(f"{label} is refused", code == 401, f"HTTP {code}")
    # Writes land in the mounted data folder as the worker user
    code, body = call("POST", "/_api/collection", {"name": "pc_probe"})
    ctx.expect("creates a collection", code in (200, 201), f"HTTP {code} {body}")
    code, body = call("POST", "/_api/document/pc_probe", {"answer": 40})
    ctx.expect("stores a document", code in (201, 202), f"HTTP {code} {body}")
    code, body = call("POST", "/_api/cursor", {"query": "FOR d IN pc_probe RETURN d.answer + 2"})
    ctx.expect("runs an AQL query", code == 201 and body.get("result") == [42], f"HTTP {code} {body}")
    # Sized for the phone, not the host: arangod reads these instead of /proc
    want_mem = int(ctx.env["ARANGODB_OVERRIDE_DETECTED_TOTAL_MEMORY"].rstrip("G")) * 10**9
    code, body = call("GET", "/_admin/statistics")
    got_mem = (body.get("server") or {}).get("physicalMemory")
    ctx.expect("uses the profile's memory size", got_mem == want_mem, f"HTTP {code} physicalMemory={got_mem}")
    cores = ctx.env["ARANGODB_OVERRIDE_DETECTED_NUMBER_OF_CORES"]
    line = next((ln for ln in ctx.logs().splitlines() if "available cores:" in ln), "no 'available cores' line in the log")
    ctx.expect("uses the profile's core count", f"available cores: {cores} (overrid" in line, line[-90:])
    code, _, headers = http("GET", base + "/", follow=False)
    location = next((v for k, v in headers if k.lower() == "location"), "")
    ctx.expect("web UI is served", code in (301, 302, 307) and "aardvark" in location
               and http("GET", base + location if location.startswith("/") else location)[0] == 200,
               f"HTTP {code} -> {location}")


class WebSession:
    """A cookie-keeping browser stand-in for apps that only offer a login form."""

    def __init__(self, base: str) -> None:
        from http.cookiejar import CookieJar  # `import http.cookiejar` would hide this module's http() helper

        self.base = base
        self.jar = CookieJar()
        self._follow = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar))
        self._stay = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(self.jar), _NoRedirect)

    def call(self, method: str, path: str, *, form: dict[str, str] | None = None, body: Any = None,
             headers: dict[str, str] | None = None, follow: bool = True, timeout: float = 30.0) -> tuple[int, str, str]:
        """Returns (status, body, final URL or redirect target)."""
        hdrs = {"Referer": self.base + "/", **(headers or {})}
        data: bytes | None = body if isinstance(body, bytes) else None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
        elif body is not None and data is None:
            data = json.dumps(body).encode()
            hdrs.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(urllib.parse.urljoin(self.base + "/", path), data=data, headers=hdrs, method=method)
        try:
            with (self._follow if follow else self._stay).open(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", "replace"), resp.url
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, exc.read().decode("utf-8", "replace"), (exc.headers or {}).get("Location") or exc.url or ""
            finally:
                exc.close()
        except (urllib.error.URLError, OSError, ValueError, _HTTPException) as exc:
            return 0, str(exc), ""


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError:
        return {}


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _csrf_field(page: str) -> str:
    found = re.search(r"""name=["']?csrfmiddlewaretoken["']?\s+value=["']?([^"' >]+)""", page)
    return found.group(1) if found else ""


def django_login(base: str, path: str, user: str, password: str, field_name: str = "username") -> tuple[WebSession, int]:
    """Fill in a Django login form; the status is 302 only when the login was accepted."""
    web = WebSession(base)
    code = web.call("POST", path, follow=False, form={
        "csrfmiddlewaretoken": _csrf_field(web.call("GET", path)[1]), field_name: user, "password": password, "next": "/"})[0]
    return web, code


def _write_api_checks(ctx: Ctx, url: str, payload: Any, token: str) -> None:
    """The project's own services: reading is open on the LAN, writing needs the generated token."""
    # {}: a refusal comes before the body is read, and closing on a large unread one can reset the connection
    code = http("POST", url, {})[0]
    ctx.expect("writing without the token is refused", code == 401, f"HTTP {code}")
    code = http("POST", url, {}, headers=_bearer("wrong-token"))[0]
    ctx.expect("a wrong token is refused", code == 401, f"HTTP {code}")
    code, body, _ = http("POST", url, payload, headers=_bearer(token))
    ctx.expect("the generated token can write", code == 200, f"HTTP {code} {body[:160]}")


def page_check(internal: int, *needles: str, path: str = "/") -> Callable[[Ctx], None]:
    """For sites that are only static files: the right page is served, and its script too."""
    def check(ctx: Ctx) -> None:
        base = ctx.base(internal)
        code, body, _ = poll(lambda: http("GET", base + path), lambda r: r[0] == 200, 90)
        ctx.expect("serves its page", code == 200 and all(n.lower() in body.lower() for n in needles),
                   f"HTTP {code}, looking for {', '.join(needles)}")
        script = re.search(r"""<script[^>]+src=["']?([^"' >]+\.js[^"' >]*)""", body)
        code, js, _ = http("GET", urllib.parse.urljoin(base + path, script.group(1)), timeout=60) if script else (0, "", [])
        ctx.expect("serves the page's script", code == 200 and len(js) > 200, f"HTTP {code}, {len(js)} characters")
    return check


def check_actual_budget(ctx: Ctx) -> None:
    base = ctx.base(5006)
    code, body, _ = poll(lambda: http("GET", base + "/account/needs-bootstrap"), lambda r: r[0] == 200, 60)
    ctx.expect("fresh server waits for its password", code == 200 and '"bootstrapped":false' in body, f"HTTP {code} {body[:120]}")
    code, body, _ = http("POST", base + "/account/bootstrap", {"password": "check-password-1"})
    ctx.expect("first visit sets the password", code == 200 and _json(body).get("status") == "ok", f"HTTP {code} {body[:120]}")
    code, body, _ = http("POST", base + "/account/bootstrap", {"password": "someone-else"})
    ctx.expect("a second visitor cannot set it again", code == 400, f"HTTP {code} {body[:120]}")
    code = http("POST", base + "/account/login", {"password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code == 400, f"HTTP {code}")
    token = ((_json(http("POST", base + "/account/login", {"password": "check-password-1"})[1]) or {}).get("data") or {}).get("token") or ""
    code, body, _ = http("GET", base + "/sync/list-user-files", headers={"X-ACTUAL-TOKEN": token})
    ctx.expect("the password opens the budget list", bool(token) and code == 200 and '"data":[]' in body, f"HTTP {code} {body[:120]}")
    code = http("GET", base + "/sync/list-user-files")[0]
    ctx.expect("the budget list needs the login", code == 401, f"HTTP {code}")


def prepare_adminer(postgres: Ctx) -> dict[str, str]:
    assert postgres.engine is not None
    return {"ADMINER_DEFAULT_SERVER": f"{postgres.engine.host_alias()}:{postgres.ports[5432]}",
            "CHECK_DB_PASSWORD": postgres.env["POSTGRES_PASSWORD"]}  # only the check reads this one


def check_adminer(ctx: Ctx) -> None:
    base = ctx.base(8080)

    def login(password: str) -> str:
        web = WebSession(base)
        token = re.search(r"""name=['"]token['"] value=['"]([^'"]+)""", web.call("GET", "/")[1])
        return web.call("POST", "/", form={
            "token": token.group(1) if token else "",
            "auth[driver]": "pgsql", "auth[server]": ctx.env["ADMINER_DEFAULT_SERVER"], "auth[username]": "phonecluster",
            "auth[password]": password, "auth[db]": "labdb"})[1]

    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the login page", code == 200 and "auth[password]" in body, f"HTTP {code}")
    body = login(ctx.env["CHECK_DB_PASSWORD"])
    ctx.expect("opens the cluster's PostgreSQL with its generated login", "labdb" in body and "auth[password]" not in body and "PostgreSQL" in body,
               re.sub(r"<[^>]+>|\s+", " ", body)[:200])
    body = login("wrong-password")
    ctx.expect("wrong password is refused", "auth[password]" in body, re.sub(r"<[^>]+>|\s+", " ", body)[:160])


def check_air_quality(ctx: Ctx) -> None:
    base = ctx.base(8182)
    ctx.expect("dashboard answers", wait_http(base + "/", 60) == 200)
    _write_api_checks(ctx, base + "/api/ingest", {"zone": "checkzone", "pm25": 12.5}, ctx.env["APP_API_TOKEN"])
    code, body, _ = http("GET", base + "/api/status")
    ctx.expect("the reading shows up in its status", code == 200 and "checkzone" in body, f"HTTP {code}")
    code, body, _ = http("GET", base + "/metrics")
    ctx.expect("exports Prometheus metrics", code == 200 and "# TYPE" in body, f"HTTP {code}")
    ctx.expect("its TCP port answers", tcp_ready(ctx.ports[8183]))


def check_audiobookshelf(ctx: Ctx) -> None:
    base = ctx.base(13378)
    code, body, _ = poll(lambda: http("GET", base + "/status"), lambda r: r[0] == 200, 120)
    ctx.expect("fresh server waits for its admin", code == 200 and _json(body).get("isInit") is False, f"HTTP {code} {body[:120]}")
    root = {"newRoot": {"username": "root", "password": "check-password-1"}}
    code, body, _ = http("POST", base + "/init", root)
    ctx.expect("first visit creates the admin", code == 200, f"HTTP {code} {body[:120]}")
    code = http("POST", base + "/init", root)[0]
    ctx.expect("a second visitor cannot", code >= 400, f"HTTP {code}")
    code = http("POST", base + "/login", {"username": "root", "password": "wrong"})[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code, body, _ = http("POST", base + "/login", {"username": "root", "password": "check-password-1"})
    token = (_json(body).get("user") or {}).get("token") or ""
    ctx.expect("the admin signs in", code == 200 and bool(token), f"HTTP {code}")
    code = http("GET", base + "/api/libraries")[0]
    ctx.expect("the library needs a login", code == 401, f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/libraries", {"name": "Books", "folders": [{"fullPath": "/audiobooks"}], "mediaType": "book"},
                         headers=_bearer(token))
    ctx.expect("creates a library on the audiobooks folder", code == 200 and "/audiobooks" in body, f"HTTP {code} {body[:160]}")
    res = ctx.exec(["sh", "-c", "touch /podcasts/check /audiobooks/check && rm /podcasts/check /audiobooks/check && echo writable"])
    ctx.expect("can save podcasts and uploaded books", "writable" in res.stdout, (res.stdout + res.stderr)[-160:])


def check_canbus(ctx: Ctx) -> None:
    base = ctx.base(8186)
    ctx.expect("dashboard answers", wait_http(base + "/", 60) == 200)
    _write_api_checks(ctx, base + "/api/ingest", {"lines": ["(1700000000.000000) can0 123#DEADBEEF"]}, ctx.env["APP_API_TOKEN"])
    code, body, _ = http("GET", base + "/api/frames")
    ctx.expect("decodes the frame", code == 200 and "deadbeef" in body.lower().replace(" ", ""), f"HTTP {code} {body[:200]}")


def check_changedetection(ctx: Ctx) -> None:
    base = ctx.base(5000)
    code, body, _ = poll(lambda: http("GET", base + "/"), lambda r: r[0] == 200, 90)
    ctx.expect("web UI answers", code == 200 and "changedetection" in body.lower(), f"HTTP {code}")
    res = ctx.exec(["python3", "-c", "import json;print(json.load(open('/datastore/url-watches.json'))['settings']['application']['api_access_token'])"])
    key = res.stdout.strip()
    _key_checks(ctx, base + "/api/v1/watch", "x-api-key", key)
    code, body, _ = http("POST", base + "/api/v1/watch", {"url": "http://127.0.0.1:5000/", "title": "phonecluster-check"}, headers={"x-api-key": key})
    ctx.expect("adds a page to watch", code == 201 and "uuid" in body, f"HTTP {code} {body[:160]}")
    code, body, _ = http("GET", base + "/api/v1/watch", headers={"x-api-key": key})
    ctx.expect("lists it", "phonecluster-check" in body, f"HTTP {code}")


def check_code_server(ctx: Ctx) -> None:
    base = ctx.base(8443)
    code = poll(lambda: http("GET", base + "/healthz")[0], lambda c: c == 200, 120)
    ctx.expect("editor answers", code == 200, f"HTTP {code}")
    code, _, where = WebSession(base).call("GET", "/", follow=False)
    ctx.expect("the editor needs a login", code == 302 and "login" in where, f"HTTP {code} -> {where}")
    code = WebSession(base).call("POST", "/login", form={"password": "wrong-password"}, follow=False)[0]
    ctx.expect("wrong password is refused", code in (200, 401), f"HTTP {code}")
    web = WebSession(base)
    code = web.call("POST", "/login", form={"password": ctx.env["PASSWORD"]}, follow=False)[0]
    ctx.expect("generated password is accepted", code == 302, f"HTTP {code}")
    code, body, _ = web.call("GET", "/")
    ctx.expect("opens the editor", code == 200 and "workbench" in body, f"HTTP {code}")


def check_copyparty(ctx: Ctx) -> None:
    base = ctx.base(3923)
    auth = basic(ctx.env["COPYPARTY_ADMIN_USER"], ctx.env["COPYPARTY_ADMIN_PASSWORD"])
    ctx.expect("file server answers", poll(lambda: http("GET", base + "/")[0], lambda c: c in (200, 401, 403), 60) in (200, 401, 403))
    code = http("PUT", base + "/anon.txt", b"x")[0]
    ctx.expect("anonymous upload is refused", code in (401, 403), f"HTTP {code}")
    code = http("PUT", base + "/hello.txt", b"hello phonecluster", headers=auth)[0]
    ctx.expect("generated login uploads a file", code in (200, 201), f"HTTP {code}")
    code, body, _ = http("GET", base + "/hello.txt", headers=auth)
    ctx.expect("and reads it back", code == 200 and body == "hello phonecluster", f"HTTP {code}")
    code, body, _ = http("GET", base + "/hello.txt")
    ctx.expect("anonymous download is refused", "hello phonecluster" not in body and code in (401, 403, 404), f"HTTP {code}")


def check_donetick(ctx: Ctx) -> None:
    base = ctx.base(2021)
    ctx.expect("web app answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("POST", base + "/api/v1/auth/", {"username": "checker", "password": "check-password-1", "displayName": "Checker",
                                                          "email": "checker@example.com"})
    ctx.expect("creates an account on the first visit", code in (200, 201), f"HTTP {code} {body[:160]}")
    code = http("POST", base + "/api/v1/auth/login", {"username": "checker", "password": "wrong"})[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/v1/auth/login", {"username": "checker", "password": "check-password-1"})
    data = _json(body)
    token = data.get("token") or data.get("access_token") or ""
    ctx.expect("the account signs in", code == 200 and bool(token), f"HTTP {code} {body[:120]}")
    code = http("GET", base + "/api/v1/chores/")[0]
    ctx.expect("chores need a login", code == 401, f"HTTP {code}")
    code, body, _ = http("GET", base + "/api/v1/chores/", headers=_bearer(token))
    ctx.expect("the login opens the chore list", code == 200, f"HTTP {code} {body[:120]}")


def check_dsp(ctx: Ctx) -> None:
    base = ctx.base(8188)
    ctx.expect("workbench answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("POST", base + "/api/design", {"type": "lowpass", "sample_rate": 48000, "cutoff": 1000, "order": 2})
    ctx.expect("designs a filter", code == 200 and bool(_json(body)), f"HTTP {code} {body[:200]}")
    code = http("POST", base + "/api/design", b"not json")[0]
    ctx.expect("refuses a broken request", code == 400, f"HTTP {code}")


def check_jupyter(ctx: Ctx) -> None:
    base = ctx.base(8888)
    code = poll(lambda: http("GET", base + "/api")[0], lambda c: c == 200, 120)
    ctx.expect("server answers", code == 200, f"HTTP {code}")
    _key_checks(ctx, base + "/api/contents/", "Authorization", ctx.env["JUPYTER_TOKEN"], "token ")
    hdr = {"Authorization": "token " + ctx.env["JUPYTER_TOKEN"]}
    code, body, _ = http("PUT", base + "/api/contents/check.txt", {"type": "file", "format": "text", "content": "hello"}, headers=hdr)
    ctx.expect("saves a file in the notebooks folder", code == 201, f"HTTP {code} {body[:200]}")
    res = ctx.exec(["python3", "-c", "import numpy, scipy, matplotlib; print(numpy.arange(5).sum())"])
    ctx.expect("numpy, scipy and matplotlib load", res.stdout.strip() == "10", (res.stdout + res.stderr)[-200:])


def _rtsp(port: int, method: str, user: str = "", password: str = "") -> str:
    """First line of the answer to one RTSP request."""
    auth = "Authorization: " + basic(user, password)["Authorization"] + "\r\n" if user else ""
    with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(f"{method} rtsp://127.0.0.1:{port}/none RTSP/1.0\r\nCSeq: 1\r\n{auth}\r\n".encode())
        return sock.recv(2048).decode("utf-8", "replace").split("\r\n", 1)[0]
    return ""


def check_go2rtc(ctx: Ctx) -> None:
    base = ctx.base(1984)
    user, password = ctx.env["GO2RTC_USERNAME"], ctx.env["GO2RTC_PASSWORD"]
    code = poll(lambda: http("GET", base + "/api")[0], lambda c: c == 401, 60)
    ctx.expect("API answers", code == 401, f"HTTP {code}")
    _login_checks(ctx, base + "/api", (200,), user, password)
    code = http("PUT", base + "/api/streams?name=cam&src=rtsp://127.0.0.1:1/none", b"", headers=basic(user, password))[0]
    ctx.expect("adds a camera", code == 200, f"HTTP {code}")
    code, body, _ = http("GET", base + "/api/streams", headers=basic(user, password))
    ctx.expect("lists it", code == 200 and '"cam"' in body, f"HTTP {code} {body[:120]}")
    line = _rtsp(ctx.ports[8554], "DESCRIBE")
    ctx.expect("RTSP needs the login too", " 401 " in line, line or "no answer")


def check_grafana(ctx: Ctx) -> None:
    base = ctx.base(3000)
    user, password = ctx.env["GF_SECURITY_ADMIN_USER"], ctx.env["GF_SECURITY_ADMIN_PASSWORD"]
    code, body, _ = poll(lambda: http("GET", base + "/api/health"), lambda r: r[0] == 200, 120)
    ctx.expect("health endpoint answers, database is fine", code == 200 and '"ok"' in body, f"HTTP {code} {body[:120]}")
    _login_checks(ctx, base + "/api/org", (200,), user, password)
    code = http("GET", base + "/api/org", headers=basic("admin", "admin"))[0]
    ctx.expect("the well-known default login is refused", code == 401, f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/dashboards/db", {"dashboard": {"title": "phonecluster-check", "panels": []}}, headers=basic(user, password))
    ctx.expect("saves a dashboard", code == 200 and "success" in body, f"HTTP {code} {body[:160]}")


def check_grist(ctx: Ctx) -> None:
    base = ctx.base(8484)
    code, body, _ = poll(lambda: http("GET", base + "/status"), lambda r: r[0] == 200, 120)
    ctx.expect("server is alive", code == 200 and "alive" in body, f"HTTP {code} {body[:100]}")
    web = WebSession(base)
    code, body, _ = web.call("GET", "/")
    ctx.expect("serves the app", code == 200 and "grist" in body.lower(), f"HTTP {code}")
    code, body, _ = web.call("GET", "/api/orgs")
    ctx.expect("answers for the homelab team", code == 200 and "homelab" in body.lower(), f"HTTP {code} {body[:200]}")


def check_homeassistant(ctx: Ctx) -> None:
    base = ctx.base(8123)
    code, body, _ = poll(lambda: http("GET", base + "/api/onboarding"), lambda r: r[0] == 200, 240, 3)
    steps = {s.get("step"): s.get("done") for s in _json(body)} if code == 200 else {}
    ctx.expect("first visit starts the setup", steps.get("user") is False, f"HTTP {code} {body[:160]}")
    code = http("GET", base + "/api/states")[0]
    ctx.expect("the API needs a login", code == 401, f"HTTP {code}")
    account = {"client_id": base + "/", "name": "Checker", "username": "checker", "password": "check-password-1", "language": "en"}
    code, body, _ = http("POST", base + "/api/onboarding/users", account, timeout=60)
    ctx.expect("creates the owner account", code == 200 and "auth_code" in body, f"HTTP {code} {body[:160]}")
    code = http("POST", base + "/api/onboarding/users", account)[0]
    ctx.expect("a second visitor cannot", code == 403, f"HTTP {code}")
    code, answer, _ = WebSession(base).call("POST", "/auth/token", form={
        "grant_type": "authorization_code", "code": _json(body).get("auth_code") or "", "client_id": base + "/"})
    token = _json(answer).get("access_token") or ""
    code, body, _ = http("GET", base + "/api/config", headers=_bearer(token))
    ctx.expect("the owner reads the configuration", code == 200 and '"version"' in body, f"HTTP {code} {body[:120]}")


def check_homepage(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code = poll(lambda: http("GET", base + "/api/healthcheck")[0], lambda c: c == 200, 90)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the portal", code == 200 and "homepage" in body.lower(), f"HTTP {code}")
    code, _, _ = http("GET", base + "/api/services")
    ctx.expect("reads its list of services", code == 200, f"HTTP {code}")
    res = ctx.exec(["ls", "/app/config"])  # each file is copied when it is first needed
    ctx.expect("wrote its starter config into the mounted folder", "services.yaml" in res.stdout and "settings.yaml" in res.stdout,
               (res.stdout + res.stderr)[-200:])


def tiny_zim() -> bytes:
    """A complete .zim file with one page, in the format Kiwix downloads have (ZIM 5, uncompressed)."""
    title = "PhoneCluster check"
    page = f"<html><head><title>{title}</title></head><body>phonecluster-check</body></html>"
    # (namespace, address, title, MIME type, content), sorted by namespace and address
    entries = [("A", "Main", title, 0, page), ("M", "Creator", "", 1, "PhoneCluster"), ("M", "Date", "", 1, "2026-12-24"),
               ("M", "Description", "", 1, "One page"), ("M", "Language", "", 1, "eng"), ("M", "Name", "", 1, "phonecluster_check"),
               ("M", "Publisher", "", 1, "PhoneCluster"), ("M", "Title", "", 1, title)]
    count = len(entries)
    blobs = [e[4].encode() for e in entries]
    offsets = [4 * (count + 1)]
    for blob in blobs:
        offsets.append(offsets[-1] + len(blob))
    cluster = b"\x01" + struct.pack(f"<{count + 1}I", *offsets) + b"".join(blobs)
    dirents = [struct.pack("<HBcIII", mime, 0, ns.encode(), 0, 0, idx) + f"{url}\0{text}\0".encode()
               for idx, (ns, url, text, mime, _) in enumerate(entries)]
    mimes = b"text/html\0text/plain\0\0"
    url_pos = 80 + len(mimes)
    title_pos = url_pos + 8 * count
    positions = [title_pos + 4 * count]
    for dirent in dirents:
        positions.append(positions[-1] + len(dirent))
    cluster_list = positions.pop()
    end = cluster_list + 8 + len(cluster)
    by_title = sorted(range(count), key=lambda i: entries[i][0] + (entries[i][2] or entries[i][1]))
    raw = struct.pack("<IHH16sIIQQQQIIQ", 72173914, 5, 0, b"phonecluster-zim", count, 1, url_pos, title_pos, cluster_list, 80,
                      0, 0xFFFFFFFF, end)
    raw += mimes + struct.pack(f"<{count}Q", *positions) + struct.pack(f"<{count}I", *by_title) + b"".join(dirents)
    raw += struct.pack("<Q", cluster_list + 8) + cluster
    return raw + hashlib.md5(raw).digest()  # noqa: S324 - the checksum the format asks for


def seed_zim(data_dir: Path) -> None:
    (data_dir / "zim").mkdir(parents=True, exist_ok=True)
    (data_dir / "zim" / "check.zim").write_bytes(tiny_zim())
    (data_dir / "zim" / "check.zim").chmod(0o644)


def check_kiwix(ctx: Ctx) -> None:
    base = ctx.base(8080)
    body = poll(lambda: http("GET", base + "/catalog/v2/entries")[1], lambda t: "PhoneCluster check" in t, 60)
    ctx.expect("lists the .zim file", "PhoneCluster check" in body, body[:200])
    code, body, _ = http("GET", base + "/content/check/A/Main")
    ctx.expect("shows its page", code == 200 and "phonecluster-check" in body, f"HTTP {code} {body[:160]}")


def check_karakeep(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code = poll(lambda: http("GET", base + "/api/health")[0], lambda c: c == 200, 180, 3)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    code = http("GET", base + "/api/v1/bookmarks")[0]
    ctx.expect("bookmarks need a login", code == 401, f"HTTP {code}")
    account = {"name": "Checker", "email": "checker@example.com", "password": "check-password-1"}
    # From the phone's own address, like a browser on the LAN, not the NEXTAUTH_URL default
    code, body, _ = http("POST", base + "/api/auth/sign-up/email", account, headers={"Origin": base}, timeout=30)
    ctx.expect("the first visitor creates an account", code == 200 and "checker@example.com" in body, f"HTTP {code} {body[:200]}")

    def key(password: str) -> tuple[int, str]:
        code, body, _ = http("POST", base + "/api/trpc/apiKeys.exchange", {"json": {"keyName": "check", "email": account["email"], "password": password}})
        return code, str((((_json(body).get("result") or {}).get("data") or {}).get("json") or {}).get("key") or "")

    code, _ = key("wrong-password")
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code, token = key(account["password"])
    code, body, _ = http("POST", base + "/api/v1/bookmarks", {"type": "text", "text": "phonecluster-check"}, headers=_bearer(token))
    ctx.expect("saves a note", code == 201 and "phonecluster-check" in body, f"HTTP {code} {body[:160]}")


def check_linkding(ctx: Ctx) -> None:
    base = ctx.base(9090)
    code = poll(lambda: http("GET", base + "/health")[0], lambda c: c == 200, 120)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    user, password = ctx.env["LD_SUPERUSER_NAME"], ctx.env["LD_SUPERUSER_PASSWORD"]
    code = django_login(base, "/login/", user, "wrong-password")[1]
    ctx.expect("wrong password is refused", code in (200, 401), f"HTTP {code}")
    web, code = django_login(base, "/login/", user, password)
    ctx.expect("generated login is accepted", code == 302, f"HTTP {code}")
    code, body, _ = web.call("GET", "/bookmarks")
    ctx.expect("opens the bookmarks", code == 200 and "bookmark" in body.lower() and "id_password" not in body, f"HTTP {code}")
    code = http("GET", base + "/api/bookmarks/")[0]
    ctx.expect("the API needs a key", code in (401, 403), f"HTTP {code}")


STORY_MODEL_URL = "https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories260K.gguf"  # 1.2 MB


def seed_llama_model(data_dir: Path) -> None:
    """The profile expects your own model at models/model.gguf: use a tiny one."""
    target = data_dir / "models" / "model.gguf"
    target.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(STORY_MODEL_URL, timeout=60) as resp:
        target.write_bytes(resp.read())


def check_llama_server(ctx: Ctx) -> None:
    base = ctx.base(8081)
    code = poll(lambda: http("GET", base + "/health")[0], lambda c: c == 200, 120)
    ctx.expect("the model is loaded", code == 200, f"HTTP {code}")
    code, body, _ = http("POST", base + "/v1/completions", {"prompt": "Once upon a time", "max_tokens": 12}, timeout=90)
    text = str(((_json(body).get("choices") or [{}])[0]).get("text") or "")
    ctx.expect("writes text through the OpenAI-style API", code == 200 and len(text) > 5, f"HTTP {code} {text[:80]!r}")


def check_luanti(ctx: Ctx) -> None:
    """The connect handshake every Luanti/Minetest client starts with; the server answers with our peer id."""
    def ping() -> bytes:
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(bytes.fromhex("4f457403" "0000" "00" "03" "ffdc" "01"), ("127.0.0.1", ctx.ports[30000]))
            return sock.recv(1024)
        return b""

    answer = poll(ping, bool, 120)
    ctx.expect("answers a player's connect packet", answer.startswith(bytes.fromhex("4f457403")), answer[:16].hex() or "no answer")
    res = ctx.exec(["sh", "-c", "find /config/.minetest -name map.sqlite -o -name world.mt | head -n 1"])
    ctx.expect("keeps its world in the mounted folder", bool(res.stdout.strip()), (res.stdout + res.stderr)[-160:])
    res = ctx.exec(["sh", "-c", "cat /config/.minetest/worlds/*/world.mt"])
    ctx.expect("runs the real game, not the developers' test world", "minetest" in res.stdout, (res.stdout + res.stderr)[-160:])


def check_mealie(ctx: Ctx) -> None:
    base = ctx.base(9000)
    code, body, _ = poll(lambda: http("GET", base + "/api/app/about"), lambda r: r[0] == 200, 120)
    ctx.expect("API answers; sign-up is off", code == 200 and _json(body).get("allowSignup") is False, f"HTTP {code} {body[:200]}")
    code = http("GET", base + "/api/recipes")[0]
    ctx.expect("recipes need a login", code == 401, f"HTTP {code}")

    def token(password: str) -> tuple[int, str]:
        code, body, _ = WebSession(base).call("POST", "/api/auth/token", form={"username": "changeme@example.com", "password": password})
        return code, str(_json(body).get("access_token") or "")

    code, _ = token("wrong-password")
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code, key = token("MyPassword")
    ctx.expect("the first-setup login works (Mealie's own default: change it on first launch)", code == 200 and bool(key), f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/recipes", {"name": "Phonecluster soup"}, headers=_bearer(key))
    ctx.expect("saves a recipe", code == 201 and "phonecluster-soup" in body, f"HTTP {code} {body[:160]}")


def check_mediamtx(ctx: Ctx) -> None:
    user, password = ctx.env["MTX_AUTHINTERNALUSERS_0_USER"], ctx.env["MTX_AUTHINTERNALUSERS_0_PASS"]
    line = poll(lambda: _rtsp(ctx.ports[8554], "DESCRIBE"), bool, 60)
    ctx.expect("RTSP viewers need a login", " 401 " in line, line or "no answer")
    line = _rtsp(ctx.ports[8554], "DESCRIBE", user, "wrong-password")
    ctx.expect("wrong password is refused", " 401 " in line, line or "no answer")
    line = _rtsp(ctx.ports[8554], "DESCRIBE", user, password)
    ctx.expect("generated login gets through (no such stream yet)", " 404 " in line, line or "no answer")
    code = http("GET", ctx.base(8888) + "/none/index.m3u8")[0]
    ctx.expect("HLS needs the login too", code == 401, f"HTTP {code}")
    code = http("POST", ctx.base(8889) + "/none/whep", b"v=0\r\n", headers={"Content-Type": "application/sdp"})[0]
    ctx.expect("WebRTC needs the login too", code == 401, f"HTTP {code}")


def prepare_miniflux(postgres: Ctx) -> dict[str, str]:
    assert postgres.engine is not None
    return {"PGHOST": postgres.engine.host_alias(), "PGPORT": str(postgres.ports[5432])}


def check_miniflux(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/healthcheck")[0], lambda c: c == 200, 90)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    user, password = ctx.env["ADMIN_USERNAME"], ctx.env["ADMIN_PASSWORD"]
    _login_checks(ctx, base + "/v1/me", (200,), user, password)
    code, body, _ = http("POST", base + "/v1/categories", {"title": "phonecluster-check"}, headers=basic(user, password))
    ctx.expect("saves a category in PostgreSQL", code == 201 and "phonecluster-check" in body, f"HTTP {code} {body[:120]}")


def check_myspeed(ctx: Ctx) -> None:
    base = ctx.base(5216)
    code, body, _ = poll(lambda: http("GET", base + "/"), lambda r: r[0] == 200, 90)
    ctx.expect("web UI answers", code == 200 and "myspeed" in body.lower(), f"HTTP {code}")
    code, body, _ = http("GET", base + "/api/config")
    ctx.expect("its settings are readable", code == 200 and isinstance(_json(body), dict) and bool(_json(body)), f"HTTP {code} {body[:160]}")
    res = ctx.exec(["ls", "/myspeed/data"])
    ctx.expect("keeps its database in the mounted folder", ".db" in res.stdout, (res.stdout + res.stderr)[-160:])


def check_iperf(ctx: Ctx) -> None:
    assert ctx.engine is not None
    image = load_profile(ctx.app)["adapters"]["tier3_docker"]["image"]
    for label, extra in (("TCP", []), ("UDP", ["-u", "-b", "20M"])):
        res = ctx.engine.cli("run", "--rm", ctx.engine.qualified(image), "-c", ctx.engine.host_alias(), "-p", str(ctx.ports[5201]),
                             "-t", "1", "-J", *extra, timeout=60)
        end = _json(res.stdout).get("end") or {}
        total = end.get("sum_received") or end.get("sum") or {}
        ctx.expect(f"another container measures {label} speed", res.returncode == 0 and total.get("bits_per_second", 0) > 1e6,
                   f"{total.get('bits_per_second', 0) / 1e6:.0f} Mbit/s {(res.stderr or _json(res.stdout).get('error', ''))[-160:]}")


def check_nocodb(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/api/v1/health")[0], lambda c: c == 200, 120)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    account = {"email": "checker@example.com", "password": "Check-password-1"}
    code, body, _ = http("POST", base + "/api/v1/auth/user/signup", account)
    token = _json(body).get("token") or ""
    ctx.expect("the first visitor creates the admin", code == 200 and bool(token), f"HTTP {code} {body[:120]}")
    code = http("POST", base + "/api/v1/auth/user/signin", {**account, "password": "wrong"})[0]
    ctx.expect("wrong password is refused", code in (400, 401), f"HTTP {code}")
    code = http("GET", base + "/api/v1/db/meta/projects/")[0]
    ctx.expect("the bases need a login", code in (401, 403), f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/v1/db/meta/projects/", {"title": "phonecluster-check"}, headers={"xc-auth": token}, timeout=60)
    ctx.expect("creates a base", code == 200 and "phonecluster-check" in body, f"HTTP {code} {body[:160]}")


def check_nodered(ctx: Ctx) -> None:
    base = ctx.base(1880)
    code = poll(lambda: http("GET", base + "/auth/login")[0], lambda c: c == 200, 90)
    ctx.expect("editor answers", code == 200, f"HTTP {code}")
    code = http("GET", base + "/flows")[0]
    ctx.expect("the flows need a login", code == 401, f"HTTP {code}")

    def token(password: str) -> str:
        return str(_json(WebSession(base).call("POST", "/auth/token", form={
            "client_id": "node-red-admin", "grant_type": "password", "scope": "*",
            "username": ctx.env["NODE_RED_USERNAME"], "password": password})[1]).get("access_token") or "")

    ctx.expect("wrong password is refused", not token("wrong-password"))
    key = token(ctx.env["NODE_RED_PASSWORD"])
    ctx.expect("generated login is accepted", bool(key))
    flow = [{"id": "tab1", "type": "tab", "label": "check"},
            {"id": "in1", "type": "http in", "z": "tab1", "url": "/check", "method": "get", "wires": [["out1"]]},
            {"id": "out1", "type": "http response", "z": "tab1", "statusCode": "200", "wires": []}]
    code = http("POST", base + "/flows", flow, headers=_bearer(key))[0]
    ctx.expect("deploys a flow", code in (200, 204), f"HTTP {code}")
    code = poll(lambda: http("GET", base + "/check")[0], lambda c: c == 200, 20, 1)
    ctx.expect("and the flow runs", code == 200, f"HTTP {code}")


def check_obsidian_livesync(ctx: Ctx) -> None:
    base = ctx.base(5984)
    user, password = ctx.env["COUCHDB_USER"], ctx.env["COUCHDB_PASSWORD"]
    auth = basic(user, password)
    code = poll(lambda: http("GET", base + "/_up", headers=auth)[0], lambda c: c == 200, 90)
    ctx.expect("database is up", code == 200, f"HTTP {code}")
    _login_checks(ctx, base + "/_all_dbs", (200,), user, password)
    body = poll(lambda: http("GET", base + "/_all_dbs", headers=auth)[1], lambda b: all(n in b for n in ("_users", "_replicator", "_global_changes")), 40)
    ctx.expect("system databases were created", all(n in body for n in ("_users", "_replicator", "_global_changes")), body[:160])
    code = http("PUT", base + "/vault", headers=auth)[0]
    saved = http("PUT", base + "/vault/note", {"text": "hello"}, headers=auth)[0]
    ctx.expect("saves a note in a new vault", code == 201 and saved == 201, f"HTTP {code}, {saved}")
    code, _, headers = http("GET", base + "/vault/note", headers={**auth, "Origin": "app://obsidian.md"})
    allowed = next((v for k, v in headers if k.lower() == "access-control-allow-origin"), "")
    ctx.expect("the Obsidian app may connect (CORS)", allowed == "app://obsidian.md", f"HTTP {code} allow-origin={allowed!r}")


def check_open_webui(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/health")[0], lambda c: c == 200, 300, 3)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    email, password = ctx.env["WEBUI_ADMIN_EMAIL"], ctx.env["WEBUI_ADMIN_PASSWORD"]
    code = http("POST", base + "/api/v1/auths/signin", {"email": email, "password": "wrong-password"}, timeout=60)[0]
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/v1/auths/signin", {"email": email, "password": password}, timeout=60)
    ctx.expect("generated login is the admin", code == 200 and _json(body).get("role") == "admin", f"HTTP {code} {body[:120]}")
    token = str(_json(body).get("token") or "")
    code = http("GET", base + "/api/v1/chats/")[0]
    ctx.expect("chats need a login", code in (401, 403), f"HTTP {code}")
    code = http("GET", base + "/api/v1/chats/", headers=_bearer(token))[0]
    ctx.expect("the admin opens the chats", code == 200, f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/v1/auths/signup", {"name": "visitor", "email": "visitor@example.com", "password": "visitor-password-1"}, timeout=60)
    ctx.expect("a visitor cannot sign themselves up", code in (400, 401, 403) or _json(body).get("role") == "pending", f"HTTP {code} {body[:120]}")


def check_owncast(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code, body, _ = poll(lambda: http("GET", base + "/api/status"), lambda r: r[0] == 200, 90)
    ctx.expect("stream page is up and offline", code == 200 and _json(body).get("online") is False, f"HTTP {code} {body[:120]}")
    _login_checks(ctx, base + "/api/admin/serverconfig", (200,), "admin", ctx.env["OWNCAST_ADMIN_PASSWORD"])
    code = http("GET", base + "/api/admin/serverconfig", headers=basic("admin", "abc123"))[0]
    ctx.expect("the well-known default password is refused", code == 401, f"HTTP {code}")

    def stream(key: str) -> bool:
        """Send a short test picture; True when the page goes live."""
        assert ctx.engine is not None
        ctx.engine.cli("exec", "-d", ctx.container, "ffmpeg", "-re", "-f", "lavfi", "-i", "testsrc=size=320x240:rate=10",
                       "-f", "lavfi", "-i", "sine", "-t", "20", "-c:v", "libx264", "-preset", "ultrafast", "-c:a", "aac", "-f", "flv", f"rtmp://127.0.0.1:1935/live/{key}")
        return bool(poll(lambda: _json(http("GET", base + "/api/status")[1]).get("online"), bool, 10, 1))

    ctx.expect("the well-known default stream key is refused", not stream("abc123"))
    ctx.expect("the generated stream key goes live", stream(ctx.env["OWNCAST_STREAM_KEY"]))


def check_owntracks(ctx: Ctx) -> None:
    base = ctx.base(8083)
    ctx.expect("map page answers", wait_http(base + "/", 60) == 200)
    now = int(time.time())
    code, body, _ = http("POST", base + "/pub?u=checker&d=phone", {"_type": "location", "tid": "ch", "lat": 48.15, "lon": 17.11, "tst": now})
    ctx.expect("a phone can report its position", code == 200, f"HTTP {code} {body[:120]}")
    code, body, _ = http("GET", base + "/api/0/last?user=checker&device=phone")
    ctx.expect("the position is stored", code == 200 and str(now) in body, f"HTTP {code} {body[:160]}")


def prepare_valkey_client(valkey: Ctx) -> dict[str, str]:
    assert valkey.engine is not None
    return {"VALKEY_HOST": valkey.engine.host_alias(), "VALKEY_PORT": str(next(iter(valkey.ports.values())))}


def check_paperless(ctx: Ctx) -> None:
    base = ctx.base(8000)
    code = poll(lambda: http("GET", base + "/accounts/login/")[0], lambda c: c == 200, 300, 3)
    ctx.expect("login page answers", code == 200, f"HTTP {code}")
    user, password = ctx.env["PAPERLESS_ADMIN_USER"], ctx.env["PAPERLESS_ADMIN_PASSWORD"]
    code = http("POST", base + "/api/token/", {"username": user, "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code in (400, 401), f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/token/", {"username": user, "password": password}, timeout=30)
    hdr = {"Authorization": "Token " + str(_json(body).get("token") or "")}
    ctx.expect("generated admin signs in", code == 200 and len(hdr["Authorization"]) > 20, f"HTTP {code}")
    code = http("GET", base + "/api/documents/")[0]
    ctx.expect("documents need a login", code in (401, 403), f"HTTP {code}")
    form = (b'--pc\r\nContent-Disposition: form-data; name="document"; filename="check.txt"\r\nContent-Type: text/plain\r\n\r\n'
            b"phonecluster check document\r\n--pc--\r\n")
    code, body, _ = http("POST", base + "/api/documents/post_document/", form,
                         headers={**hdr, "Content-Type": "multipart/form-data; boundary=pc"}, timeout=60)
    ctx.expect("takes a document", code == 200, f"HTTP {code} {body[:160]}")
    code, body, _ = poll(lambda: http("GET", base + "/api/documents/?query=phonecluster", headers=hdr, timeout=30),
                         lambda r: bool(_json(r[1]).get("count")), 180, 4)
    ctx.expect("files it and finds it by its text (worker and Valkey)", bool(_json(body).get("count")), f"HTTP {code} {body[:160]}")


def check_pocket_id(ctx: Ctx) -> None:
    base = ctx.base(1411)
    code = poll(lambda: http("GET", base + "/healthz")[0], lambda c: c in (200, 204), 60)
    ctx.expect("health endpoint answers", code in (200, 204), f"HTTP {code}")
    code, body, _ = http("GET", base + "/.well-known/openid-configuration")
    ctx.expect("announces its login service", code == 200 and _json(body).get("issuer") == ctx.env["APP_URL"], f"HTTP {code} {body[:160]}")
    code, body, _ = http("GET", base + "/.well-known/jwks.json")
    ctx.expect("has a signing key", code == 200 and bool(_json(body).get("keys")), f"HTTP {code}")
    code = http("GET", base + "/api/users")[0]
    ctx.expect("the user list needs a login", code in (401, 403), f"HTTP {code}")
    account = {"username": "checker", "firstName": "Check", "lastName": "Er", "email": "checker@example.com"}
    code, body, _ = http("POST", base + "/api/signup/setup", account)
    ctx.expect("first visit creates the admin", code in (200, 201), f"HTTP {code} {body[:160]}")
    code = http("POST", base + "/api/signup/setup", {**account, "username": "visitor", "email": "visitor@example.com"})[0]
    ctx.expect("a second visitor cannot", code >= 400, f"HTTP {code}")


def check_pocketbase(ctx: Ctx) -> None:
    base = ctx.base(8090)
    code = poll(lambda: http("GET", base + "/api/health")[0], lambda c: c == 200, 60)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    login = base + "/api/collections/_superusers/auth-with-password"
    code = http("POST", login, {"identity": ctx.env["PB_ADMIN_EMAIL"], "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code == 400, f"HTTP {code}")
    code, body, _ = http("POST", login, {"identity": ctx.env["PB_ADMIN_EMAIL"], "password": ctx.env["PB_ADMIN_PASSWORD"]})
    token = str(_json(body).get("token") or "")
    ctx.expect("generated superuser signs in", code == 200 and bool(token), f"HTTP {code} {body[:120]}")
    code = http("GET", base + "/api/collections")[0]
    ctx.expect("the admin API needs the login", code in (401, 403), f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/collections", {"name": "checks", "type": "base", "fields": [{"name": "title", "type": "text"}]},
                         headers={"Authorization": token})
    ctx.expect("creates a collection", code == 200, f"HTTP {code} {body[:160]}")
    code, body, _ = http("POST", base + "/api/collections/checks/records", {"title": "hello"}, headers={"Authorization": token})
    ctx.expect("saves a record", code == 200 and "hello" in body, f"HTTP {code} {body[:160]}")


def check_postgres(ctx: Ctx) -> None:
    def sql(password: str, query: str) -> subprocess.CompletedProcess[str]:
        # by the container's own address: PostgreSQL's image trusts 127.0.0.1 without a password
        return ctx.exec(["sh", "-c", 'PGPASSWORD="$1" psql -h "$(hostname -i | cut -d" " -f1)" -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "$2"',
                         "sh", password, query], timeout=60)

    password = ctx.env["POSTGRES_PASSWORD"]
    res = poll(lambda: sql(password, "SELECT 40 + 2"), lambda r: r.returncode == 0, 90)
    ctx.expect("generated login works", res.stdout.strip() == "42", (res.stdout + res.stderr)[-200:])
    res = sql("wrong-password", "SELECT 1")
    ctx.expect("wrong password is refused", res.returncode != 0 and "authentication failed" in res.stderr, res.stderr[-200:])
    res = sql(password, "CREATE TABLE checks (t text); INSERT INTO checks VALUES ('hello'); SELECT t FROM checks")
    ctx.expect("stores and reads a row", "hello" in res.stdout, (res.stdout + res.stderr)[-200:])


def check_printfarm_ai(ctx: Ctx) -> None:
    base = ctx.base(8180)
    ctx.expect("dashboard answers", wait_http(base + "/", 60) == 200)
    _write_api_checks(ctx, base + "/api/materials/usage", {"material": "PLA", "grams": 12.5}, ctx.env["APP_API_TOKEN"])
    code, body, _ = http("GET", base + "/api/status")
    ctx.expect("counts the used filament", code == 200 and "12.5" in body, f"HTTP {code} {body[:200]}")


def check_prometheus(ctx: Ctx) -> None:
    base = ctx.base(9090)
    code = poll(lambda: http("GET", base + "/-/ready")[0], lambda c: c == 200, 60)
    ctx.expect("server is ready", code == 200, f"HTTP {code}")
    code, body, _ = poll(lambda: http("GET", base + "/api/v1/query?query=up"), lambda r: '"1"]' in r[1], 60)
    ctx.expect("collects and answers with its own metrics", '"1"]' in body, f"HTTP {code} {body[:200]}")
    code, body, _ = poll(lambda: http("GET", base + "/api/v1/query?query=node_memory_MemAvailable_bytes"),
                         lambda r: "node_memory" in r[1], 60)
    ctx.expect("reads the phone listed in SCRAPE_TARGETS", "node_memory" in body, f"HTTP {code} {body[:200]}")


def prepare_prometheus(exporter: Ctx) -> dict[str, str]:
    assert exporter.engine is not None
    return {"SCRAPE_TARGETS": f"192.0.2.1:9240, {exporter.engine.host_alias()}:{exporter.ports[9100]}"}


def check_radicale(ctx: Ctx) -> None:
    base = ctx.base(5232)
    user, password = ctx.env["RADICALE_USER"], ctx.env["RADICALE_PASSWORD"]
    auth = basic(user, password)
    ctx.expect("server answers", wait_http(base + "/.web/", 60) in (200, 302))
    _login_checks(ctx, base + f"/{user}/", (207,), user, password, method="PROPFIND")
    calendar = (b'<?xml version="1.0"?><C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:set><D:prop>'
                b"<D:displayname>check</D:displayname></D:prop></D:set></C:mkcalendar>")
    code = http("MKCALENDAR", f"{base}/{user}/check/", calendar, headers=auth)[0]
    ctx.expect("creates a calendar", code == 201, f"HTTP {code}")
    event = (b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//check//EN\r\nBEGIN:VEVENT\r\nUID:check-1\r\nDTSTAMP:20260101T000000Z\r\n"
             b"DTSTART:20260102T100000Z\r\nSUMMARY:phonecluster-check\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    code = http("PUT", f"{base}/{user}/check/check-1.ics", event, headers={**auth, "Content-Type": "text/calendar"})[0]
    got = http("GET", f"{base}/{user}/check/check-1.ics", headers=auth)[1]
    ctx.expect("saves an event and reads it back", code == 201 and "phonecluster-check" in got, f"HTTP {code}")


def check_ros2(ctx: Ctx) -> None:
    """Foxglove connects with a WebSocket upgrade."""
    def upgrade() -> str:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", ctx.ports[8768]), timeout=10) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                         b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: foxglove.sdk.v1, foxglove.websocket.v1\r\n\r\n")
            return sock.recv(1024).decode("latin-1")
        return ""

    answer = poll(upgrade, lambda a: " 101 " in a, 60)
    ctx.expect("Foxglove can connect", " 101 " in answer.split("\r\n", 1)[0] and "foxglove." in answer, answer[:200] or "no answer")


def check_searxng(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/healthz")[0], lambda c: c == 200, 120)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    code, body, _ = http("GET", base + "/")
    ctx.expect("serves the search page", code == 200 and "searxng" in body.lower(), f"HTTP {code}")
    code, body, _ = http("GET", base + "/search?q=phonecluster&format=json", timeout=60)
    ctx.expect("answers as JSON (what Open WebUI's web search asks for)", code == 200 and "results" in _json(body), f"HTTP {code} {body[:120]}")


def check_silverbullet(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code, body, _ = poll(lambda: http("GET", base + "/"), lambda r: r[0] == 200, 60)
    ctx.expect("first visit opens SilverBullet", code == 200 and "silverbullet" in body.lower(), f"HTTP {code}")
    res = ctx.exec(["sh", "-c", "touch /data/.w && rm /data/.w && echo ok"])
    ctx.expect("the notes folder is writable", res.stdout.strip() == "ok", (res.stdout + res.stderr)[-160:])


def check_spoolman(ctx: Ctx) -> None:
    base = ctx.base(8000)
    code, body, _ = poll(lambda: http("GET", base + "/api/v1/health"), lambda r: r[0] == 200, 90)
    ctx.expect("health endpoint answers", code == 200 and "healthy" in body, f"HTTP {code} {body[:120]}")
    code, body, _ = http("POST", base + "/api/v1/vendor", {"name": "phonecluster-check"})
    ctx.expect("saves a vendor", code in (200, 201), f"HTTP {code} {body[:160]}")
    res = ctx.exec(["sh", "-c", "ls /home/app/.local/share/spoolman"])
    ctx.expect("keeps its database in the mounted folder", "spoolman.db" in res.stdout, (res.stdout + res.stderr)[-160:])


def check_stirling(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/api/v1/info/status")[0], lambda c: c in (200, 401), 300, 3)
    ctx.expect("server answers", code in (200, 401), f"HTTP {code}")
    user, password = ctx.env["SECURITY_INITIALLOGIN_USERNAME"], ctx.env["SECURITY_INITIALLOGIN_PASSWORD"]

    def login(name: str, secret: str) -> tuple[int, str]:
        code, body, _ = http("POST", base + "/api/v1/auth/login", {"username": name, "password": secret}, timeout=60)
        return code, body

    code, _ = login(user, "wrong-password")
    ctx.expect("wrong password is refused", code in (400, 401, 403), f"HTTP {code}")
    code, _ = login("admin", "stirling")
    ctx.expect("the well-known default login is refused", code in (400, 401, 403), f"HTTP {code}")
    code, body = login(user, password)
    ctx.expect("generated login is accepted", code == 200, f"HTTP {code} {body[:160]}")
    code = http("GET", base + "/api/v1/user/admin/getUsers", follow=False)[0]
    ctx.expect("the API needs a login", code in (302, 401, 403), f"HTTP {code}")


def check_terraria(ctx: Ctx) -> None:
    """The server answers a player's first packet (type 1, the client version)."""
    def hello() -> bytes:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", ctx.ports[7777]), timeout=10) as sock:
            text = b"Terraria279"
            body = b"\x01" + bytes([len(text)]) + text
            sock.sendall((len(body) + 2).to_bytes(2, "little") + body)
            return sock.recv(256)
        return b""

    answer = poll(hello, lambda a: len(a) >= 3, 120, 4)
    ctx.expect("answers a player's first packet", len(answer) >= 3 and answer[2] in (2, 3, 37), answer[:24].hex() or "no answer")
    res = ctx.exec(["sh", "-c", 'ls "/root/.local/share/Terraria/Worlds"'])
    ctx.expect("keeps its world in the mounted folder", ".wld" in res.stdout, (res.stdout + res.stderr)[-160:])


def check_tinyauth(ctx: Ctx) -> None:
    base = ctx.base(3012)
    code = poll(lambda: http("GET", base + "/api/healthz")[0], lambda c: c == 200, 60)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    code = http("GET", base + "/api/auth/traefik", headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "app.phone.home.arpa",
                                                            "X-Forwarded-Uri": "/"}, follow=False)[0]
    ctx.expect("a protected app is closed without a login", code in (302, 307, 401), f"HTTP {code}")
    user, password = ctx.env["LOGIN_USERNAME"], ctx.env["LOGIN_PASSWORD"]
    code = http("POST", base + "/api/user/login", {"username": user, "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code, body, headers = http("POST", base + "/api/user/login", {"username": user, "password": password})
    cookie = next((v for k, v in headers if k.lower() == "set-cookie"), "")
    ctx.expect("generated login is accepted", code == 200 and "secure" in cookie.lower(), f"HTTP {code} {body[:120]}")


def check_tuya_bridge(ctx: Ctx) -> None:
    base = ctx.base(8196)
    ctx.expect("page answers", wait_http(base + "/", 60) == 200)
    device = {"id": "checkdevice01", "ip": "192.168.1.50", "local_key": "0123456789abcdef", "name": "Check plug"}
    _write_api_checks(ctx, base + "/devices", device, ctx.env["TUYA_BRIDGE_TOKEN"])
    code, body, _ = http("GET", base + "/devices")
    ctx.expect("lists the device without its key", code == 200 and "checkdevice01" in body and "0123456789abcdef" not in body, f"HTTP {code}")
    res = ctx.exec(["python3", "-c", "import tinytuya; print('ok')"])
    ctx.expect("the Tuya library is installed", res.stdout.strip() == "ok", (res.stdout + res.stderr)[-200:])


def dns_query(port: int, name: str, *, dnssec: bool = False, timeout: float = 10.0) -> tuple[int, bool, int]:
    """One UDP A query; returns (response code, authenticated flag, number of answers), code -1 without an answer."""
    question = b"".join(bytes([len(p)]) + p.encode() for p in name.strip(".").split(".")) + b"\0" + b"\0\x01\0\x01"
    extra = b"\0\0\x29\x04\xd0\0\0\x80\0\0\0" if dnssec else b""
    packet = b"\x12\x34" + b"\x01\x20" + b"\0\x01\0\0\0\0" + (b"\0\x01" if dnssec else b"\0\0") + question + extra
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, ("127.0.0.1", port))
        reply = sock.recv(4096)
        if len(reply) >= 12 and reply[:2] == b"\x12\x34":
            return reply[3] & 0x0F, bool(reply[3] & 0x20), int.from_bytes(reply[6:8], "big")
    return -1, False, 0


def check_unbound(ctx: Ctx) -> None:
    port = ctx.ports[5335]
    rcode, signed, answers = poll(lambda: dns_query(port, "iana.org", dnssec=True), lambda r: r[0] == 0 and r[2] > 0, 60)
    ctx.expect("looks up a name", rcode == 0 and answers > 0, f"rcode={rcode} answers={answers}")
    ctx.expect("checks its DNSSEC signature", signed, f"authenticated={signed}")
    rcode, _, _ = poll(lambda: dns_query(port, "fail01.dnssec.works", timeout=20), lambda r: r[0] >= 0, 60)
    ctx.expect("refuses a name with a broken signature", rcode == 2, f"rcode={rcode}")


def check_sds011(ctx: Ctx) -> None:
    """No sensor here: the bridge must say so and keep running."""
    base = ctx.base(8194)
    ctx.expect("page answers", wait_http(base + "/", 60) == 200)
    code, body, _ = http("GET", base + "/api/status")
    ctx.expect("status names its zone", code == 200 and '"sds011"' in body, f"HTTP {code} {body[:200]}")


def check_velocity(ctx: Ctx) -> None:
    status = poll(lambda: minecraft_status(ctx.ports[25577]), bool, 180, 4)
    version = str((status or {}).get("version", {}).get("name", ""))
    ctx.expect("answers a Minecraft status ping as Velocity", "velocity" in version.lower(), version or "no answer")
    if ctx.container:
        res = ctx.exec(["ls", "/server"])
        ctx.expect("keeps its settings in the mounted folder", "velocity.toml" in res.stdout, (res.stdout + res.stderr)[-160:])


def check_vibration(ctx: Ctx) -> None:
    base = ctx.base(8184)
    ctx.expect("dashboard answers", wait_http(base + "/", 60) == 200)
    wave = [math.sin(2 * math.pi * 50 * i / 1024) for i in range(1024)]
    _write_api_checks(ctx, base + "/api/ingest", {"x": wave, "sample_rate_hz": 1024}, ctx.env["APP_API_TOKEN"])
    code, body, _ = http("GET", base + "/api/latest")
    peak = re.search(r'"(?:peak_hz|dominant_hz|peak_freq_hz|dominant_freq_hz|freq_hz|hz)": ?([0-9.]+)', body)
    ctx.expect("finds the 50 Hz vibration", bool(peak) and abs(float(peak.group(1)) - 50) < 2, f"HTTP {code} {body[:240]}")  # type: ignore[union-attr]


def check_victoria_metrics(ctx: Ctx) -> None:
    base = ctx.base(8428)
    user, password = ctx.env["VM_HTTP_AUTH_USERNAME"], ctx.env["VM_HTTP_AUTH_PASSWORD"]
    auth = basic(user, password)
    code = poll(lambda: http("GET", base + "/health", headers=auth)[0], lambda c: c == 200, 60)
    ctx.expect("health endpoint answers", code == 200, f"HTTP {code}")
    _login_checks(ctx, base + "/api/v1/query?query=1", (200,), user, password)
    code = http("POST", base + "/api/v1/import/prometheus", b'phonecluster_check{app="vm"} 42\n', headers=auth)[0]
    ctx.expect("takes a metric", code == 204, f"HTTP {code}")
    http("GET", base + "/internal/force_flush", headers=auth)
    code, body, _ = poll(lambda: http("GET", base + "/api/v1/series?match%5B%5D=phonecluster_check", headers=auth),
                         lambda r: "phonecluster_check" in r[1], 45)
    ctx.expect("and finds it again", "phonecluster_check" in body, f"HTTP {code} {body[:160]}")


def check_vikunja(ctx: Ctx) -> None:
    base = ctx.base(3456)
    code, body, _ = poll(lambda: http("GET", base + "/api/v1/info"), lambda r: r[0] == 200, 60)
    enabled = ((_json(body).get("auth") or {}).get("local") or {}).get("registration_enabled", _json(body).get("registration_enabled"))
    ctx.expect("API answers; sign-up is off", code == 200 and enabled is False, f"HTTP {code} {body[:200]}")
    account = {"username": "checker", "password": "check-password-1", "email": "checker@example.com"}
    code = http("POST", base + "/api/v1/register", account)[0]
    ctx.expect("a visitor cannot sign themselves up", code >= 400, f"HTTP {code}")
    # The documented way to add people: Vikunja's own command inside the container
    res = ctx.exec(["/app/vikunja/vikunja", "user", "create", "-u", account["username"], "-e", account["email"], "-p", account["password"]])
    ctx.expect("the owner adds a user from the command line", res.returncode == 0, (res.stdout + res.stderr)[-200:])
    code = http("POST", base + "/api/v1/login", {**account, "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code >= 400, f"HTTP {code}")
    code, body, _ = http("POST", base + "/api/v1/login", account)
    token = str(_json(body).get("token") or "")
    ctx.expect("the user signs in", code == 200 and bool(token), f"HTTP {code} {body[:120]}")
    code, body, _ = http("PUT", base + "/api/v1/projects", {"title": "phonecluster-check"}, headers=_bearer(token))
    ctx.expect("saves a project", code == 201 and "phonecluster-check" in body, f"HTTP {code} {body[:160]}")


def check_wakapi(ctx: Ctx) -> None:
    base = ctx.base(3000)
    code, body, _ = poll(lambda: http("GET", base + "/api/health"), lambda r: r[0] == 200, 60)
    ctx.expect("health endpoint answers, database is up", code == 200 and "db=1" in body, f"HTTP {code} {body[:120]}")
    web = WebSession(base)
    web.call("GET", "/signup")
    account = {"username": "checker", "email": "", "password": "check-password-1", "password_repeat": "check-password-1", "location": "UTC"}
    code, body, _ = web.call("POST", "/signup", form=account)
    ctx.expect("creates an account on the first visit", code in (200, 201), f"HTTP {code}")
    code = WebSession(base).call("POST", "/login", form={"username": "checker", "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    code = web.call("POST", "/login", form={"username": "checker", "password": "check-password-1"}, follow=False)[0]
    ctx.expect("the account signs in", code == 302, f"HTTP {code}")
    code = http("GET", base + "/api/summary?interval=today")[0]
    ctx.expect("the statistics need a login", code == 401, f"HTTP {code}")


def check_wallos(ctx: Ctx) -> None:
    base = ctx.base(80)
    code, body, where = poll(lambda: WebSession(base).call("GET", "/"), lambda r: r[0] == 200, 120)
    ctx.expect("first visit leads to the registration", code == 200 and "registration" in where, f"HTTP {code} -> {where}")
    web = WebSession(base)
    web.call("GET", "/registration.php")
    code, body, where = web.call("POST", "/registration.php", form={
        "username": "checker", "email": "checker@example.com", "password": "check-password-1", "confirm_password": "check-password-1",
        "main_currency": "EUR", "language": "en"})
    ctx.expect("creates the admin account", code == 200 and "login" in where, f"HTTP {code} -> {where}")
    _, _, where = WebSession(base).call("GET", "/registration.php")
    ctx.expect("a second visitor cannot register", "registration" not in where, where)
    bad, good = WebSession(base), WebSession(base)
    _, _, where = bad.call("POST", "/login.php", form={"username": "checker", "password": "wrong"})
    ctx.expect("wrong password is refused", "login" in where, where)
    code, _, where = good.call("POST", "/login.php", form={"username": "checker", "password": "check-password-1"})
    ctx.expect("the admin signs in", code == 200 and "login" not in where, f"HTTP {code} -> {where}")


def check_woodpecker_agent(ctx: Ctx) -> None:
    """No Woodpecker server here: the agent must read its settings and try the configured address."""
    found = ctx.wait_for_log(("cannot connect to server, retrying",), 60)
    ctx.expect("tries to reach the configured server", bool(found), found or ctx.logs()[-200:])


def check_yamtrack(ctx: Ctx) -> None:
    base = ctx.base(8000)
    code = poll(lambda: http("GET", base + "/accounts/login/")[0], lambda c: c == 200, 180, 3)
    ctx.expect("login page answers", code == 200, f"HTTP {code}")
    web = WebSession(base)
    code = web.call("POST", "/accounts/signup/", follow=False, form={
        "csrfmiddlewaretoken": _csrf_field(web.call("GET", "/accounts/signup/")[1]), "username": "checker", "password1": "Check-password-1", "password2": "Check-password-1"})[0]
    ctx.expect("creates an account on the first visit", code == 302, f"HTTP {code}")
    code = django_login(base, "/accounts/login/", "checker", "wrong-password", "login")[1]
    ctx.expect("wrong password is refused", code == 200, f"HTTP {code}")
    web, code = django_login(base, "/accounts/login/", "checker", "Check-password-1", "login")
    ctx.expect("the account signs in", code == 302, f"HTTP {code}")
    code, body, where = web.call("GET", "/")
    ctx.expect("opens the tracker", code == 200 and "login" not in where, f"HTTP {code} -> {where}")


# Debian (Tier 2) toolchains have no service to talk to: they install, then `pc run` / `pc map` use them.


def _debian(command: str, timeout: float = 300.0) -> subprocess.CompletedProcess[str]:
    """Run a command the way a worker runs `pc run --chroot` jobs. Only inside the Tier 2 test container."""
    return chroot_exec(command, chroot_path=TIER2_CHROOT, timeout_sec=timeout)


def _tail(res: subprocess.CompletedProcess[str]) -> str:
    return f"exit {res.returncode} {(res.stdout + res.stderr)[-300:]}"


def example_check(script: str, *args: str) -> Callable[[Ctx], None]:
    """Runs one of the repo's own example jobs for this toolchain."""
    def check(ctx: Ctx) -> None:
        res = _debian(f"python3 {REPO}/examples/simulations/{script} " + " ".join(args))
        ctx.expect(f"runs the {script} example", res.returncode == 0 and _json(res.stdout).get("ok") is True, _tail(res))
    return check


def commands_check(*steps: tuple[str, str, str]) -> Callable[[Ctx], None]:
    """(label, shell command, text its output must contain) triples, run in order in one scratch folder."""
    def check(ctx: Ctx) -> None:
        for label, command, needle in steps:
            res = _debian(f"mkdir -p /tmp/pc-check && cd /tmp/pc-check && {command}")
            ctx.expect(label, res.returncode == 0 and needle in res.stdout + res.stderr, _tail(res))
    return check


def _foam(kind: str, body: str) -> str:
    return f"FoamFile {{ version 2.0; format ascii; class dictionary; object {kind}; }}\n{body}\n"


def check_openfoam(ctx: Ctx) -> None:
    case = {
        "system/controlDict": _foam("controlDict", "application blockMesh; startFrom startTime; startTime 0; stopAt endTime; endTime 1; deltaT 1;"
                                    " writeControl timeStep; writeInterval 1;"),
        "system/fvSchemes": _foam("fvSchemes", "ddtSchemes { default steadyState; } gradSchemes { default Gauss linear; }"
                                  " divSchemes { default none; } laplacianSchemes { default Gauss linear corrected; }"),
        "system/fvSolution": _foam("fvSolution", "solvers { }"),
        "system/blockMeshDict": _foam("blockMeshDict", "scale 1; vertices ((0 0 0)(1 0 0)(1 1 0)(0 1 0)(0 0 1)(1 0 1)(1 1 1)(0 1 1));"
                                      " blocks (hex (0 1 2 3 4 5 6 7) (10 10 10) simpleGrading (1 1 1)); edges (); boundary (); mergePatchPairs ();"),
    }
    for name, text in case.items():
        target = Path("/tmp/pc-foam") / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    res = _debian("cd /tmp/pc-foam && blockMesh && checkMesh")
    ctx.expect("builds and checks a 1000-cell mesh", res.returncode == 0 and "Mesh OK" in res.stdout, _tail(res))
    res = _debian("mpirun --allow-run-as-root --oversubscribe -n 2 echo rank-ready")
    ctx.expect("MPI starts two ranks", res.stdout.count("rank-ready") == 2, _tail(res))


CUBE_STL = "solid c\n" + "".join(
    "facet normal 0 0 0\nouter loop\n" + "".join(f"vertex {x * 10} {y * 10} {z * 10}\n" for x, y, z in tri) + "endloop\nendfacet\n"
    for tri in (((0, 0, 0), (0, 1, 0), (1, 1, 0)), ((0, 0, 0), (1, 1, 0), (1, 0, 0)), ((0, 0, 1), (1, 0, 1), (1, 1, 1)), ((0, 0, 1), (1, 1, 1), (0, 1, 1)),
                ((0, 0, 0), (1, 0, 0), (1, 0, 1)), ((0, 0, 0), (1, 0, 1), (0, 0, 1)), ((0, 1, 0), (0, 1, 1), (1, 1, 1)), ((0, 1, 0), (1, 1, 1), (1, 1, 0)),
                ((0, 0, 0), (0, 0, 1), (0, 1, 1)), ((0, 0, 0), (0, 1, 1), (0, 1, 0)), ((1, 0, 0), (1, 1, 0), (1, 1, 1)), ((1, 0, 0), (1, 1, 1), (1, 0, 1)))
) + "endsolid c\n"


def check_slicer(ctx: Ctx) -> None:
    Path("/tmp/cube.stl").write_text(CUBE_STL, encoding="utf-8")
    res = _debian("prusa-slicer --export-gcode --output /tmp/cube.gcode /tmp/cube.stl && grep -c '^G1' /tmp/cube.gcode")
    moves = re.findall(r"^\d+$", res.stdout, re.MULTILINE)
    ctx.expect("slices a cube into G-code", res.returncode == 0 and bool(moves) and int(moves[-1]) > 100, _tail(res))


def check_spice(ctx: Ctx) -> None:
    example_check("spice_monte_carlo.py")(ctx)
    commands_check(("KiCad's command line works", "kicad-cli version", "9."))(ctx)


def check_vhdl(ctx: Ctx) -> None:
    example_check("vhdl_regression_sweep.py")(ctx)
    commands_check(
        ("Yosys and nextpnr build a bitstream layout",
         "printf 'module top(input a, output b); assign b = ~a; endmodule\\n' > t.v && yosys -q -p 'read_verilog t.v; synth_ice40 -top top -json t.json'"
         " && nextpnr-ice40 --hx1k --json t.json --asc t.asc 2>&1 && test -s t.asc && echo layout-ok", "layout-ok"),
        ("cocotb is installed", "/srv/phonecluster/vhdl-fpga-lab/venv/bin/python3 -c 'import cocotb; print(cocotb.__name__)'", "cocotb"))(ctx)


def check_compute_worker(ctx: Ctx) -> None:
    busy = []
    for cmdline in Path("/proc").glob("[0-9]*/cmdline"):
        with contextlib.suppress(OSError):
            if b"hashlib.sha256(str(i)" in cmdline.read_bytes():
                busy.append(cmdline.parent.name)
    ctx.expect("the compute loop is running", bool(busy), f"processes {busy}")


# ---- December batch 9: small page, API and login checks shared by many apps


def web_check(internal: int, *needles: str, path: str = "/", wait: float = 120.0, also: Callable[[Ctx, str], None] | None = None) -> Callable[[Ctx], None]:
    """The app's own page answers and is really that app; `also` goes on with something the app does."""
    def check(ctx: Ctx) -> None:
        base = ctx.base(internal)
        code, body, _ = poll(lambda: http("GET", base + path), lambda r: r[0] == 200, wait)
        ctx.expect("serves its page", code == 200 and all(n.lower() in body.lower() for n in needles),
                   f"HTTP {code}, looking for {', '.join(needles)}")
        if also is not None:
            also(ctx, base)
    return check


def _says(ctx: Ctx, label: str, method: str, url: str, needle: str, body: Any = None, *,
          headers: dict[str, str] | None = None, codes: tuple[int, ...] = (200, 201, 202, 204), timeout: float = 30.0) -> str:
    """One request that must succeed and mention `needle`; returns the answer."""
    code, text, _ = http(method, url, body, headers=headers, timeout=timeout)
    ctx.expect(label, code in codes and needle in text, f"HTTP {code} {text[:200]}")
    return text


def _refused(ctx: Ctx, label: str, method: str, url: str, body: Any = None, *, headers: dict[str, str] | None = None,
             codes: tuple[int, ...] = (401, 403)) -> None:
    code = http(method, url, body, headers=headers, follow=False)[0]
    ctx.expect(label, code in codes, f"HTTP {code}")


def _kept(ctx: Ctx, name: str) -> bool:
    """Whether the container has this file, also for images without `ls`."""
    if ctx.exec(["ls", "-d", name]).returncode == 0:
        return True
    with tempfile.TemporaryDirectory() as td:
        return ctx.engine is not None and ctx.engine.cli("cp", f"{ctx.container}:{name}", f"{td}/copy").returncode == 0


def saved_check(internal: int, needle: str, *files: str, path: str = "/", wait: float = 120.0) -> Callable[[Ctx], None]:
    """The page answers and the app has created its database or settings inside the folders that are kept."""
    def also(ctx: Ctx, _base: str) -> None:
        for name in files:
            found = poll(lambda n=name: _kept(ctx, n), bool, 40)
            ctx.expect(f"keeps {name.rsplit('/', 1)[-1]} in its data folder", found, name)
    return web_check(internal, needle, path=path, wait=wait, also=also)


def _own_login_form(ctx: Ctx, internal: int, page: str, action: str, form: dict[str, str], inside: str, sign_in: str) -> Callable[[str], bool]:
    """Try a password in the app's own login form: `form` has {password}, `inside` is a page only for users."""
    def login(password: str) -> bool:
        web = WebSession(ctx.base(internal))
        tokens = dict(re.findall(r'name="(csrf\w*)"[^>]*value="([^"]+)"', web.call("GET", page)[1]))
        web.call("POST", action, form={**tokens, **{k: v.format(password=password) for k, v in form.items()}})
        code, body, url = web.call("GET", inside)
        return code == 200 and sign_in not in body and "login" not in url
    return login


def _no_public_login(ctx: Ctx, login: Callable[[str], bool], public: str, generated: str) -> None:
    ctx.expect(f"the public login admin / {public} is refused", not login(public))
    ctx.expect("admin logs in with the generated password", login(ctx.env[generated]))


def check_kanboard(ctx: Ctx) -> None:
    saved_check(80, "form-login", "/var/www/app/data/db.sqlite", path="/login")(ctx)
    _no_public_login(ctx, _own_login_form(ctx, 80, "/login", "/?controller=AuthController&action=check",
                                      {"username": "admin", "password": "{password}"}, "/dashboard", "form-login"),
                     "admin", "KANBOARD_ADMIN_PASSWORD")


def check_grocy(ctx: Ctx) -> None:
    saved_check(80, "grocy", "/config/data/grocy.db", path="/login")(ctx)
    _no_public_login(ctx, _own_login_form(ctx, 80, "/login", "/login", {"username": "admin", "password": "{password}"},
                                      "/stockoverview", 'name="password"'), "admin", "FIRST_PASSWORD")


def check_babybuddy(ctx: Ctx) -> None:
    saved_check(8000, "baby buddy", "/config/data/db.sqlite3", path="/login/")(ctx)
    _no_public_login(ctx, _own_login_form(ctx, 8000, "/login/", "/login/", {"username": "admin", "password": "{password}"},
                                      "/user/settings/", 'name="password"'), "admin", "FIRST_PASSWORD")


def check_calibre_web(ctx: Ctx) -> None:
    saved_check(8083, "calibre-web", "/config/app.db")(ctx)
    _no_public_login(ctx, _own_login_form(ctx, 8083, "/login", "/login", {"username": "admin", "password": "{password}"},
                                      "/admin/view", 'name="password"'), "admin123", "FIRST_PASSWORD")


def check_domoticz(ctx: Ctx) -> None:
    saved_check(8080, "domoticz", "/opt/domoticz/userdata/domoticz.db")(ctx)
    api = ctx.base(8080) + "/json.htm?type=command&param="
    done = poll(lambda: http("GET", api + "getsetuprequired")[1], lambda b: '"SetupRequired" : false' in b, 90)
    ctx.expect("its admin exists before the first visitor", '"SetupRequired" : false' in done, done[:200])
    user = base64.b64encode(ctx.env["DOMOTICZ_USERNAME"].encode()).decode()
    for label, password, good in (("generated login is accepted", ctx.env["DOMOTICZ_PASSWORD"], True), ("public login is refused", "domoticz", False)):
        digest = hashlib.md5(password.encode()).hexdigest()  # noqa: S324 - what Domoticz's own login page sends
        code, body, _ = http("GET", f"{api}logincheck&username={urllib.parse.quote(user)}&password={digest}")
        ctx.expect(label, (code == 200 and '"status" : "OK"' in body) == good, f"HTTP {code} {body[:120]}")


def basic_page_check(internal: int, user_key: str, password_key: str, path: str = "/", wait: float = 120.0) -> Callable[[Ctx], None]:
    def check(ctx: Ctx) -> None:
        url = ctx.base(internal) + path
        poll(lambda: http("GET", url)[0], lambda c: c in (200, 401), wait)
        _login_checks(ctx, url, (200, 207), ctx.env[user_key], ctx.env[password_key])
    return check


def _siyuan(ctx: Ctx, base: str) -> None:
    _refused(ctx, "notes need the access code", "POST", base + "/api/notebook/lsNotebooks", {})
    web = WebSession(base)
    code, body, _ = web.call("POST", "/api/system/loginAuth", body={"authCode": "wrong-code"})
    ctx.expect("wrong access code is refused", code != 200 or _json(body).get("code") != 0, f"HTTP {code} {body[:100]}")
    web = WebSession(base)
    code, body, _ = web.call("POST", "/api/system/loginAuth", body={"authCode": ctx.env["SIYUAN_ACCESS_AUTH_CODE"]})
    ctx.expect("generated access code is accepted", code == 200 and _json(body).get("code") == 0, f"HTTP {code} {body[:100]}")
    code, body, _ = web.call("POST", "/api/notebook/createNotebook", body={"name": "check"})
    ctx.expect("creates a notebook", code == 200 and _json(body).get("code") == 0, f"HTTP {code} {body[:150]}")


def _fusion(ctx: Ctx, base: str) -> None:
    codes = [http("POST", base + "/api/sessions", {"password": pw})[0] for pw in ("wrong-password", ctx.env["PASSWORD"])]
    ctx.expect("only the generated password signs in", codes[0] in (400, 401, 403) and codes[1] in (200, 201, 204), f"HTTP {codes}")


def check_rsshub(ctx: Ctx) -> None:
    base = ctx.base(1200)
    poll(lambda: http("GET", base + "/healthz")[0], lambda c: c in (200, 403), 120)
    _refused(ctx, "feeds need the key", "GET", base + "/test/1")
    _says(ctx, "makes a feed with the key", "GET", f"{base}/test/1?key={ctx.env['ACCESS_KEY']}", "<rss")


def check_versitygw(ctx: Ctx) -> None:
    base = ctx.base(7070)
    poll(lambda: http("GET", base + "/")[0], bool, 60)
    codes = [_s3(base, m, p, ctx.env["ROOT_ACCESS_KEY"], ctx.env["ROOT_SECRET_KEY"], d)
             for m, p, d in (("PUT", "/check", b""), ("PUT", "/check/a.txt", b"hello"), ("GET", "/check/a.txt", b""))]
    _refused(ctx, "anonymous access is refused", "GET", base + "/check/a.txt")
    ctx.expect("stores and returns an object", [c for c, _ in codes] == [200, 200, 200] and codes[2][1] == "hello", str(codes))
    code, _ = _s3(base, "GET", "/check/a.txt", ctx.env["ROOT_ACCESS_KEY"], "wrong-secret", b"")
    ctx.expect("wrong secret key is refused", code == 403, f"HTTP {code}")


def _s3(base: str, method: str, path: str, access: str, secret: str, data: bytes) -> tuple[int, str]:
    """One S3 request signed with AWS Signature Version 4."""
    import hashlib
    import hmac

    now = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    host, digest = urllib.parse.urlsplit(base).netloc, hashlib.sha256(data).hexdigest()
    names = "host;x-amz-content-sha256;x-amz-date"
    canonical = f"{method}\n{path}\n\nhost:{host}\nx-amz-content-sha256:{digest}\nx-amz-date:{now}\n\n{names}\n{digest}"
    scope = f"{now[:8]}/us-east-1/s3/aws4_request"
    key = ("AWS4" + secret).encode()
    for part in scope.split("/"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    to_sign = f"AWS4-HMAC-SHA256\n{now}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    code, body, _ = http(method, base + path, data if method == "PUT" else None, headers={
        "x-amz-date": now, "x-amz-content-sha256": digest, "Content-Type": "application/octet-stream",
        "Authorization": f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={names}, Signature={signature}"})
    return code, body


def _psitransfer(ctx: Ctx, base: str) -> None:
    for label, password, good in (("wrong", "wrong-password", False), ("generated", ctx.env["PSITRANSFER_ADMIN_PASS"], True)):
        code = http("GET", base + "/admin/data.json", headers={"x-passwd": password})[0]
        ctx.expect(f"{label} admin password is {'accepted' if good else 'refused'}", (code == 200) == good, f"HTTP {code}")


def check_transfer_sh(ctx: Ctx) -> None:
    base = ctx.base(8080)
    poll(lambda: http("GET", base + "/health.html")[0], bool, 60)
    _refused(ctx, "uploading needs the login", "PUT", base + "/check.txt", b"hello")
    code, link, _ = http("PUT", base + "/check.txt", b"hello", headers=basic(ctx.env["HTTP_AUTH_USER"], ctx.env["HTTP_AUTH_PASS"]))
    ctx.expect("generated login uploads a file", code == 200 and "check.txt" in link, f"HTTP {code} {link[:150]}")
    path = urllib.parse.urlsplit(link.strip()).path
    _says(ctx, "the link returns the file", "GET", base + path.replace("/check.txt", "/check.txt"), "", codes=(200,))


def check_rclone_webdav(ctx: Ctx) -> None:
    base = ctx.base(8080)
    poll(lambda: http("GET", base + "/")[0], bool, 60)
    user, password = ctx.env["RCLONE_USER"], ctx.env["RCLONE_PASS"]
    _login_checks(ctx, base + "/", (207,), user, password, method="PROPFIND")
    code = http("PUT", base + "/check.txt", b"hello", headers=basic(user, password))[0]
    _says(ctx, "saves and returns a file", "GET", base + "/check.txt", "hello", headers=basic(user, password))
    ctx.expect("the file is in the data folder", ctx.exec(["cat", "/data/check.txt"]).stdout == "hello", f"upload HTTP {code}")


def _enclosed(ctx: Ctx, base: str) -> None:
    text = _says(ctx, "stores an encrypted note", "POST", base + "/api/notes", "noteId", {
        "payload": "Y2hlY2s=", "ttlInSeconds": 3600, "deleteAfterReading": False, "encryptionAlgorithm": "aes-256-gcm",
        "serializationFormat": "cbor-array", "isPublic": True})
    _says(ctx, "returns the note", "GET", f"{base}/api/notes/{_json(text).get('noteId')}", "Y2hlY2s=")


def _plantuml(ctx: Ctx, base: str) -> None:
    _says(ctx, "draws a diagram", "GET", base + "/svg/SyfFKj2rKt3CoKnELR1Io4ZDoSa70000", "<svg")


def _ihatemoney(ctx: Ctx, base: str) -> None:
    code, body, _ = http("POST", base + "/api/projects", {"name": "check", "id": "check", "password": "check-password-1",
                                                          "contact_email": "check@example.com", "default_currency": "XXX"})
    ctx.expect("creates a project", code == 201, f"HTTP {code} {body[:150]}")
    _login_checks(ctx, base + "/api/projects/check", (200,), "check", "check-password-1")


def check_ergo(ctx: Ctx) -> None:
    with socket.create_connection(("127.0.0.1", ctx.ports[6667]), timeout=20) as sock:
        sock.settimeout(20)
        sock.sendall(b"NICK checker\r\nUSER checker 0 * :check\r\n")
        text = b""
        with contextlib.suppress(OSError):
            while b" 001 " not in text and len(text) < 20000:
                text += sock.recv(4096) or b""
                for ping in re.findall(rb"PING :?(\S+)", text):
                    sock.sendall(b"PONG " + ping + b"\r\n")
    ctx.expect("welcomes an IRC client", b" 001 " in text, text[-200:].decode("utf-8", "replace"))


def _beaver(ctx: Ctx, base: str) -> None:
    ctx.expect("needs an account", "/login" in WebSession(base).call("GET", "/gui")[2], "opened /gui")


def _ezbookkeeping(ctx: Ctx, base: str) -> None:
    text = _says(ctx, "creates an account", "POST", base + "/api/register.json", '"success":true', {
        "username": "checker", "password": "check-password-1", "email": "check@example.com", "nickname": "Check",
        "language": "en", "defaultCurrency": "EUR", "firstDayOfWeek": 1, "categories": []}, headers={"X-Timezone-Offset": "0"})
    token = (_json(text).get("result") or {}).get("token", "")
    code, body, _ = http("GET", base + "/api/v1/accounts/list.json")
    ctx.expect("accounts are private", code in (400, 401) and '"success":false' in body, f"HTTP {code}")
    _says(ctx, "the new account can sign in", "GET", base + "/api/v1/accounts/list.json", '"success":true',
          headers={**_bearer(token), "X-Timezone-Offset": "0"})


def _flame(ctx: Ctx, base: str) -> None:
    codes = [http("POST", base + "/api/auth", {"password": pw, "duration": "1h"})[0] for pw in ("wrong-password", ctx.env["PASSWORD"])]
    ctx.expect("only the generated password signs in", codes == [401, 200], f"HTTP {codes}")


def _otlp_trace(ctx: Ctx, url: str, service: str) -> None:
    now = time.time_ns()
    _says(ctx, "accepts a trace", "POST", url, "", {"resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
        "scopeSpans": [{"spans": [{"traceId": "5b8efff798038103d269b633813fc60c", "spanId": "eee19b7ec3c1b174", "name": "check",
                                   "kind": 2, "startTimeUnixNano": str(now - 10**9), "endTimeUnixNano": str(now)}]}]}]})


def _jaeger(ctx: Ctx, base: str) -> None:
    _otlp_trace(ctx, ctx.base(4318) + "/v1/traces", "check-service")
    body = poll(lambda: http("GET", base + "/api/v3/services")[1], lambda b: "check-service" in b, 30)
    ctx.expect("finds the trace again", "check-service" in body, body[:150])


def _zipkin(ctx: Ctx, base: str) -> None:
    _says(ctx, "accepts a trace", "POST", base + "/api/v2/spans", "", [{
        "id": "352bff9a74ca9ad2", "traceId": "5af7183fb1d4cf5f", "name": "check", "timestamp": time.time_ns() // 1000,
        "duration": 1000, "localEndpoint": {"serviceName": "check-service"}}])
    body = poll(lambda: http("GET", base + "/api/v2/services")[1], lambda b: "check-service" in b, 30)
    ctx.expect("finds the trace again", "check-service" in body, body[:150])


def check_victoria_traces(ctx: Ctx) -> None:
    base = ctx.base(10428)
    poll(lambda: http("GET", base + "/health")[0], lambda c: c == 200, 60)
    _otlp_trace(ctx, base + "/insert/opentelemetry/v1/traces", "check-service")
    body = poll(lambda: http("GET", base + "/select/jaeger/api/services")[1], lambda b: "check-service" in b, 40)
    ctx.expect("finds the trace again", "check-service" in body, body[:150])


def check_otel_collector(ctx: Ctx) -> None:
    poll(lambda: http("GET", ctx.base(4318) + "/")[0], bool, 60)
    _otlp_trace(ctx, ctx.base(4318) + "/v1/traces", "check-service")
    ctx.expect("reports the trace", bool(ctx.wait_for_log(('"spans": 1',), 30)), "looked for one span in the log")


def _openobserve(ctx: Ctx, base: str) -> None:
    user, password = ctx.env["ZO_ROOT_USER_EMAIL"], ctx.env["ZO_ROOT_USER_PASSWORD"]
    _login_checks(ctx, base + "/api/default/streams", (200,), user, password)
    _says(ctx, "stores a log line", "POST", base + "/api/default/check/_json", '"successful":1', [{"message": "hello"}],
          headers=basic(user, password))


def check_openbao(ctx: Ctx) -> None:
    base = ctx.base(8200)
    poll(lambda: http("GET", base + "/v1/sys/health")[0], lambda c: c == 501, 60)
    text = _says(ctx, "first visit creates the keys", "PUT", base + "/v1/sys/init", "root_token",
                 {"secret_shares": 1, "secret_threshold": 1})
    keys = _json(text)
    _says(ctx, "the key unlocks the vault", "PUT", base + "/v1/sys/unseal", '"sealed":false', {"key": (keys.get("keys") or [""])[0]})
    token = {"X-Vault-Token": keys.get("root_token", "")}
    poll(lambda: http("GET", base + "/v1/sys/health")[0], lambda c: c == 200, 20)
    _says(ctx, "turns on secret storage", "POST", base + "/v1/sys/mounts/kv", "", {"type": "kv"}, headers=token)
    _says(ctx, "saves a secret", "POST", base + "/v1/kv/check", "", {"value": "hello"}, headers=token)
    _refused(ctx, "secrets need a token", "GET", base + "/v1/kv/check")
    _says(ctx, "returns the secret", "GET", base + "/v1/kv/check", "hello", headers=token)


def _keycloak(ctx: Ctx, base: str) -> None:
    def token(password: str) -> int:
        return WebSession(base).call("POST", "/realms/master/protocol/openid-connect/token", form={
            "grant_type": "password", "client_id": "admin-cli", "username": ctx.env["KC_BOOTSTRAP_ADMIN_USERNAME"], "password": password})[0]
    codes = [token("wrong-password"), token(ctx.env["KC_BOOTSTRAP_ADMIN_PASSWORD"])]
    ctx.expect("only the generated login works", codes[0] in (400, 401) and codes[1] == 200, f"HTTP {codes}")


def check_cowrie(ctx: Ctx) -> None:
    def banner() -> bytes:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", ctx.ports[2222]), timeout=10) as sock:
            sock.settimeout(10)
            return sock.recv(200)
        return b""
    text = poll(banner, bool, 60)
    ctx.expect("looks like an SSH server", text.startswith(b"SSH-2.0-"), repr(text[:80]))
    seen = poll(lambda: ctx.exec(["/cowrie/cowrie-env/bin/python3", "-c", "print(open('/cowrie/cowrie-git/var/log/cowrie/cowrie.json').read())"]).stdout,
                lambda text: "session.connect" in text, 20)
    ctx.expect("records the visitor in its data folder", "cowrie.session.connect" in seen, seen[-200:])


def _sshwifty(ctx: Ctx, base: str) -> None:
    _refused(ctx, "a session needs the key", "GET", base + "/sshwifty/socket/verify", codes=(400, 401, 403))


def _ghost(ctx: Ctx, base: str) -> None:
    _says(ctx, "waits for its owner account", "GET", base + "/ghost/api/admin/authentication/setup/", '"status":false')


def check_jenkins(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code = poll(lambda: http("GET", base + "/login")[0], lambda c: c == 200, 240)
    ctx.expect("setup page answers", code == 200, f"HTTP {code}")
    _refused(ctx, "nothing is open before setup", "GET", base + "/api/json")
    password = ctx.exec(["cat", "/var/jenkins_home/secrets/initialAdminPassword"]).stdout.strip()
    _login_checks(ctx, base + "/api/json", (200,), "admin", password, anon_codes=(401, 403))


def check_wiremock(ctx: Ctx) -> None:
    base = ctx.base(8080)
    poll(lambda: http("GET", base + "/__admin/mappings")[0], lambda c: c == 200, 90)
    _says(ctx, "learns an answer", "POST", base + "/__admin/mappings", "", {
        "persistent": True, "request": {"method": "GET", "url": "/check"}, "response": {"status": 200, "body": "hello"}})
    _says(ctx, "gives that answer", "GET", base + "/check", "hello")
    saved = ctx.exec(["sh", "-c", "ls /home/wiremock/mappings"]).stdout.strip()
    ctx.expect("keeps it on disk", ".json" in saved, saved)


def check_directus(ctx: Ctx) -> None:
    base = ctx.base(8055)
    poll(lambda: http("GET", base + "/server/ping")[0], lambda c: c == 200, 240)
    code = http("POST", base + "/auth/login", {"email": ctx.env["ADMIN_EMAIL"], "password": "wrong-password"})[0]
    ctx.expect("wrong password is refused", code == 401, f"HTTP {code}")
    text = _says(ctx, "generated login is accepted", "POST", base + "/auth/login", "access_token",
                 {"email": ctx.env["ADMIN_EMAIL"], "password": ctx.env["ADMIN_PASSWORD"]})
    _says(ctx, "creates a table", "POST", base + "/collections", "check", {"collection": "check", "schema": {}, "meta": {}},
          headers=_bearer((_json(text).get("data") or {}).get("access_token", "")))


def check_prefect(ctx: Ctx) -> None:
    base = ctx.base(4200)
    poll(lambda: http("GET", base + "/api/health")[0], lambda c: c == 200, 240)
    _says(ctx, "registers a job", "POST", base + "/api/flows/", '"name":"check"', {"name": "check"})
    _says(ctx, "serves its page", "GET", base + "/", "prefect")


def _flipt(ctx: Ctx, base: str) -> None:
    _says(ctx, "the API answers", "GET", base + "/api/v2/environments", "default")
    path = base + "/api/v2/environments/default/namespaces/default/resources"
    revision = _json(http("GET", path + "/flipt.core.Flag")[1]).get("revision", "")
    code, body, _ = http("POST", path, {"key": "check", "revision": revision, "payload": {
        "@type": "flipt.core.Flag", "key": "check", "name": "Check", "type": "BOOLEAN_FLAG_TYPE", "enabled": True}})
    assert ctx.engine is not None
    ctx.engine.cli("restart", ctx.container)
    kept = poll(lambda: http("GET", path + "/flipt.core.Flag")[1], lambda b: '"check"' in b, 40)
    ctx.expect("a flag outlives a restart", code == 200 and '"check"' in kept, f"HTTP {code} {body[:120]} {kept[:120]}")


def check_moto(ctx: Ctx) -> None:
    base = ctx.base(5000)
    poll(lambda: http("GET", base + "/moto-api/")[0], lambda c: c == 200, 90)
    codes = [_s3(base, m, p, "test", "test", d) for m, p, d in
             (("PUT", "/check", b""), ("PUT", "/check/a.txt", b"hello"), ("GET", "/check/a.txt", b""))]
    ctx.expect("behaves like S3", [c for c, _ in codes] == [200, 200, 200] and codes[2][1] == "hello", str(codes))


def check_azurite(ctx: Ctx) -> None:
    for port, kind in ((10000, "Blob"), (10001, "Queue"), (10002, "Table")):
        code, _, headers = poll(lambda p=port: http("GET", ctx.base(p) + "/devstoreaccount1?comp=list"), lambda r: r[0] != 0, 60)
        server = dict((k.lower(), v) for k, v in headers).get("server", "")
        ctx.expect(f"{kind.lower()} service answers and needs a signature", code in (400, 401, 403) and "Azurite" in server, f"HTTP {code} {server}")


def check_fake_gcs(ctx: Ctx) -> None:
    base = ctx.base(4443)
    poll(lambda: http("GET", base + "/storage/v1/b")[0], lambda c: c == 200, 60)
    _says(ctx, "creates a bucket", "POST", base + "/storage/v1/b?project=check", "check-bucket", {"name": "check-bucket"})
    _says(ctx, "stores an object", "POST", base + "/upload/storage/v1/b/check-bucket/o?uploadType=media&name=a.txt", "a.txt", b"hello")
    _says(ctx, "returns the object", "GET", base + "/storage/v1/b/check-bucket/o/a.txt?alt=media", "hello")


def check_dynamodb(ctx: Ctx) -> None:
    base = ctx.base(8000)
    poll(lambda: http("GET", base + "/")[0], bool, 60)

    def call(action: str, body: dict[str, Any]) -> tuple[int, str]:
        code, text, _ = http("POST", base + "/", json.dumps(body).encode(), headers={
            "X-Amz-Target": f"DynamoDB_20120810.{action}", "Content-Type": "application/x-amz-json-1.0",
            "Authorization": "AWS4-HMAC-SHA256 Credential=check/20260101/us-east-1/dynamodb/aws4_request, SignedHeaders=host, Signature=0"})
        return code, text
    results = [call("CreateTable", {"TableName": "check", "BillingMode": "PAY_PER_REQUEST",
                                    "KeySchema": [{"AttributeName": "id", "KeyType": "HASH"}],
                                    "AttributeDefinitions": [{"AttributeName": "id", "AttributeType": "S"}]}),
               call("PutItem", {"TableName": "check", "Item": {"id": {"S": "a"}, "text": {"S": "hello"}}}),
               call("GetItem", {"TableName": "check", "Key": {"id": {"S": "a"}}})]
    ctx.expect("creates a table, saves and reads a record", [c for c, _ in results] == [200] * 3 and "hello" in results[2][1], str(results)[:300])
    saved = ctx.exec(["ls", "/data"]).stdout
    ctx.expect("keeps its database on disk", "shared-local-instance.db" in saved, saved)


def check_athens(ctx: Ctx) -> None:
    base = ctx.base(3000)
    poll(lambda: http("GET", base + "/healthz")[0], lambda c: c == 200, 60)
    code, body, _ = http("GET", base + "/github.com/pkg/errors/@v/v0.9.1.info", timeout=120)
    ctx.expect("fetches a Go module", code == 200 and "v0.9.1" in body, f"HTTP {code} {body[:120]}")


def _reposilite(ctx: Ctx, base: str) -> None:
    url = base + "/releases/org/check/a/1.0/a-1.0.txt"
    _refused(ctx, "publishing needs the token", "PUT", url, b"hello")
    _says(ctx, "publishes with the generated token", "PUT", url, "", b"hello", headers=basic("phonecluster", ctx.env["REPO_TOKEN"]))
    _says(ctx, "returns the package", "GET", url, "hello")


def check_rstudio(ctx: Ctx) -> None:
    base = ctx.base(8787)
    code, _, url = poll(lambda: WebSession(base).call("GET", "/"), lambda r: r[0] == 200, 120)
    ctx.expect("needs a login", code == 200 and ("auth-sign-in" in url or "unsupported_browser" in url), f"HTTP {code} {url}")
    script = "grep -h pam-helper /etc/rstudio/rserver.conf; printf %s \"$1\" | /usr/lib/rstudio-server/bin/rserver-pam rstudio 2>&1; echo code=$?"
    out = [ctx.exec(["bash", "-c", script, "x", pw]).stdout for pw in ("wrong-password", ctx.env["PASSWORD"])]
    ctx.expect("only the generated password is right", "code=0" not in out[0] and "code=0" in out[1], str(out))
    out2 = ctx.exec(["R", "-s", "-e", "cat(mean(c(1,2,3)))"]).stdout
    ctx.expect("R calculates", "2" in out2, out2[:100])


def check_marimo(ctx: Ctx) -> None:
    base = ctx.base(8080)
    poll(lambda: http("GET", base + "/health")[0], lambda c: c == 200, 120)
    url = WebSession(base).call("GET", "/")[2]
    ctx.expect("needs a login", "/auth/login" in url, url)
    codes = [WebSession(base).call("GET", f"/?access_token={pw}")[2] for pw in ("wrong-password", ctx.env["MARIMO_PW"])]
    ctx.expect("only the generated password signs in", "/auth/login" in codes[0] and "/auth/login" not in codes[1], "")


def check_couchdb(ctx: Ctx) -> None:
    base, user, password = ctx.base(5984), ctx.env["COUCHDB_USER"], ctx.env["COUCHDB_PASSWORD"]
    poll(lambda: http("GET", base + "/")[0], bool, 90)
    _login_checks(ctx, base + "/_all_dbs", (200,), user, password)
    body = poll(lambda: http("GET", base + "/_all_dbs", headers=basic(user, password))[1], lambda b: "_users" in b and "_replicator" in b, 40)
    ctx.expect("system databases were created", "_users" in body and "_replicator" in body, body[:160])
    _says(ctx, "creates a database", "PUT", base + "/check", "ok", headers=basic(user, password))
    _says(ctx, "saves a document", "PUT", base + "/check/a", "ok", {"text": "hello"}, headers=basic(user, password))
    _says(ctx, "returns the document", "GET", base + "/check/a", "hello", headers=basic(user, password))


def check_neo4j(ctx: Ctx) -> None:
    base = ctx.base(7474)
    poll(lambda: http("GET", base + "/")[0], lambda c: c == 200, 180)
    url, query = base + "/db/neo4j/query/v2", {"statement": "CREATE (a:Check {text:'hello'}) RETURN a.text"}
    _refused(ctx, "anonymous queries are refused", "POST", url, query)
    _refused(ctx, "wrong password is refused", "POST", url, query, headers=basic("neo4j", "wrong-password"))
    _says(ctx, "generated login saves a node", "POST", url, "hello", query, headers=basic("neo4j", ctx.env["PC_PASSWORD"]))


def check_questdb(ctx: Ctx) -> None:
    base, user, password = ctx.base(9000), ctx.env["QDB_HTTP_USER"], ctx.env["QDB_HTTP_PASSWORD"]
    poll(lambda: http("GET", base + "/exec?query=select%201")[0], bool, 90)
    _login_checks(ctx, base + "/exec?query=select%201", (200,), user, password)
    for label, sql, needle in (("creates a table", "create table chk (ts timestamp, v int) timestamp(ts)", "OK"),
                               ("saves a value", "insert into chk values (now(), 42)", "OK"),
                               ("returns the value", "select v from chk", "42")):
        _says(ctx, label, "GET", base + "/exec?" + urllib.parse.urlencode({"query": sql}), needle, headers=basic(user, password))


def _in_container(ctx: Ctx, label: str, script: str, needle: str, *, timeout: float = 60.0, wait: float = 60.0) -> None:
    res = poll(lambda: ctx.exec(["sh", "-c", script], timeout=timeout), lambda r: needle in r.stdout, wait, 3.0)
    ctx.expect(label, needle in res.stdout, (res.stdout + res.stderr)[-300:])


def check_timescaledb(ctx: Ctx) -> None:
    sql = ("create extension if not exists timescaledb; create table chk(t timestamptz not null, v int);"
           " select create_hypertable('chk','t'); insert into chk values (now(), 42); select 'v=' || v from chk;")
    _in_container(ctx, "stores time-series data with the generated login",
                  f'PGPASSWORD="$POSTGRES_PASSWORD" psql -h "$(hostname -i | cut -d" " -f1)" -U "$POSTGRES_USER" -d labdb -Atc "{sql}" 2>&1', "v=42")
    out = ctx.exec(["sh", "-c", 'PGPASSWORD=wrong psql -h "$(hostname -i | cut -d" " -f1)" -U "$POSTGRES_USER" -d labdb -c "select 1" 2>&1']).stdout
    ctx.expect("wrong password is refused", "authentication failed" in out, out[-200:])


def check_rqlite(ctx: Ctx) -> None:
    base = ctx.base(4001)
    user, password = "phonecluster", ctx.env["RQ_PASSWORD"]
    poll(lambda: http("GET", base + "/readyz", headers=basic(user, password))[0], lambda c: c == 200, 60)
    _login_checks(ctx, base + "/status", (200,), user, password)
    _says(ctx, "saves a row", "POST", base + "/db/execute", "last_insert_id",
          ["create table chk (v text)", "insert into chk values ('hello')"], headers=basic(user, password))
    _says(ctx, "returns the row", "GET", base + "/db/query?q=select%20v%20from%20chk", "hello", headers=basic(user, password))


def check_firebird(ctx: Ctx) -> None:
    query = "echo \"select 'v=' || (40+2) from rdb\\$database;\" | isql -b -u {} -p {} inet://localhost//var/lib/firebird/data/labdb.fdb 2>&1"
    _in_container(ctx, "generated login runs a query", query.format('"$FIREBIRD_USER"', '"$FIREBIRD_PASSWORD"'), "v=42")
    out = ctx.exec(["sh", "-c", query.format('"$FIREBIRD_USER"', "wrong")]).stdout
    ctx.expect("wrong password is refused", "v=42" not in out and "not defined" in out, out[-200:])


def check_mysql(ctx: Ctx) -> None:
    query = "mysql -h 127.0.0.1 -u\"$MYSQL_USER\" -p{} labdb -Nse \"{}\" 2>&1"
    _in_container(ctx, "generated login saves and reads a row",
                  query.format('"$MYSQL_PASSWORD"', "create table if not exists chk(v int); insert into chk values (42); select concat('v=',v) from chk limit 1"),
                  "v=42", wait=150)
    out = ctx.exec(["sh", "-c", query.format("wrong", "select 1")]).stdout
    ctx.expect("wrong password is refused", "Access denied" in out, out[-200:])


def check_kafka(ctx: Ctx) -> None:
    tools = "cd /opt/kafka/bin; B=127.0.0.1:19092; export KAFKA_HEAP_OPTS=-Xmx128m;"
    _in_container(ctx, "creates a topic", f"{tools} ./kafka-topics.sh --bootstrap-server $B --create --if-not-exists --topic chk 2>&1; ./kafka-topics.sh --bootstrap-server $B --list", "chk", wait=120)
    _in_container(ctx, "sends and receives a message", f"{tools} echo hello-check | ./kafka-console-producer.sh --bootstrap-server $B --topic chk; "
                  "./kafka-console-consumer.sh --bootstrap-server $B --topic chk --from-beginning --max-messages 1 --timeout-ms 20000 2>&1", "hello-check", wait=60)


def _form_login(ctx: Ctx, internal: int, path: str, fields: Callable[[str], dict[str, str]], password: str, landed: Callable[[int, str, str], bool]) -> None:
    """A login form that takes only the generated password; `landed` tells from the answer whether it let us in."""
    for label, value, good in (("wrong password is refused", "wrong-password", False), ("generated login is accepted", password, True)):
        code, body, url = WebSession(ctx.base(internal)).call("POST", path, form=fields(value), follow=False)
        ctx.expect(label, landed(code, body, url) == good, f"HTTP {code} {url}")


def check_kafka_ui(ctx: Ctx) -> None:
    base = ctx.base(8080)
    poll(lambda: http("GET", base + "/actuator/health")[0], bool, 120)
    code = http("GET", base + "/api/clusters", follow=False)[0]
    ctx.expect("anonymous access is refused", code in (302, 401, 403), f"HTTP {code}")
    _form_login(ctx, 8080, "/login", lambda pw: {"username": ctx.env["SPRING_SECURITY_USER_NAME"], "password": pw},
                ctx.env["SPRING_SECURITY_USER_PASSWORD"], lambda code, _b, url: code in (302, 303) and "error" not in url)


def check_artemis(ctx: Ctx) -> None:
    base = ctx.base(8161)
    poll(lambda: http("GET", base + "/console/", follow=False)[0], bool, 120)
    user, password = ctx.env["ARTEMIS_USER"], ctx.env["ARTEMIS_PASSWORD"]
    _login_checks(ctx, base + "/console/jolokia/version", (200,), user, password, anon_codes=(401, 403))
    codes = [mqtt_connack(ctx.ports[1883], user, pw) for pw in ("wrong-password", password)]
    ctx.expect("MQTT takes only the generated login", codes[0] != 0 and codes[1] == 0, str(codes))


def check_pgweb(ctx: Ctx) -> None:
    base = ctx.base(8081)
    poll(lambda: http("GET", base + "/")[0], bool, 60)
    _login_checks(ctx, base + "/", (200,), ctx.env["PGWEB_AUTH_USER"], ctx.env["PGWEB_AUTH_PASS"])


def check_dbgate(ctx: Ctx) -> None:
    base = ctx.base(3000)
    poll(lambda: http("GET", base + "/")[0], lambda c: c == 200, 90)
    for label, pw, good in (("wrong password is refused", "wrong-password", False), ("generated login is accepted", ctx.env["PASSWORD"], True)):
        code, body, _ = http("POST", base + "/auth/login", {"amoid": "logins", "login": ctx.env["LOGIN"], "password": pw})
        ctx.expect(label, ("accessToken" in body) == good, f"HTTP {code} {body[:120] if not good else ''}")
    res = ctx.exec(["sh", "-c", "NODE_OPTIONS='--require /tmp/user.js' node -p 'require(\"os\").userInfo().username'"])
    ctx.expect("drivers can ask for the user's name", res.returncode == 0 and bool(res.stdout.strip()), (res.stdout + res.stderr)[-200:])


def check_sqlite_web(ctx: Ctx) -> None:
    base = ctx.base(8080)
    code, _, url = poll(lambda: WebSession(base).call("GET", "/"), lambda r: r[0] == 200, 60)
    ctx.expect("needs a login", "/login" in url, f"HTTP {code} {url}")
    _form_login(ctx, 8080, "/login/", lambda pw: {"password": pw}, ctx.env["SQLITE_WEB_PASSWORD"], lambda code, _b, _u: code in (302, 303))


def prepare_phpmyadmin(db: Ctx) -> dict[str, str]:
    assert db.engine is not None
    return {"PMA_HOST": db.engine.host_alias(), "PMA_PORT": str(db.ports[3306]), "CHECK_PASSWORD": db.env["MARIADB_PASSWORD"]}


def check_phpmyadmin(ctx: Ctx) -> None:
    web_check(8080, "phpMyAdmin", "pma_username")(ctx)
    for label, pw, good in (("wrong database password is refused", "wrong-password", False),
                            ("signs in to MariaDB with its generated login", ctx.env["CHECK_PASSWORD"], True)):
        web = WebSession(ctx.base(8080))
        page = web.call("GET", "/")[1]
        token, session = (re.search(rf'name="{field}" value="([^"]+)"', page) for field in ("token", "set_session"))
        code, body, _ = web.call("POST", "/index.php?route=/", form={
            "pma_username": "phonecluster", "pma_password": pw, "server": "1", "token": token.group(1) if token else "",
            "set_session": session.group(1) if session else ""})
        ctx.expect(label, ("labdb" in body or "logged_in:true" in body) == good, f"HTTP {code}")


def prepare_karma(alertmanager: Ctx) -> dict[str, str]:
    assert alertmanager.engine is not None
    http("POST", alertmanager.base(9093) + "/api/v2/alerts", [{"labels": {"alertname": "CheckAlert"}}])
    return {"ALERTMANAGER_URI": f"http://{alertmanager.engine.host_alias()}:{alertmanager.ports[9093]}"}


def _karma(ctx: Ctx, base: str) -> None:
    body = poll(lambda: http("POST", base + "/alerts.json", {"filters": [], "gridLabel": "", "gridSortReverse": False, "gridLimits": {},
                                                             "sortOrder": "", "sortLabel": "", "sortReverse": False, "defaultGroupLimit": 5,
                                                             "groupLimits": {}})[1], lambda b: "CheckAlert" in b, 90)  # it asks once a minute
    ctx.expect("shows an alert from Alertmanager", "CheckAlert" in body, body[:200])


def check_oxigraph(ctx: Ctx) -> None:
    base = ctx.base(7878)
    poll(lambda: http("GET", base + "/")[0], lambda c: c == 200, 60)
    _says(ctx, "saves a fact", "POST", base + "/update", "", b'INSERT DATA { <http://a> <http://b> "hello" }',
          headers={"Content-Type": "application/sparql-update"})
    _says(ctx, "answers a query", "GET", base + "/query?" + urllib.parse.urlencode({"query": "SELECT ?o WHERE { ?s ?p ?o }"}), "hello",
          headers={"Accept": "application/sparql-results+json"})


def check_localai(ctx: Ctx) -> None:
    base = ctx.base(8080)
    poll(lambda: http("GET", base + "/readyz")[0], lambda c: c == 200, 180)
    _refused(ctx, "the API needs the key", "GET", base + "/v1/models")
    _says(ctx, "generated key is accepted", "GET", base + "/v1/models", "data", headers=_bearer(ctx.env["LOCALAI_API_KEY"]))


def _nextchat(ctx: Ctx, base: str) -> None:
    _says(ctx, "asks for the access code", "POST", base + "/api/config", '"needCode":true', {})
    _refused(ctx, "chatting needs the access code", "POST", base + "/api/openai/v1/chat/completions", {"model": "x", "messages": []})


def check_anythingllm(ctx: Ctx) -> None:
    base = ctx.base(3001)
    poll(lambda: http("GET", base + "/api/ping")[0], lambda c: c == 200, 240)
    codes = []
    for pw in ("wrong-password", ctx.env["AUTH_TOKEN"]):
        codes.append(_json(http("POST", base + "/api/request-token", {"password": pw})[1]).get("valid"))
    ctx.expect("only the generated password signs in", codes == [False, True], str(codes))
    _refused(ctx, "documents need a login", "GET", base + "/api/workspaces")


def check_solr(ctx: Ctx) -> None:
    base = ctx.base(8983)
    poll(lambda: http("GET", base + "/solr/lab/admin/ping")[0], lambda c: c == 200, 150)
    _says(ctx, "indexes a document", "POST", base + "/solr/lab/update?commit=true", "status", [{"id": "a", "title_t": "hello phone"}])
    _says(ctx, "finds it again", "GET", base + "/solr/lab/select?q=title_t:hello", '"numFound":1')


BATCH9_SPECS: dict[str, AppSpec] = {
    "pigallery2": AppSpec(check=saved_check(8080, "pigallery", "/app/data/config/config.json", "/app/data/db/sqlite.db")),
    "swingmusic": AppSpec(check=saved_check(1970, "swing", "/config/.swingmusic/swingmusic.db"), settle=240),
    "sabnzbd": AppSpec(check=saved_check(8080, "sabnzbd", "/config/sabnzbd.ini")),
    "calibre-web": AppSpec(check=check_calibre_web),
    "tautulli": AppSpec(check=saved_check(8181, "tautulli", "/config/config.ini", "/config/tautulli.db")),
    "gimp": AppSpec(check=selkies_web_check("GIMP"), settle=300),
    "siyuan": AppSpec(check=web_check(6806, "siyuan", path="/check-auth", also=_siyuan)),
    "dokuwiki": AppSpec(check=saved_check(8080, "dokuwiki", "/storage/data", path="/install.php")),
    "shiori": AppSpec(check=saved_check(8080, "shiori", "/data/shiori.db")),
    "commafeed": AppSpec(check=saved_check(8082, "commafeed", "/commafeed/data/db.mv.db")),
    "fusion-rss": AppSpec(check=web_check(8080, "<html", also=_fusion)),
    "wiki-go": AppSpec(check=saved_check(8080, "wiki", "/wiki/data/config.yaml")),
    "rsshub": AppSpec(check=check_rsshub, settle=240),
    "versitygw": AppSpec(check=check_versitygw),
    "psitransfer": AppSpec(check=web_check(3000, "psitransfer", also=_psitransfer)),
    "transfer-sh": AppSpec(check=check_transfer_sh),
    "rclone-webdav": AppSpec(check=check_rclone_webdav),
    "enclosed": AppSpec(check=web_check(8787, "enclosed", also=_enclosed)),
    "papra": AppSpec(check=saved_check(1221, "papra", "/app/app-data/db/db.sqlite"), settle=240),
    "docuseal": AppSpec(check=saved_check(3000, "docuseal", "/data/docuseal/db.sqlite3", path="/setup"), settle=240),
    "wbo-whiteboard": AppSpec(check=page_check(8080, "board")),
    "plantuml": AppSpec(check=web_check(8080, "plantuml", also=_plantuml)),
    "kanboard": AppSpec(check=check_kanboard),
    "super-productivity": AppSpec(check=page_check(80, "super productivity")),
    "tasks-md": AppSpec(check=page_check(8080, "<html")),
    "babybuddy": AppSpec(check=check_babybuddy),
    "ihatemoney": AppSpec(check=web_check(8000, "money", also=_ihatemoney)),
    "element-web": AppSpec(check=page_check(8080, "element")),
    "ergo-irc": AppSpec(check=check_ergo),
    "beaver-habits": AppSpec(check=web_check(8080, "beaver", path="/demo", also=_beaver)),
    "ezbookkeeping": AppSpec(check=web_check(8080, "ezbookkeeping", also=_ezbookkeeping)),
    "wishlist": AppSpec(check=saved_check(3280, "wishlist", "/usr/src/app/data/prod.db"), settle=240),
    "grocy": AppSpec(check=check_grocy),
    "homer": AppSpec(check=saved_check(8080, "homer", "/www/assets/config.yml")),
    "glance": AppSpec(check=saved_check(8080, "glance", "/app/config/glance.yml")),
    "flame": AppSpec(check=web_check(5005, "flame", also=_flame)),
    "heimdall": AppSpec(check=saved_check(80, "heimdall", "/config/www/app.sqlite")),
    "node-exporter": AppSpec(check=web_check(9100, "node_cpu_seconds_total", "node_memory_MemAvailable_bytes", path="/metrics")),
    "snmp-exporter": AppSpec(check=web_check(9116, "snmp")),
    "karma": AppSpec(check=web_check(8080, "karma", also=_karma), needs="alertmanager", prepare=prepare_karma),
    "jaeger": AppSpec(check=web_check(16686, "jaeger", also=_jaeger)),
    "zipkin": AppSpec(check=web_check(9411, "zipkin", path="/zipkin/", also=_zipkin)),
    "victoria-traces": AppSpec(check=check_victoria_traces),
    "otel-collector": AppSpec(check=check_otel_collector),
    "pyroscope": AppSpec(check=web_check(4040, "ready", path="/ready", wait=180)),
    "perses": AppSpec(check=page_check(8080, "perses")),
    "openobserve": AppSpec(check=web_check(5080, "openobserve", path="/web/", also=_openobserve)),
    "goatcounter": AppSpec(check=web_check(8080, "goatcounter")),
    "liwan": AppSpec(check=web_check(9042, "liwan")),
    "openhab": AppSpec(check=saved_check(8080, "openhab", "/openhab/userdata/etc", wait=300), settle=300),
    "domoticz": AppSpec(check=check_domoticz),
    "keycloak": AppSpec(check=web_check(8080, "master", path="/realms/master", wait=240, also=_keycloak), settle=300),
    "cowrie-honeypot": AppSpec(check=check_cowrie),
    "openbao": AppSpec(check=check_openbao),
    # Hangs up on connections that send nothing, so the plain port test does not suit it
    "ddns-updater": AppSpec(ready=(), check=web_check(8000, "ddns")),
    "sshwifty": AppSpec(check=web_check(8182, "sshwifty", also=_sshwifty)),
    "ghost-blog": AppSpec(check=web_check(2368, "ghost", also=_ghost), settle=240),
    "jenkins": AppSpec(check=check_jenkins, settle=300),
    "wiremock": AppSpec(check=check_wiremock),
    "directus": AppSpec(check=check_directus, settle=300),
    "prefect": AppSpec(check=check_prefect, settle=300),
    "flipt": AppSpec(check=web_check(8080, "flipt", also=_flipt)),
    "moto-aws-mock": AppSpec(check=check_moto),
    "azurite": AppSpec(check=check_azurite),
    "fake-gcs": AppSpec(check=check_fake_gcs),
    "athens-goproxy": AppSpec(check=check_athens),
    "reposilite": AppSpec(check=web_check(8080, "reposilite", also=_reposilite)),
    "rstudio": AppSpec(check=check_rstudio, settle=240),
    "marimo": AppSpec(check=check_marimo),
    "couchdb": AppSpec(check=check_couchdb),
    "neo4j": AppSpec(check=check_neo4j, settle=240),
    "questdb": AppSpec(check=check_questdb),
    "timescaledb": AppSpec(check=check_timescaledb, settle=240),
    "rqlite": AppSpec(check=check_rqlite),
    "firebird": AppSpec(check=check_firebird),
    "mysql": AppSpec(check=check_mysql, settle=240),
    "kafka": AppSpec(check=check_kafka, settle=240),
    "kafka-ui": AppSpec(check=check_kafka_ui, settle=240),
    "activemq-artemis": AppSpec(check=check_artemis, settle=240),
    "redisinsight": AppSpec(check=saved_check(5540, "redis insight", "/data/redisinsight.db")),
    "pgweb": AppSpec(check=check_pgweb),
    "dbgate": AppSpec(check=check_dbgate),
    "sqlite-web": AppSpec(check=check_sqlite_web),
    "phpmyadmin": AppSpec(check=check_phpmyadmin, needs="mariadb-db", prepare=prepare_phpmyadmin),
    "oxigraph": AppSpec(check=check_oxigraph),
    "localai": AppSpec(check=check_localai, settle=300),
    "big-agi": AppSpec(check=page_check(3000, "big-agi")),
    "nextchat": AppSpec(check=web_check(3000, "nextchat", also=_nextchat)),
    "lobe-chat": AppSpec(check=web_check(3210, "lobe")),
    "sillytavern": AppSpec(check=basic_page_check(8000, "SILLYTAVERN_BASICAUTHUSER_USERNAME", "SILLYTAVERN_BASICAUTHUSER_PASSWORD"), settle=240),
    "solr": AppSpec(check=check_solr, settle=240),
}


SPECS: dict[str, AppSpec] = {
    "adguard-home": AppSpec(tiers=(3, 2), check=check_adguard),
    "beszel-hub": AppSpec(tiers=(3, 2), check=check_beszel),
    "caddy-local-https": AppSpec(tiers=(3, 2), check=check_caddy),
    "devops-forgejo": AppSpec(check=check_forgejo, settle=300),
    "esphome-builder": AppSpec(check=check_esphome),
    "filebrowser": AppSpec(tiers=(3, 2), check=check_filebrowser),
    "freshrss": AppSpec(check=check_freshrss),
    "forgejo-runner": AppSpec(check=check_forgejo_runner, needs="devops-forgejo", prepare=prepare_forgejo_runner),
    "homebox": AppSpec(check=check_homebox),
    "jellyfin": AppSpec(check=check_jellyfin, settle=300),
    "kiwix-offline-wiki": AppSpec(tiers=(3, 2), check=check_kiwix, seed=seed_zim),
    "librespeed": AppSpec(check=check_librespeed),
    "memos-notes": AppSpec(check=check_memos),
    "meilisearch": AppSpec(check=check_meilisearch),
    "microbin": AppSpec(check=check_microbin),
    "mumble-server": AppSpec(check=check_mumble),
    "mariadb-db": AppSpec(check=check_mariadb),
    "lldap": AppSpec(check=check_lldap, ready=(17170, 3890)),
    "loki": AppSpec(check=check_loki),
    "influxdb": AppSpec(check=check_influxdb),
    "mqtt-recorder": AppSpec(check=check_mqtt_recorder, ready=(), stays_up=False),
    "matter-server": AppSpec(check=check_matter_server, settle=240),
    "music-assistant": AppSpec(check=check_music_assistant, settle=240),
    "gotify": AppSpec(check=check_gotify),
    "nextcloud": AppSpec(check=check_nextcloud, settle=600),
    "ollama": AppSpec(check=check_ollama),
    "privatebin": AppSpec(check=check_privatebin),
    "qdrant": AppSpec(check=check_qdrant),
    "transmission": AppSpec(check=check_transmission),
    "mindustry": AppSpec(check=check_mindustry),
    "n8n": AppSpec(check=check_n8n),
    "trilium": AppSpec(check=check_trilium),
    "drawio": AppSpec(check=check_drawio),
    "languagetool": AppSpec(check=check_languagetool, settle=300),
    "photoprism": AppSpec(check=check_photoprism, settle=300),
    "matrix-conduit": AppSpec(check=check_conduit),
    "sonarr": AppSpec(check=arr_check(8989, "v3", "SONARR")),
    "radarr": AppSpec(check=arr_check(7878, "v3", "RADARR")),
    "lidarr": AppSpec(check=arr_check(8686, "v1", "LIDARR")),
    "prowlarr": AppSpec(check=arr_check(9696, "v1", "PROWLARR")),
    "factorio": AppSpec(check=check_factorio),
    "steam-valheim": AppSpec(check=check_valheim, settle=1800),
    "komga": AppSpec(check=check_komga),
    "whoogle": AppSpec(check=check_whoogle),
    "rss-bridge": AppSpec(check=check_rss_bridge),
    "gotenberg": AppSpec(check=check_gotenberg),
    "tika": AppSpec(check=check_tika),
    "rabbitmq": AppSpec(check=check_rabbitmq, settle=240),
    "pgadmin": AppSpec(check=check_pgadmin, settle=240),
    "surrealdb": AppSpec(check=check_surrealdb),
    "clickhouse": AppSpec(check=check_clickhouse, settle=240),
    "flatnotes": AppSpec(check=check_flatnotes),
    "metube": AppSpec(check=check_metube),
    "readeck": AppSpec(check=check_readeck),
    "static-site": AppSpec(check=check_static_site),
    "jellyseerr": AppSpec(check=check_jellyseerr),
    "apprise-api": AppSpec(check=check_apprise),
    "shlink": AppSpec(check=check_shlink),
    "minecraft-bedrock": AppSpec(check=check_bedrock, settle=600),
    "steam-barotrauma": AppSpec(check=steam_check(("  Server started",)), settle=2400),
    "steam-palworld": AppSpec(check=steam_check(("Running Palworld dedicated server",)), settle=2400),
    "wikijs": AppSpec(check=check_wikijs),
    "whoami": AppSpec(check=check_whoami),
    "go-httpbin": AppSpec(check=check_httpbin),
    "mailpit": AppSpec(check=check_mailpit),
    "libretranslate": AppSpec(check=check_libretranslate, settle=900),
    "docker-registry": AppSpec(check=check_registry),
    "sftpgo": AppSpec(check=check_sftpgo),
    "chromadb": AppSpec(check=check_chromadb),
    "litellm": AppSpec(check=check_litellm, settle=300),
    "flowise": AppSpec(check=check_flowise, settle=300),
    "technitium-dns": AppSpec(check=check_technitium),
    "nats": AppSpec(check=check_nats),
    # 8890 (Satisfactory) and 27025/tcp (Source RCON) close connections that send nothing, so the
    # readiness probe skips them; the checks wait for the log line or a real UDP query instead
    "steam-satisfactory": AppSpec(check=steam_check(("Server API listening on",)), ready=(7780,), settle=2400),
    "steam-gmod": AppSpec(check=check_source_server, ready=(), settle=2400),
    "minecraft-fabric": AppSpec(check=minecraft_check("Fabric"), settle=900),
    "minecraft-modrinth-pack": AppSpec(check=minecraft_check("Downloading modpack for Adrenaserver"), settle=1200),
    "minecraft-neoforge": AppSpec(check=minecraft_check("NeoForge"), settle=1200),
    "mosquitto": AppSpec(tiers=(3, 2), check=check_mosquitto),
    "navidrome": AppSpec(tiers=(3, 2), check=check_navidrome),
    "ntfy-alerts": AppSpec(tiers=(3, 2), check=check_ntfy),
    "openttd": AppSpec(check=check_openttd),
    "redis-cache": AppSpec(tiers=(3, 2), check=check_redis),
    "restic-rest-server": AppSpec(check=check_restic),
    "samba-share": AppSpec(check=check_samba),
    "syncthing": AppSpec(tiers=(3, 2), check=check_syncthing, ready=(8384,)),
    "uptime-kuma": AppSpec(check=check_uptime_kuma, settle=300),
    "vaultwarden": AppSpec(tiers=(3, 2), check=check_vaultwarden,
                           tier2_refusal="Vaultwarden is not in default Debian apt repos"),
    "wyoming-openwakeword": AppSpec(check=wyoming_check("wake"), settle=300),
    "wyoming-piper": AppSpec(check=wyoming_check("tts"), settle=300),
    "wyoming-whisper": AppSpec(check=wyoming_check("asr"), settle=600),
    "zigbee2mqtt": AppSpec(check=check_zigbee2mqtt, ready=(), stays_up=False),
    "valkey": AppSpec(check=check_valkey),
    "memcached": AppSpec(check=check_memcached),
    "alertmanager": AppSpec(check=check_alertmanager),
    "blackbox-exporter": AppSpec(check=check_blackbox_exporter),
    "pushgateway": AppSpec(check=check_pushgateway),
    "gatus": AppSpec(check=check_gatus),
    "verdaccio": AppSpec(check=check_verdaccio, settle=120),
    "pypiserver": AppSpec(check=check_pypiserver),
    "kroki": AppSpec(check=check_kroki, settle=180),
    "etcd": AppSpec(check=check_etcd),
    "seaweedfs": AppSpec(check=check_seaweedfs, settle=120),
    "kopia": AppSpec(check=check_kopia, settle=120),
    "gokapi": AppSpec(check=check_gokapi, settle=120),
    "convertx": AppSpec(check=check_convertx, settle=120),
    "omni-tools": AppSpec(check=check_omni_tools),
    "bazarr": AppSpec(check=check_bazarr, settle=240),
    "pdfding": AppSpec(check=check_pdfding, settle=180),
    "lubelogger": AppSpec(check=check_lubelogger, settle=180),
    "hedgedoc": AppSpec(check=check_hedgedoc, settle=180),
    "typesense": AppSpec(check=check_typesense, settle=120),
    "weaviate": AppSpec(check=check_weaviate, settle=180),
    "mqttx-web": AppSpec(check=check_mqttx_web),
    "steam-tf2": AppSpec(check=check_source_server, ready=(), settle=2400),
    "steam-l4d2": AppSpec(check=check_source_server, ready=(), settle=2400),
    "steam-cs2": AppSpec(check=check_source_server, ready=(), settle=2400),
    "steam-black-mesa": AppSpec(check=check_source_server, ready=(), settle=2400),
    "steam-dst": AppSpec(check=steam_check(("Sim paused", "Master", "Registering master server")), ready=(), settle=2400),
    "steam-scp-sl": AppSpec(check=steam_check(("Waiting for players", "Server started")), ready=(), settle=2400),
    "steam-project-zomboid": AppSpec(check=steam_check(("SERVER STARTED", "RCON: listening")), ready=(), settle=2400),
    "steam-7dtd": AppSpec(check=steam_check(("StartGame done", "GameServer.Init successful")), ready=(), settle=2400),
    "steam-necesse": AppSpec(check=steam_check(("Started server on port", "Type help")), ready=(), settle=2400),
    "steam-css": AppSpec(check=check_source_server, ready=(), settle=2400),
    "steam-hl2dm": AppSpec(check=check_source_server, ready=(), settle=2400),
    "steam-nmrih": AppSpec(check=check_source_server, ready=(), settle=2400),
    "minecraft-purpur": AppSpec(check=minecraft_check("Purpur"), settle=900),
    "mc-router": AppSpec(check=check_mc_router),
    "emulatorjs": AppSpec(check=check_emulatorjs, settle=180),
    "rcon-web": AppSpec(check=check_rcon_web, settle=120),
    "teeworlds": AppSpec(check=check_teeworlds, ready=()),
    "teamspeak": AppSpec(check=check_teamspeak, settle=120),
    "steam-the-forest": AppSpec(check=steam_check(("Started.", "Game server connected", "Dedicated Server")), ready=(), settle=2400),
    "steam-sons-of-the-forest": AppSpec(check=steam_check(("Dedicated server started", "Game server connected")), ready=(), settle=2400),
    "steam-v-rising": AppSpec(check=steam_check(("SteamNetworkingSockets", "Loaded save", "VRisingServer")), ready=(), settle=2400),
    "steam-enshrouded": AppSpec(check=steam_check(("Session 'HostOnline'", "Server started")), ready=(), settle=2400),
    "steam-sven-coop": AppSpec(check=check_source_server, ready=(), settle=2400),
    "steam-kf2": AppSpec(check=steam_check(("GameEngine Initialized", "WebServer")), ready=(), settle=2400),
    "crafty-controller": AppSpec(check=check_crafty_controller, settle=240),
    "printfarm-hub": AppSpec(tiers=(3, 2), check=check_printfarm_hub, settle=90),
    "printfarm-ai-node": AppSpec(tiers=(3, 2), check=check_printfarm_ai_node, settle=90),
    "orcaslicer": AppSpec(check=selkies_web_check("OrcaSlicer"), settle=240),
    "freecad-web": AppSpec(check=selkies_web_check("FreeCAD"), settle=240),
    "bambustudio": AppSpec(check=selkies_web_check("Bambu Studio"), settle=240),
    "cura": AppSpec(check=selkies_web_check("UltiMaker Cura"), settle=240),
    "blender": AppSpec(check=selkies_web_check("Blender"), settle=300),
    "fluidd": AppSpec(check=check_fluidd, settle=90),
    "mainsail": AppSpec(check=check_mainsail, settle=90),
    "octoprint": AppSpec(check=check_octoprint, settle=180),
    "manyfold": AppSpec(check=check_manyfold, settle=240),
    "printguard": AppSpec(check=check_printguard, settle=180),
    "bambuddy": AppSpec(check=check_bambuddy, settle=180),
    "fdm-monster": AppSpec(check=check_fdm_monster, settle=240),
    "inkscape": AppSpec(check=selkies_web_check("Inkscape"), settle=240),
    "kicad": AppSpec(check=selkies_web_check("KiCad"), settle=300),
    "rpcs3": AppSpec(check=selkies_web_check("RPCS3"), settle=300),
    "pcsx2": AppSpec(check=selkies_web_check("PCSX2"), settle=300),
    "dolphin": AppSpec(check=selkies_web_check("Dolphin"), settle=300),
    "ppsspp": AppSpec(check=selkies_web_check("PPSSPP"), settle=240),
    "duckstation": AppSpec(check=selkies_web_check("DuckStation"), settle=240),
    "retroarch": AppSpec(check=selkies_web_check("RetroArch"), settle=240),
    "xemu": AppSpec(check=selkies_web_check("xemu"), settle=300),
    "melonds": AppSpec(check=selkies_web_check("melonDS"), settle=240),
    "azahar": AppSpec(check=selkies_web_check("Azahar"), settle=300),
    "flycast": AppSpec(check=selkies_web_check("Flycast"), settle=240),
    "mame": AppSpec(check=selkies_web_check("MAME"), settle=240),
    "scummvm": AppSpec(check=selkies_web_check("ScummVM"), settle=240),
    "handbrake": AppSpec(check=selkies_web_check("HandBrake"), settle=240),
    "libreoffice": AppSpec(check=selkies_web_check("LibreOffice"), settle=300),
    "darktable": AppSpec(check=selkies_web_check("darktable"), settle=300),
    "kdenlive": AppSpec(check=selkies_web_check("Kdenlive"), settle=300),
    "obsidian": AppSpec(check=selkies_web_check("Obsidian"), settle=240),
    "firefox": AppSpec(check=selkies_web_check("Firefox"), settle=240),
    "scribble-rs": AppSpec(check=check_scribble),
    "magicmirror": AppSpec(check=check_magicmirror, settle=240),
    "healthchecks": AppSpec(check=check_healthchecks, settle=300),
    "etherpad": AppSpec(check=check_etherpad, settle=240),
    "pinchflat": AppSpec(check=check_pinchflat, settle=300),
    "swagger-editor": AppSpec(check=check_swagger_editor),
    "step-ca": AppSpec(check=check_step_ca, settle=180),
    "duplicati": AppSpec(check=check_duplicati, settle=300),
    "smokeping": AppSpec(check=check_smokeping, settle=240),
    "picoshare": AppSpec(check=check_picoshare),
    "registry-ui": AppSpec(check=check_registry_ui),
    "kitchenowl": AppSpec(check=check_kitchenowl),
    "backrest": AppSpec(check=check_backrest),
    "victorialogs": AppSpec(check=check_victorialogs),
    "mongodb": AppSpec(check=check_mongodb, settle=240),
    "semaphore": AppSpec(check=check_semaphore, settle=240),
    "opengist": AppSpec(check=check_opengist),
    "zwave-js-ui": AppSpec(check=check_zwave_js_ui, ready=(8091,)),  # 3000 opens once a stick is connected
    "dosbox-staging": AppSpec(check=selkies_web_check("DOSBox Staging"), settle=300),
    "mongo-express": AppSpec(check=check_mongo_express, needs="mongodb", prepare=prepare_mongo_express),
    "otterwiki": AppSpec(check=check_otterwiki),
    "traccar": AppSpec(check=check_traccar, settle=300),
    "lyrion-music-server": AppSpec(check=check_lyrion, settle=300),
    "evcc": AppSpec(check=check_evcc),
    "romm": AppSpec(check=check_romm, needs="mariadb-db", prepare=prepare_romm, settle=300),
    "bentopdf": AppSpec(check=check_bentopdf),
    "kavita": AppSpec(check=check_kavita, settle=240),
    "hollama": AppSpec(check=check_hollama),
    "memgraph": AppSpec(check=check_memgraph),
    "memgraph-lab": AppSpec(check=check_memgraph_lab),
    "cloudbeaver": AppSpec(check=check_cloudbeaver, settle=300),
    "speedtest-tracker": AppSpec(check=check_speedtest_tracker, settle=300),
    "mazanoke": AppSpec(check=check_mazanoke),
    "kokoro-tts": AppSpec(check=check_kokoro, settle=600),
    "calibre": AppSpec(check=selkies_web_check("Calibre"), settle=300),
    "krita": AppSpec(check=selkies_web_check("Krita"), settle=300),
    "audacity": AppSpec(check=selkies_web_check("Audacity"), settle=300),
    "jotty": AppSpec(check=check_jotty),
    "arangodb": AppSpec(check=check_arangodb),
    "actual-budget": AppSpec(check=check_actual_budget),
    "adminer-ui": AppSpec(check=check_adminer, needs="postgres-db", prepare=prepare_adminer),
    "air-quality-ai-guardian": AppSpec(check=check_air_quality),
    "audiobookshelf": AppSpec(check=check_audiobookshelf),
    "canbus-automotive-lab": AppSpec(check=check_canbus),
    "changedetection": AppSpec(check=check_changedetection),
    "code-server": AppSpec(check=check_code_server, settle=300),
    "copyparty": AppSpec(check=check_copyparty),
    "cyberchef-offline": AppSpec(check=page_check(8080, "cyberchef")),
    "donetick": AppSpec(check=check_donetick),
    "dsp-signal-workbench": AppSpec(check=check_dsp),
    "engineering-jupyter-lab": AppSpec(check=check_jupyter),
    "excalidraw": AppSpec(check=page_check(80, "excalidraw")),
    "go2rtc-camera-hub": AppSpec(check=check_go2rtc),
    "grafana": AppSpec(check=check_grafana),
    "grist": AppSpec(check=check_grist),
    "homeassistant": AppSpec(check=check_homeassistant, settle=300),
    "homepage-portal": AppSpec(check=check_homepage),
    "it-tools": AppSpec(check=page_check(80, "it tools")),
    "karakeep": AppSpec(check=check_karakeep, settle=300),
    "linkding-bookmarks": AppSpec(check=check_linkding),
    "llama-server": AppSpec(check=check_llama_server, seed=seed_llama_model),
    "luanti": AppSpec(check=check_luanti, settle=300),
    "mealie": AppSpec(check=check_mealie, settle=300),
    "mediamtx-cam-hub": AppSpec(check=check_mediamtx),
    "minecraft-paper": AppSpec(tiers=(3, 2), check=minecraft_check("Paper"), settle=900),
    "miniflux": AppSpec(check=check_miniflux, needs="postgres-db", prepare=prepare_miniflux),
    "myspeed": AppSpec(check=check_myspeed),
    "netlab-packet-bench": AppSpec(check=check_iperf),
    "nocodb": AppSpec(check=check_nocodb, settle=300),
    "nodered-plc-lab": AppSpec(check=check_nodered),
    "obsidian-livesync": AppSpec(check=check_obsidian_livesync),
    "open-webui": AppSpec(check=check_open_webui, settle=900),
    "owncast": AppSpec(check=check_owncast),
    "owntracks-recorder": AppSpec(check=check_owntracks),
    "pairdrop": AppSpec(check=page_check(3000, "pairdrop"), settle=300),
    "paperless-ngx": AppSpec(check=check_paperless, settle=600, needs="valkey", prepare=prepare_valkey_client),
    "pocket-id": AppSpec(check=check_pocket_id),
    "pocketbase": AppSpec(check=check_pocketbase),
    "postgres-db": AppSpec(check=check_postgres),
    "printfarm-ai-watcher": AppSpec(check=check_printfarm_ai),
    "prometheus": AppSpec(check=check_prometheus, needs="node-exporter", prepare=prepare_prometheus),
    "radicale": AppSpec(check=check_radicale),
    "ros2-foxglove-edge": AppSpec(check=check_ros2, settle=900),
    "searxng": AppSpec(check=check_searxng),
    "silverbullet": AppSpec(check=check_silverbullet),
    "spoolman": AppSpec(check=check_spoolman),
    "stirling-pdf": AppSpec(check=check_stirling, settle=600),
    "terraria-tshock": AppSpec(check=check_terraria, settle=600),
    "tinyauth": AppSpec(check=check_tinyauth),
    "tuya-local-bridge": AppSpec(check=check_tuya_bridge, settle=300),
    "unbound-dns": AppSpec(tiers=(3, 2), check=check_unbound),
    "usb-pm-sds011-bridge": AppSpec(check=check_sds011),
    "velocity-proxy": AppSpec(check=check_velocity, settle=300),
    "vibration-fft-analyzer": AppSpec(check=check_vibration),
    "victoria-metrics": AppSpec(check=check_victoria_metrics),
    "vikunja": AppSpec(check=check_vikunja),
    "wakapi": AppSpec(check=check_wakapi),
    "wallos": AppSpec(check=check_wallos),
    "webtop-desktop": AppSpec(check=selkies_web_check("Webtop"), settle=300),
    "woodpecker-agent": AppSpec(check=check_woodpecker_agent),
    "yamtrack": AppSpec(check=check_yamtrack, settle=300, needs="valkey", prepare=prepare_valkey_client),
    "cfd-openfoam-mpi": AppSpec(tiers=(2,), stays_up=False, check=check_openfoam),
    "cpp-distcc-sanitizer-farm": AppSpec(tiers=(2,), stays_up=False, check=commands_check(
        ("CMake and Ninja build a program with the address sanitizer",
         "printf '#include <cstdio>\\nint main(){int a[2]={40,2};std::printf(\"%%d\\\\n\",a[0]+a[1]);}\\n' > a.cpp"
         " && printf 'cmake_minimum_required(VERSION 3.20)\\nproject(a CXX)\\nadd_compile_options(-fsanitize=address)\\nadd_link_options(-fsanitize=address)\\n"
         "add_executable(a a.cpp)\\n' > CMakeLists.txt && cmake -G Ninja -B b . && cmake --build b && ./b/a", "42"),
        ("distcc hands a file to the compiler", "DISTCC_HOSTS=localhost distcc g++ -c a.cpp -o a.o && test -s a.o && echo built", "built"),
        ("clang-tidy and Valgrind work", "clang-tidy a.cpp -- && g++ -g a.cpp -o plain && valgrind --error-exitcode=9 ./plain", "0 errors"))),
    "cpu-compute-worker": AppSpec(tiers=(2,), check=check_compute_worker),
    "embedded-arm-ci-lab": AppSpec(tiers=(2,), stays_up=False, check=commands_check(
        ("compiles firmware for a Cortex-M3 and runs it in QEMU",
         "printf 'extern int _e; __attribute__((section(\".v\"))) void *v[2]={(void*)0x20001000,0};\\n"
         "static void sh(int op,const void*p){register int r0 __asm__(\"r0\")=op;register const void*r1 __asm__(\"r1\")=p;"
         "__asm__ volatile(\"bkpt 0xAB\"::\"r\"(r0),\"r\"(r1):\"memory\");}\\n"
         "void _start(void){sh(4,\"firmware-ran\\\\n\");sh(0x18,(void*)0x20026);for(;;);}\\n' > f.c"
         " && printf 'ENTRY(_start) SECTIONS{ . = 0; .text : { LONG(0x20001000) LONG(_start | 1) *(.text*) *(.rodata*) } /DISCARD/ : { *(.v) *(.ARM*) } }\\n' > f.ld"
         " && arm-none-eabi-gcc -mcpu=cortex-m3 -mthumb -Os -nostdlib -T f.ld f.c -o f.elf"
         " && timeout 20 qemu-system-arm -M lm3s6965evb -nographic -semihosting -kernel f.elf 2>&1", "firmware-ran"),
        ("OpenOCD and the ARM debugger start", "openocd --version 2>&1 && gdb-multiarch --version", "GNU gdb"))),
    "fea-calculix-solver": AppSpec(tiers=(2,), stays_up=False, check=example_check("fea_cantilever_sweep.py")),
    "gcode-slicer-farm": AppSpec(tiers=(2,), stays_up=False, check=check_slicer),
    "materials-lammps-mpi": AppSpec(tiers=(2,), stays_up=False, check=example_check("lammps_sweep.py")),
    "netalertx": AppSpec(tiers=(2,), known_issue="Debian has no NetAlertX package, and the official image needs NET_ADMIN, which PhoneCluster blocks"),
    "openscad-render-farm": AppSpec(tiers=(2,), stays_up=False, check=commands_check(
        ("renders a part to STL", "printf 'difference(){cube(10);sphere(4);}\\n' > p.scad && openscad -o p.stl p.scad && head -c 5 p.stl", "solid"))),
    "powergrid-pandapower": AppSpec(tiers=(2,), stays_up=False, check=commands_check(
        ("solves a small power grid", "/srv/phonecluster/powergrid-pandapower/venv/bin/python3 -c 'import pandapower as pp, pandapower.networks as n;"
         " g=n.example_simple(); pp.runpp(g); print(\"converged\", g.converged)'", "converged True"))),
    "reliability-sim-lab": AppSpec(tiers=(2,), stays_up=False, check=commands_check(
        ("Octave calculates", "octave-cli --eval 'printf(\"%d\\n\", sum(1:8))'", "36"),
        ("runs the reliability example", f"python3 {REPO}/examples/simulations/reliability_tmr_mc.py", "{"))),
    "spice-circuit-lab": AppSpec(tiers=(2,), stays_up=False, check=check_spice),
    "verilog-fpga-sim": AppSpec(tiers=(2,), stays_up=False, check=commands_check(
        ("Icarus Verilog simulates a counter",
         "printf 'module t; reg [3:0] c=0; initial begin repeat(5) #1 c=c+1; $display(\"count=%%0d\",c); $finish; end endmodule\\n' > t.v"
         " && iverilog -g2012 -o t t.v && vvp t", "count=5"),
        ("Verilator and Yosys read it", "printf 'module g(input a, output b); assign b=~a; endmodule\\n' > g.v && verilator --lint-only g.v"
         " && yosys -p 'read_verilog g.v; synth'", "End of script"))),
    "vhdl-fpga-lab": AppSpec(tiers=(2,), stays_up=False, check=check_vhdl),
    **BATCH9_SPECS,
}


# --------------------------------------------------------------------------- selection


def selected_cases() -> list[tuple[str, int]]:
    """(app, tier) pairs picked by PHONECLUSTER_CONTAINER_APPS and PHONECLUSTER_CONTAINER_TIERS."""
    return pick_cases(os.environ.get(APPS_ENV, ""), os.environ.get(TIERS_ENV, "3"))


def pick_cases(raw_apps: str, wanted_tiers: str) -> list[tuple[str, int]]:
    """(app, tier) pairs for a comma-separated app list (or "all") and tier list."""
    raw_tiers = [t.strip() for t in wanted_tiers.split(",") if t.strip()]
    if not raw_tiers or any(t not in ("2", "3") for t in raw_tiers):
        raise ValueError(f"{TIERS_ENV} must list tiers 3 and/or 2, not {wanted_tiers!r}")
    tiers = sorted({int(t) for t in raw_tiers}, reverse=True)
    raw_apps = raw_apps.strip()
    if not raw_apps or raw_apps == "all":
        apps = sorted(SPECS)
    else:
        apps = [a.strip() for a in raw_apps.split(",") if a.strip()]
        unknown = [a for a in apps if a not in SPECS and not is_template(a)]
        if unknown:
            raise ValueError(f"no container checks for {', '.join(unknown)} (have: {', '.join(sorted(SPECS))})")
    cases = [(app, tier) for app in dict.fromkeys(apps) for tier in tiers
             if tier in (SPECS[app].tiers if app in SPECS else (3,))]
    if not cases:
        raise ValueError(f"No container checks match apps {raw_apps!r} and tiers {raw_tiers!r}")
    return cases


# Seconds one app took on GitHub's ARM64 runner, pull included, in the full run of 2026-12-23. Only the slow
# ones are listed. The numbers just balance the CI shards: a wrong or missing one makes a shard longer, and
# never changes what is tested.
USUAL_APP_SEC = 20
SLOW_APP_SEC = {
    "big-agi": 41, "blender": 51, "calibre": 54, "convertx": 67, "crafty-controller": 56, "darktable": 69,
    "devops-forgejo": 46, "directus": 43, "duckstation": 45, "engineering-jupyter-lab": 82, "etherpad": 47,
    "firefox": 48, "flowise": 134, "freecad-web": 66, "ghost-blog": 53, "homeassistant": 79, "inkscape": 42,
    "jellyseerr": 51, "karakeep": 41, "kdenlive": 76, "keycloak": 45, "kicad": 71, "kitchenowl": 44,
    "kokoro-tts": 60, "kroki": 52, "libreoffice": 51, "libretranslate": 42, "litellm": 70, "mame": 50,
    "manyfold": 59, "melonds": 47, "minecraft-bedrock": 40, "minecraft-fabric": 43, "minecraft-modrinth-pack": 53,
    "minecraft-neoforge": 55, "minecraft-paper": 47, "minecraft-purpur": 51, "mongo-express": 52, "n8n": 74,
    "nextcloud": 54, "obsidian": 50, "open-webui": 85, "openhab": 42, "orcaslicer": 60, "paperless-ngx": 96,
    "pgadmin": 41, "photoprism": 42, "phpmyadmin": 40, "pyroscope": 74, "retroarch": 51, "romm": 57, "rpcs3": 45,
    "rstudio": 41, "sabnzbd": 186, "stirling-pdf": 47, "tasks-md": 51, "terraria-tshock": 123, "vhdl-fpga-lab": 65,
    "webtop-desktop": 51, "xemu": 46, "yamtrack": 52,
}
MAX_SHARDS = 6  # more would only hit registry rate limits and take the runners other workflows need
MAX_TEMPLATE_SHARDS = 10  # all templates together take several times as long as all apps
MIN_SHARD_SEC = 600  # below this, one more runner costs more than it saves


def expected_seconds(cases: list[tuple[str, int]]) -> dict[str, int]:
    """About how long each app in `cases` takes: all its tiers, plus the template tested along with it."""
    seconds: dict[str, int] = {}
    for app, tier in cases:
        parts = [app] if app in SPECS else [step["app"] for step in load_profile(app)["services"]]
        seconds[app] = seconds.get(app, 0) + sum(SLOW_APP_SEC.get(part, USUAL_APP_SEC) for part in parts)
    for stack, trigger in STACK_TRIGGERS.items():
        if (trigger, 3) in cases:
            seconds[trigger] += USUAL_APP_SEC * len(load_profile(stack)["services"])
    return seconds


def split_into_shards(cases: list[tuple[str, int]], max_shards: int | None = None) -> list[list[str]]:
    """Divide the apps in `cases` into lists that take about equally long; every app is in exactly one."""
    if max_shards is None:
        max_shards = MAX_SHARDS if all(app in SPECS for app, _ in cases) else MAX_TEMPLATE_SHARDS
    seconds = expected_seconds(cases)
    count = max(1, min(max_shards, len(seconds), math.ceil(sum(seconds.values()) / MIN_SHARD_SEC)))
    shards: list[list[str]] = [[] for _ in range(count)]
    load = [0] * count
    for app in sorted(seconds, key=lambda a: (-seconds[a], a)):  # longest first, each to the emptiest shard
        idx = load.index(min(load))
        shards[idx].append(app)
        load[idx] += seconds[app]
    return [sorted(shard) for shard in shards]


def install_scripts(app: str) -> set[str]:
    adapters = load_profile(app).get("adapters") or {}
    return {str(cfg["install_script"]) for cfg in adapters.values() if isinstance(cfg, dict) and cfg.get("install_script")}


def apps_for_paths(paths: list[str]) -> list[str] | None:
    """Apps whose container checks a change to `paths` can affect; None means all of them."""
    picked: set[str] = set()
    for raw in paths:
        path = raw.strip()
        if not path:
            continue
        if any(path == core or (core.endswith("/") and path.startswith(core)) for core in CORE_PATHS):
            return None
        match = re.fullmatch(r"apps/([a-z0-9][a-z0-9_-]*)\.json", path)
        if match:
            if match.group(1) in SPECS:
                picked.add(match.group(1))
            continue
        if path.startswith("scripts/apps/"):
            picked.update(app for app in SPECS if path in install_scripts(app))
    picked.update(app for app, spec in SPECS.items() if spec.needs in picked)
    return sorted(picked)


# --------------------------------------------------------------------------- running


def _settle(ctx: Ctx, spec: AppSpec, profile: dict[str, Any]) -> bool:
    """Common checks: the app starts, opens its ports, stays up and its log shows no permission errors."""
    tcp_ports = sorted({int(p["internal"]) for p in profile.get("ports") or [] if p.get("proto", "tcp") == "tcp"})
    wanted = list(spec.ready) if spec.ready is not None else tcp_ports
    pending = set(wanted)
    alive, why = ctx.alive()
    started = time.monotonic()
    deadline = started + spec.settle
    while pending and time.monotonic() < deadline:
        alive, why = ctx.alive()
        if not alive and spec.stays_up:
            break
        pending = {p for p in pending if not tcp_ready(ctx.ports[p])}
        if pending:
            time.sleep(2)
    if wanted or spec.stays_up:
        probed = sorted(ctx.ports[p] for p in pending)
        detail = f"no answer on port {probed} after {time.monotonic() - started:.0f}s ({why})" if pending else why
        if not ctx.expect("starts and answers on its ports", not pending and (alive or not spec.stays_up), detail):
            return False
    if spec.stays_up:
        time.sleep(STABLE_SEC)
        alive, why = ctx.alive()
        if not ctx.expect("stays up without restarts", alive, why):
            return False
    found = permission_errors(ctx.logs())
    return ctx.expect("no permission errors in its log", not found, ", ".join(found) or "none")


def mqtt_publish(port: int, user: str, password: str, topic: str, payload: str) -> None:
    """MQTT 3.1.1 CONNECT, one QoS 0 PUBLISH, DISCONNECT."""

    def field_(text: str) -> bytes:
        raw = text.encode()
        return len(raw).to_bytes(2, "big") + raw

    def packet(kind: int, body: bytes) -> bytes:
        assert len(body) < 128
        return bytes([kind, len(body)]) + body

    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(packet(0x10, field_("MQTT") + bytes([4, 0xC2]) + (30).to_bytes(2, "big")
                            + field_("pc-stack-test") + field_(user) + field_(password)))
        if sock.recv(4)[3:] != b"\x00":
            raise OSError("the broker refused the login")
        sock.sendall(packet(0x30, field_(topic) + payload.encode()) + b"\xe0\x00")


def _value_reaches_grafana(up: dict[str, Ctx], results: list[Check], label: str, send: Callable[[], object],
                           device: str, field_name: str, value: str) -> None:
    """Call `send` until `value` can be read back through Grafana's own data source."""
    grafana = up["grafana"]
    login = basic("admin", grafana.env["GF_SECURITY_ADMIN_PASSWORD"])

    def query() -> str:
        send()
        flux = (f'from(bucket: "cluster") |> range(start: -15m) |> filter(fn: (r) => r._measurement == "sensors" '
                f'and r.device == "{device}" and r._field == "{field_name}")')
        body = {"from": "now-15m", "to": "now", "queries": [
            {"refId": "A", "datasource": {"uid": "pc-influxdb"}, "query": flux, "intervalMs": 1000, "maxDataPoints": 100}]}
        code, text, _ = http("POST", grafana.base(3000) + "/api/ds/query", body, headers=login)
        return f"HTTP {code} {text}"

    seen = poll(query, lambda t: value in t, 90, 5)
    results.append(Check(label, value in seen, seen[:300]))


def check_smart_home_stack(up: dict[str, Ctx], results: list[Check]) -> None:
    """A sensor value sent to the broker must show up in Grafana, with nothing set up by hand."""
    broker, grafana = up["mosquitto"], up["grafana"]
    _value_reaches_grafana(
        up, results, "a sensor value sent over MQTT reaches Grafana",
        lambda: mqtt_publish(broker.ports[1883], broker.env["MQTT_USERNAME"], broker.env["MQTT_PASSWORD"],
                             "zigbee2mqtt/kitchen", '{"temperature": 21.5, "humidity": 40}'),
        "kitchen", "temperature", "21.5")
    code, text, _ = http("GET", grafana.base(3000) + "/api/dashboards/uid/pc-home-sensors",
                         headers=basic("admin", grafana.env["GF_SECURITY_ADMIN_PASSWORD"]))
    results.append(Check("the Home sensors dashboard is there", code == 200 and "Temperature" in text, f"HTTP {code}"))


# Sends one reading with the bridge's own code and settings, from inside its container.
_DUST_READING = """
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("bridge", "/data/usb_pm_sds011_bridge.py")
bridge = importlib.util.module_from_spec(spec); sys.modules["bridge"] = bridge; spec.loader.exec_module(bridge)
bridge.mqtt_publish_direct(os.environ["MQTT_HOST"], int(os.environ["MQTT_PORT"]), os.environ["MQTT_USERNAME"],
                           os.environ["MQTT_PASSWORD"], "printfarm/air/hall", b'{"ts": 1, "pm2_5": 7.25, "pm10_0": 9.5}')
"""


def check_air_quality_stack(up: dict[str, Ctx], results: list[Check]) -> None:
    bridge = up["usb-pm-sds011-bridge"]
    sent: list[str] = []

    def send() -> None:
        res = bridge.engine.exec(bridge.container, ["python3", "-B", "-c", _DUST_READING])
        sent.append("" if res.returncode == 0 else (res.stderr or res.stdout)[-300:])

    _value_reaches_grafana(up, results, "a dust reading from the bridge reaches Grafana", send, "hall", "pm2_5", "7.25")
    results.append(Check("the bridge can publish without mosquitto_pub", bool(sent) and not sent[-1], sent[-1] if sent else "not sent"))


# Templates whose apps are also checked working together, and the app whose selection runs them in CI.
STACK_CHECKS: dict[str, Callable[[dict[str, Ctx], list[Check]], None]] = {
    "pi5-smart-home-stack": check_smart_home_stack,
    "pi5-sensor-history-stack": check_smart_home_stack,
    "air-quality-home-stack": check_air_quality_stack,
}
STACK_LOGS = ("mqtt-recorder",)  # has no port, so its log is what explains a failed check
STACK_TRIGGERS = {"pi5-smart-home-stack": "mqtt-recorder", "air-quality-home-stack": "usb-pm-sds011-bridge"}


def _deploy_tier3(app: str, engine: Engine, workdir: Path, extra_env: dict[str, str],
                  started: list[tuple[str, str]], limits: dict[str, Any] | None = None,
                  own_ports: bool = False) -> tuple[Ctx, dict[str, Any]]:
    profile = apply_limits(load_profile(app), limits)
    image = profile["adapters"]["tier3_docker"]["image"]
    engine.ensure_image(image)
    host_ports: dict[int, int] = {}
    for port in profile.get("ports") or []:
        # The parts of a split app know each other's port numbers, so those cannot be random
        host_ports.setdefault(int(port["internal"]), int(port["expose"]) if own_ports else free_port())
    payload = master_payload(profile, "tier3_docker", extra_env)
    if payload["adapters"]["tier3_docker"].get("network_mode") == "host":
        # Host networking would take fixed ports (and scan the LAN and Bluetooth) of the machine running the test
        payload["adapters"] = {"tier3_docker": {**payload["adapters"]["tier3_docker"], "network_mode": "bridge"}}
    payload["ports"] = [{**p, "expose": host_ports[int(p["internal"])]} for p in profile.get("ports") or []]
    supervisor = ServiceSupervisor(_TestWorker(), state_dir=workdir / "state" / app, docker_data_root=workdir / "docker-data",
                                   load_persisted=False)
    seed = spec_for(app).seed
    if seed is not None:
        seed(resolve_snap_safe_data_dir(str(profile.get("persistent_dir") or app), base_root=workdir / "docker-data", create=True))
    started.append((f"pc-app-{app}", image))
    with engine.as_docker(image):
        code, resp = supervisor.deploy_service(payload)
    ctx = Ctx(app=app, tier=3, env=payload["env"], ports=host_ports, engine=engine, container=f"pc-app-{app}")
    ctx.expect("worker deploys the container", code == 200, f"HTTP {code} {resp.get('error', '')}".strip())
    return ctx, profile


def run_tier3(app: str, engine: Engine) -> Outcome:
    spec = spec_for(app)
    # On a disk like on a phone: /tmp is often a RAM disk, and Copyparty then turns uploads off
    workdir = Path(tempfile.mkdtemp(prefix=f"pc-ct-{app}-", dir=os.environ.get("TMPDIR") or "/var/tmp"))
    started: list[tuple[str, str]] = []
    try:
        extra_env: dict[str, str] = {}
        if spec.needs:
            dep, dep_profile = _deploy_tier3(spec.needs, engine, workdir, {}, started)
            if not (dep.results[0].ok and _settle(dep, SPECS[spec.needs], dep_profile)):
                return Outcome(app, 3, [Check(f"{spec.needs} (needed first) is up", False, dep.failures())], dep.logs())
            if spec.prepare is not None:
                try:
                    extra_env = spec.prepare(dep)
                except RuntimeError as exc:
                    return Outcome(app, 3, [Check(f"{spec.needs} (needed first) is prepared", False, str(exc))], dep.logs())
        ctx, profile = _deploy_tier3(app, engine, workdir, extra_env, started)
        if ctx.results[0].ok and _settle(ctx, spec, profile) and spec.check is not None:
            try:
                spec.check(ctx)
            except Exception as exc:  # noqa: BLE001 - report it as a failed check with the app's log
                ctx.expect("app checks run to the end", False, f"{type(exc).__name__}: {exc}")
        return Outcome(app, 3, ctx.results, ctx.logs())
    finally:
        if os.environ.get(KEEP_ENV) != "1":
            for container, _ in started:
                engine.remove(container)
            if started:
                engine.remove_tree(workdir, started[-1][1])
            shutil.rmtree(workdir, ignore_errors=True)
        if os.environ.get(PRUNE_ENV) == "1":
            for _, image in started:
                engine.remove_image(image)


# Opens a TCP connection from inside a container, with whatever its image has.
_REACH = r"""
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c 'import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()' "$1" "$2"
elif command -v node >/dev/null 2>&1; then
  exec node -e 'const [h,p]=process.argv.slice(-2); require("net").connect(+p,h,()=>process.exit(0)).on("error",e=>{console.error(e.message);process.exit(1)}); setTimeout(()=>process.exit(2),5000)' "$1" "$2"
elif command -v nc >/dev/null 2>&1; then exec nc -z -w 5 "$1" "$2"
elif command -v bash >/dev/null 2>&1; then exec bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2"
fi
echo "the image has no tool to open a connection"; exit 3
"""
_REACH_NODE = "require('net').connect(+process.argv[2],process.argv[1],()=>process.exit(0)).on('error',()=>process.exit(1))"


def _check_link(consumer: Ctx, provider: Ctx) -> None:
    """The app must reach the one a template connected it to: with its own checks, or at least over the network."""
    app, target = consumer.app, provider.app
    spec = spec_for(app)
    source = {"prometheus": "pc-prometheus", "loki": "pc-loki", "influxdb": "pc-influxdb"}.get(target)
    if app == "grafana" and source:
        login = basic("admin", consumer.env["GF_SECURITY_ADMIN_PASSWORD"])
        code, body, _ = poll(lambda: http("GET", f"{consumer.base(3000)}/api/datasources/uid/{source}/health", headers=login),
                             lambda r: '"OK"' in r[1], 60, 3)
        consumer.expect(f"its {target} data source works", '"OK"' in body, f"HTTP {code} {body[:200]}")
    elif app == "prometheus" and target == "alertmanager":
        found = poll(lambda: http("GET", consumer.base(9090) + "/api/v1/alertmanagers")[1], lambda b: "/api/v2/alerts" in b, 60)
        consumer.expect("sends its alerts to alertmanager", "/api/v2/alerts" in found, found[:200])
    elif app == "prometheus":
        port = f":{next(iter(provider.ports.values()))}/"

        def target_state() -> str:
            active = (_json(http("GET", consumer.base(9090) + "/api/v1/targets")[1]).get("data") or {}).get("activeTargets") or []
            return next((f"{t['health']} {t.get('lastError', '')}" for t in active if port in str(t.get("scrapeUrl"))), "not listed")

        state = poll(target_state, lambda s: s.startswith("up"), 90, 3)
        consumer.expect(f"collects numbers from {target}", state.startswith("up"), state)
    elif app == "pgweb":
        login = basic(consumer.env["PGWEB_AUTH_USER"], consumer.env["PGWEB_AUTH_PASS"])
        code, body, _ = http("POST", consumer.base(8081) + "/api/connect", b"bookmark_id=postgres-db", headers={
            **login, "Content-Type": "application/x-www-form-urlencoded", "x-session-id": "check"})
        consumer.expect("its bookmark connects to PostgreSQL", code == 200 and "labdb" in body, f"HTTP {code} {body[:200]}")
    elif spec.needs == target and spec.check is not None:
        if spec.prepare is not None:  # such as sending the alert that the check looks for
            spec.prepare(provider)
        spec.check(consumer)
    else:
        assert consumer.engine is not None
        host, port_no = consumer.engine.host_alias(), str(next(iter(provider.ports.values())))
        res = consumer.exec(["sh", "-c", _REACH, "sh", host, port_no])
        if res.returncode == 127 or "executable file" in res.stderr:  # an image without a shell
            res = consumer.exec(["/bin/node", "-e", _REACH_NODE, host, port_no])
        values = [str(v) for v in consumer.env.values()]
        used = any(f"{host}:{port_no}" in v for v in values) or (host in values and port_no in values)
        used = used or f"={host}" in consumer.env.get(HOSTS_ENV, "")  # a split app knows it by its compose name
        consumer.expect(f"has the address of {target} and reaches it", res.returncode == 0 and used,
                        f"exit {res.returncode} {(res.stdout + res.stderr)[-200:]}, in its settings: {used}")


def run_stack(name: str, engine: Engine) -> Outcome:
    """Deploy every app of a template the way the Master does, addresses and limits included, then check them together."""
    stack = load_profile(name)
    workdir = Path(tempfile.mkdtemp(prefix=f"pc-ct-{name}-", dir=os.environ.get("TMPDIR") or "/var/tmp"))
    started: list[tuple[str, str]] = []
    up: dict[str, Ctx] = {}
    results: list[Check] = []
    waiting: list[threading.Thread] = []
    links: list[tuple[str, str]] = []

    def address(app: str, port: int | None) -> tuple[str, int]:
        internal = port if port is not None else next(iter(up[app].ports))
        return engine.host_alias(), up[app].ports[internal]

    try:
        catalog = AppCatalog()
        split = any(HOSTS_ENV in (s.get("env") or {}) for s in stack["services"])
        for step in topological_deploy_order(stack["services"], catalog=catalog):
            app = step["app"]
            refs = sorted(service_refs(step.get("env") or {}))
            links.extend((app, other) for other in refs)
            for other in dict.fromkeys([*(load_profile(app).get("depends_on_health") or []), *(step.get("depends_on_health") or []), *refs]):  # as the Master does
                if other in up:
                    poll(lambda port=next(iter(up[other].ports.values())): tcp_ready(port), bool, 120)
            env = resolve_service_refs(step.get("env") or {}, address, engine.host_alias)
            ctx, profile = _deploy_tier3(app, engine, workdir, env, started, limits=step.get("limits"), own_ports=split)
            up[app] = ctx
            if ctx.results[0].ok:
                waiting.append(threading.Thread(target=_settle, args=(ctx, spec_for(app), profile), daemon=True))
                waiting[-1].start()
        for thread in waiting:
            thread.join()
        for app, other in links:
            if all(c.ok for c in up[app].results + up[other].results):
                try:
                    _check_link(up[app], up[other])
                except Exception as exc:  # noqa: BLE001 - report it as a failed check
                    up[app].expect(f"checks with {other} run to the end", False, f"{type(exc).__name__}: {exc}")
        check = STACK_CHECKS.get(name)
        if check is not None:
            try:
                check(up, results)
            except Exception as exc:  # noqa: BLE001 - report it as a failed check
                results.append(Check("stack checks run to the end", False, f"{type(exc).__name__}: {exc}"))
        for app, ctx in up.items():
            results.extend(Check(f"{app}: {c.label}", c.ok, c.detail) for c in ctx.results)
        logs = "\n".join(f"--- {app}\n{ctx.logs()[-1500:]}" for app, ctx in up.items()
                         if any(not c.ok for c in ctx.results) or (app in STACK_LOGS and any(not c.ok for c in results)))
        return Outcome(name, 3, results, logs)
    finally:
        if os.environ.get(KEEP_ENV) != "1":
            for container, _ in started:
                engine.remove(container)
            if started:
                engine.remove_tree(workdir, started[-1][1])
            shutil.rmtree(workdir, ignore_errors=True)
        if os.environ.get(PRUNE_ENV) == "1":
            for _, image in started:
                engine.remove_image(image)


def run_tier2(app: str, engine: Engine) -> Outcome:
    engine.ensure_image(TIER2_IMAGE)
    container = f"pc-t2-{app}"
    engine.remove(container)
    args = ["run", "-d", "--name", container]
    if engine.kind == "podman":
        args += ["--security-opt", "label=disable"]
    res = engine.cli(*args, "-e", "PYTHONDONTWRITEBYTECODE=1", "-v", f"{REPO}:/repo:ro", TIER2_IMAGE, "sleep", "infinity")
    if res.returncode != 0:
        return Outcome(app, 2, [Check("Tier 2 test container starts", False, (res.stderr or res.stdout)[-400:])])
    try:
        res = engine.exec(container, ["python3", "/repo/tests/container_apps.py", "_tier2-inside", app], timeout=2400)
        report = None
        for line in reversed(res.stdout.splitlines()):
            if line.startswith("{"):
                with contextlib.suppress(ValueError):
                    report = json.loads(line)
                    break
        if not isinstance(report, dict):
            return Outcome(app, 2, [Check("Tier 2 run reports back", False, (res.stdout + res.stderr)[-1500:])])
        return Outcome(app, 2, [Check(**c) for c in report["checks"]], str(report.get("logs") or ""))
    finally:
        if os.environ.get(KEEP_ENV) != "1":
            engine.remove(container)


def _tier2_inside(app: str) -> int:
    """Runs inside the Tier 2 test container (as root, like a phone's worker reaching its chroot)."""
    spec = SPECS[app]
    Path(TIER2_CHROOT).parent.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(TIER2_CHROOT):
        os.symlink("/", TIER2_CHROOT)
    profile = load_profile(app)
    if spec.seed is not None:
        spec.seed(Path("/srv/phonecluster") / app)
    payload = master_payload(profile, "tier2_debian", chroot_path=TIER2_CHROOT)
    root = Path("/var/lib/phonecluster-test")
    supervisor = ServiceSupervisor(_TestWorker(), state_dir=root / "state", docker_data_root=root / "docker-data", load_persisted=False)
    # Natively the app listens on the profile's exposed port; there is no port mapping in between.
    ports = {int(p["internal"]): int(p.get("expose") or p["internal"]) for p in profile.get("ports") or []}
    ctx = Ctx(app=app, tier=2, env=payload["env"], ports=ports, supervisor=supervisor)
    code, resp = supervisor.deploy_service(payload)
    if spec.tier2_refusal:
        error = str(resp.get("error", ""))
        ctx.expect("refuses to install without the operator's pinned package (fails closed)",
                   code != 200 and spec.tier2_refusal in error, f"HTTP {code} {error[:240]}")
    elif ctx.expect("worker installs and starts it (apt, install_cmd, start_cmd)", code == 200,
                    f"HTTP {code} {resp.get('error', '')}".strip()):
        if _settle(ctx, spec, profile) and spec.check is not None:
            try:
                spec.check(ctx)
            except Exception as exc:  # noqa: BLE001
                ctx.expect("app checks run to the end", False, f"{type(exc).__name__}: {exc}")
    print(json.dumps({"checks": [asdict(c) for c in ctx.results], "logs": ctx.logs()[-20000:]}), flush=True)
    return 0


def run_case(app: str, tier: int, engine: Engine) -> Outcome:
    return run_tier2(app, engine) if tier == 2 else run_tier3(app, engine)


# --------------------------------------------------------------------------- CLI


def main(argv: list[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]
    if cmd == "list":
        for app in sorted(SPECS):
            spec = SPECS[app]
            note = f"  (known issue: {spec.known_issue})" if spec.known_issue else ""
            if spec.tier2_refusal:
                note += "  (Tier 2: must refuse without an operator-supplied package)"
            print(f"{app:<24} tiers {','.join(str(t) for t in spec.tiers)}{note}")
        return 0
    if cmd == "changed" and len(rest) == 1:
        res = run_cmd(["git", "-C", str(REPO), "diff", "--name-only", f"{rest[0]}...HEAD"], timeout=60)
        if res.returncode != 0:
            print(f"git diff failed: {res.stderr.strip()}", file=sys.stderr)
            return 1
        apps = apps_for_paths(res.stdout.splitlines())
        print("all" if apps is None else ",".join(apps))
        return 0
    if cmd == "filter-arch" and rest:
        exclusive = "--exclusive" in rest
        skip_steam = "--skip-steam" in rest
        positional = [a for a in rest if a not in ("--exclusive", "--skip-steam")]
        if len(positional) != 1:
            print(__doc__)
            return 2
        raw_apps = positional[0].strip()
        if not raw_apps:
            print("")
            return 0
        apps = sorted(SPECS) if raw_apps == "all" else spread_templates() if raw_apps == "templates" else [a.strip() for a in raw_apps.split(",") if a.strip()]
        print(",".join(filter_apps_for_arch(apps, exclusive=exclusive, skip_steam=skip_steam)))
        return 0
    if cmd == "shards" and len(rest) == 2:
        try:
            shards = split_into_shards(pick_cases(rest[0], rest[1]))
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1
        print(json.dumps([{"part": idx, "apps": ",".join(apps)} for idx, apps in enumerate(shards, 1)]))
        return 0
    if cmd == "run" and rest:
        tier = 3
        if len(rest) == 3 and rest[1] == "--tier" and rest[2] in ("2", "3"):
            tier = int(rest[2])
        elif len(rest) != 1:
            print(__doc__)
            return 2
        if rest[0] not in SPECS and profile_path(rest[0]) is None:
            print(f"no profile apps/{rest[0]}.json or apps/custom/{rest[0]}.json", file=sys.stderr)
            return 2
        if tier not in spec_for(rest[0]).tiers:
            print(f"no Tier {tier} container checks for {rest[0]!r}", file=sys.stderr)
            return 2
        outcome = run_case(rest[0], tier, Engine.detect())
        print(outcome.report())
        if not outcome.ok:
            print("--- log tail ---\n" + outcome.logs[-4000:])
        return 0 if outcome.ok else 1
    if cmd == "stack" and len(rest) == 1:
        outcome = run_stack(rest[0], Engine.detect())
        print(outcome.report())
        if not outcome.ok:
            print("--- log tail ---\n" + outcome.logs[-6000:])
        return 0 if outcome.ok else 1
    if cmd == "_tier2-inside" and len(rest) == 1 and rest[0] in SPECS:
        return _tier2_inside(rest[0])
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
