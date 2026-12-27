"""Worker-side Service Supervisor, Tier 1/2/3 Adapters, Tier 2 Debian Chroot & Thermal Auto-Pause.

Zero external dependencies (Python 3.9+ stdlib only). Supports:
- `tier3_docker`: Ubuntu Touch Snap Docker / native Docker with strict `$HOME/phonecluster/docker-data/`
  confinement, resource caps (`--cpus`, `--memory`), and blocked privilege escalation.
- `tier2_debian`: Rooted LineageOS/Android native Debian 13 ARM64 chroot with idempotent
  `/proc`, `/sys`, `/dev`, `/dev/pts` mounting, `dpkg -s` apt bootstrap, `nice -n 19` + `taskset`,
  exponential restart backoff (`1->2->5->15->30s`), and rolling 5 MB x 3 logs.
- `tier1_termux`: Unrooted Termux lightweight process supervisor with rolling logs, `nice -n 19`,
  optional `pkg`/`pip` venv bootstrap, and Termux:Boot persistence.
- Active thermal auto-pause loop for `thermal_pausable` workloads + persistent live thermal config.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterator

from . import leftovers
from .allowfrom import merge_allow_from, validate_allow_from
from .config import (
    ENV_KEY_RE,
    validate_app_name,
    validate_chroot_path,
    validate_node_id,
    validate_thermal_policy,
)
from .engine_errors import explain
from .telemetry import detect_os_environment, find_executable, is_ubuntu_touch_os

LOG = logging.getLogger("phonecluster.supervisor")

# Capabilities this worker's supervisor advertises in GET /health (`service_features`). The Master
# only places a deploy that needs one on workers that list it.
SERVICE_FEATURES: tuple[str, ...] = ("port_allow_from", "power_hold", "app_upgrade")
# Guarded ports (allow_from) cut idle TCP connections only after an hour, so they behave like a
# plain published port for long-lived clients; UDP sessions without traffic expire sooner.
GUARD_TCP_IDLE_SEC = 3600.0
GUARD_UDP_IDLE_SEC = 120.0
GUARD_MAX_CONNECTIONS = 128
GUARD_MAX_SESSIONS = 256

DEFAULT_CHROOT_CANDIDATES: tuple[str, ...] = (
    "/data/local/linux/debian13",
    "/data/local/debian",
)
BACKOFF_STEPS_SEC: tuple[float, ...] = (1.0, 2.0, 5.0, 15.0, 30.0)
HEALTHY_UPTIME_RESET_SEC = 60.0
_SHORTAGE_ERRNOS = frozenset({errno.EAGAIN, errno.ENOMEM, errno.EMFILE, errno.ENFILE})
GROUP_STOP_SEC = 10.0  # what an app's own processes get to save their data, as with `docker stop`
GAME_STOP_SEC = 30  # a game server first writes its whole world
MAX_LOG_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB per file
MAX_LOG_BACKUPS = 3
REMOVED_APP_LOG_KEEP_SEC = 30 * 86400.0  # somebody may still want to know why the app did not work
MAX_LOG_TAIL_LINES = 1000
MAX_LOG_TAIL_BYTES = 256 * 1024  # 256 KiB DoS cap
MAX_LOG_APPS_PER_REQUEST = 128
MAX_LOG_REPLY_BYTES = 900 * 1024  # the Master reads at most 1 MiB
LOG_REPLY_SEC = 4.0  # apps not read by then are asked for again; a log view waits 10 s for a round

_SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_SAFE_SCRIPT_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_DOCKER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,200}$")
_SAFE_ENTRYPOINT_RE = re.compile(r"^(?:/[A-Za-z0-9._/-]{1,127}|[A-Za-z0-9][A-Za-z0-9._-]{0,63})$")
_SAFE_REL_SUBPATH_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
# Holds the short-lived `docker run --env-file` files; no app volume may live in or mount it.
DOCKER_ENV_FILE_DIR = ".phonecluster-env"
RESERVE_BYTES = 256 * 1024
_SAFE_CONTAINER_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+(?:/[A-Za-z0-9._/@+-]+)*$")
_SAFE_CAP_NAME_RE = re.compile(r"^[A-Z0-9_]{1,32}$")
_SAFE_TMPFS_SPEC_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+(?:/[A-Za-z0-9._/@+-]+)*(?::[A-Za-z0-9=,._-]+)?$")

_FORBIDDEN_DOCKER_CAPS = frozenset({"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_OVERRIDE", "NET_ADMIN"})
_ALLOWED_DOCKER_CAP_ADD = frozenset({"NET_BIND_SERVICE", "CHOWN", "SETUID", "SETGID", "FOWNER"})
_FORBIDDEN_MOUNT_TOKENS = ("docker.sock", "/var/run/docker", "/run/docker")
_BOOTSTRAP_LOCK = threading.Lock()


def _validate_script_basename(raw_name: str) -> str:
    raw = str(raw_name or "").strip()
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        raise ValueError(f"Unsafe install_script filename: {raw_name!r}")
    parts = raw.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise ValueError(f"Unsafe install_script filename: {raw_name!r}")
    base = parts[-1]
    if base in {"", ".", ".."} or not _SAFE_SCRIPT_BASENAME_RE.fullmatch(base):
        raise ValueError(f"Unsafe install_script filename: {raw_name!r}")
    return base


def _stage_script_atomically(dest_dir: Path, script_name: str, content: str, *, allowed_root: Path | None = None) -> Path:
    """Safely write an executable script without following symlinks or escaping `allowed_root`."""
    clean_name = _validate_script_basename(script_name)
    root_res = allowed_root.resolve() if allowed_root is not None else None
    if root_res is not None:
        # Reject any symlink component between allowed_root and dest_dir
        dest_res = dest_dir.resolve()
        try:
            rel_parts = dest_res.relative_to(root_res).parts
        except ValueError as exc:
            raise ValueError(f"Script destination escapes confined root {root_res}: {dest_dir}") from exc
        cur = root_res
        for part in rel_parts:
            cur = cur / part
            if cur.is_symlink():
                raise ValueError(f"Symlink component rejected in script staging path: {cur}")
    dest_dir.mkdir(parents=True, exist_ok=True)
    target = dest_dir / clean_name
    if target.is_symlink():
        raise ValueError(f"Refusing to stage script over symlink target: {target}")
    fd, tmp = tempfile.mkstemp(prefix=f".{clean_name}.", suffix=".tmp", dir=str(dest_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fh.fileno(), 0o755)
                except OSError:
                    pass
            fh.write(content)
            fh.flush()
        os.replace(tmp, target)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


# ---------------------------------------------------------------------------
# Strict Security & Confinement Helpers
# ---------------------------------------------------------------------------

def validate_env_map(raw_env: Any) -> dict[str, str]:
    """Validate an environment dict (`^[A-Za-z_][A-Za-z0-9_]*$`, bounded size, no NUL)."""
    if raw_env is None:
        return {}
    if not isinstance(raw_env, dict):
        raise ValueError("'env' must be a JSON object")
    if len(raw_env) > 128:
        raise ValueError("Too many environment variables (max 128)")
    out: dict[str, str] = {}
    for k, v in raw_env.items():
        if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k):
            raise ValueError(f"Invalid environment variable key: {k!r}")
        sv = str("" if v is None else v)
        if "\x00" in sv:
            raise ValueError(f"Environment variable '{k}' cannot contain NUL bytes")
        if len(sv) > 4096:
            raise ValueError(f"Environment variable '{k}' value too long (max 4096 chars)")
        out[k] = sv
    return out


def validate_relative_subpath(raw: str, *, field_name: str = "subpath") -> str:
    """Validate a safe relative directory segment (rejects absolute paths, `..`, NUL, symlinks)."""
    clean = str(raw or "").strip().strip("/")
    if not clean:
        raise ValueError(f"{field_name} cannot be empty")
    if str(raw).strip().startswith("/") or "\\" in clean or "\x00" in clean:
        raise ValueError(f"{field_name} must be a relative path inside ~/phonecluster/docker-data/ (got {raw!r})")
    parts = clean.split("/")
    if any(p in {"", ".", ".."} for p in parts) or not _SAFE_REL_SUBPATH_RE.fullmatch(clean):
        raise ValueError(f"Unsafe {field_name}: {raw!r}")
    return clean


# Names under which a container finds other apps: "db=192.168.1.20 redis=phone4.lan". Written by `pc apps split`,
# for apps that expect the service names of their compose file.
HOSTS_ENV = "PHONECLUSTER_HOSTS"
_HOST_ALIAS_RE = re.compile(r"[a-z0-9](?:[a-z0-9_.-]{0,62}[a-z0-9])?", re.IGNORECASE)


def container_host_args(raw: str) -> list[str]:
    """`--add-host` options for `HOSTS_ENV`. Raises ValueError for anything that is not name=address."""
    args: list[str] = []
    for item in str(raw).split():
        name, sep, host = item.partition("=")
        host = host.strip("[]")
        if not sep or not _HOST_ALIAS_RE.fullmatch(name) or name.lower() == "localhost" or not host or len(args) >= 64:
            raise ValueError(f"{HOSTS_ENV}: {item[:80]!r} is not name=address")
        if host in {"host.docker.internal", "host.containers.internal"}:
            address = "host-gateway"
        else:
            try:
                address = str(ipaddress.ip_address(host))
            except ValueError:
                try:
                    found = [str(info[4][0]) for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
                    address = next((a for a in found if ":" not in a), found[0])
                except (OSError, UnicodeError) as exc:
                    raise ValueError(f"{HOSTS_ENV}: cannot find the address of {host[:80]!r}: {exc}") from exc
        args += ["--add-host", f"{name}:{address}"]
    return args


def resolve_snap_safe_data_dir(
    persistent_dir: str,
    subpath: str = "",
    *,
    base_root: Path | None = None,
    create: bool = False,
) -> Path:
    """Normalize relative persistent volume paths into `~/phonecluster/docker-data/<persistent_dir>`.

    Hard-rejects absolute paths, `..` traversals, or symlinks escaping the confined data root
    (required by Ubuntu Touch Snap Docker confinement AND host filesystem security).
    """
    clean_pdir = validate_relative_subpath(persistent_dir, field_name="persistent_dir")
    root = (base_root if base_root is not None else (Path.home() / "phonecluster" / "docker-data")).resolve()
    rel = Path(clean_pdir)
    if rel.parts[0] == DOCKER_ENV_FILE_DIR:
        raise ValueError(f"persistent_dir {persistent_dir!r} is reserved for PhoneCluster's container env files")
    if subpath:
        rel = rel / validate_relative_subpath(subpath, field_name="mount subpath")
    candidate = root / rel
    # Reject any pre-existing symlink along path segments before resolving
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"Symlink mount path rejected outside Snap confinement: {cur}")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Persistent volume path escapes confined root {root}: {resolved}") from exc
    if create:
        resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def validate_docker_adapter(adapter: dict[str, Any]) -> dict[str, Any]:
    """Validate a `tier3_docker` adapter config and hard-block container privilege escalation."""
    if not isinstance(adapter, dict):
        raise ValueError("tier3_docker adapter must be a JSON object")

    # Hard-block forbidden dangerous fields
    if adapter.get("privileged"):
        raise ValueError("Forbidden tier3_docker option: 'privileged' is hard-blocked")
    if adapter.get("extra_args"):
        raise ValueError("Forbidden tier3_docker option: raw 'extra_args' are hard-blocked")
    for bad_key in ("devices", "security_opt", "ipc_mode", "uts_mode", "userns_mode"):
        if adapter.get(bad_key):
            raise ValueError(f"Forbidden tier3_docker option: '{bad_key}' is hard-blocked")
    if str(adapter.get("pid_mode") or "").strip().lower() == "host":
        raise ValueError("Forbidden tier3_docker option: pid_mode='host' is hard-blocked")
    raw_caps = adapter.get("cap_add")
    clean_cap_add: list[str] = []
    if raw_caps is not None:
        if not isinstance(raw_caps, list) or len(raw_caps) > 8:
            raise ValueError("tier3_docker.cap_add must be a list of at most 8 capabilities")
        for cap in raw_caps:
            c_up = str(cap or "").strip().upper()
            c_norm = c_up[4:] if c_up.startswith("CAP_") else c_up
            if not _SAFE_CAP_NAME_RE.fullmatch(c_norm):
                raise ValueError(f"Invalid tier3_docker.cap_add capability: {cap!r}")
            if c_norm in _FORBIDDEN_DOCKER_CAPS or c_norm == "ALL":
                raise ValueError(f"Forbidden tier3_docker capability: cap_add '{cap}' is hard-blocked")
            if c_norm not in _ALLOWED_DOCKER_CAP_ADD:
                raise ValueError(
                    f"Disallowed tier3_docker capability: cap_add '{cap}' is not in the safe allowlist "
                    f"({', '.join(sorted(_ALLOWED_DOCKER_CAP_ADD))})"
                )
            if c_norm not in clean_cap_add:
                clean_cap_add.append(c_norm)

    raw_img = str(adapter.get("image") or "").strip()
    if not raw_img or raw_img.startswith("-") or not _SAFE_DOCKER_IMAGE_RE.fullmatch(raw_img):
        raise ValueError(f"Invalid tier3_docker image: {raw_img!r}")

    net_mode = str(adapter.get("network_mode") or "bridge").strip().lower()
    if net_mode not in {"bridge", "host"}:
        raise ValueError(f"tier3_docker.network_mode must be 'bridge' or 'host' (got {net_mode!r})")

    raw_mounts = adapter.get("mounts") or []
    if not isinstance(raw_mounts, list) or len(raw_mounts) > 16:
        raise ValueError("tier3_docker.mounts must be a list of at most 16 mount objects")
    clean_mounts: list[dict[str, Any]] = []
    for m in raw_mounts:
        if not isinstance(m, dict):
            raise ValueError("Each tier3_docker mount must be a JSON object")
        if "host" in m and m.get("host"):
            raise ValueError("tier3_docker mounts must use relative 'subpath' (absolute host paths are hard-blocked)")
        subpath = validate_relative_subpath(str(m.get("subpath") or ""), field_name="mounts[].subpath")
        container_p = str(m.get("container") or "").strip()
        if (
            not container_p
            or container_p == "/"
            or ".." in container_p.split("/")
            or not _SAFE_CONTAINER_PATH_RE.fullmatch(container_p)
        ):
            raise ValueError(f"Invalid tier3_docker container mount target: {container_p!r}")
        low_both = f"{subpath} {container_p}".lower()
        if any(tok in low_both for tok in _FORBIDDEN_MOUNT_TOKENS):
            raise ValueError(f"Forbidden docker socket mount blocked: {container_p!r}")
        m_entry: dict[str, Any] = {"subpath": subpath, "container": container_p}
        if bool(m.get("read_only", False)):
            m_entry["read_only"] = True
        clean_mounts.append(m_entry)

    # Also strictly validate Compose-style `volumes` strings (e.g. "data:/data") so absolute/socket binds can NEVER slip past
    raw_vols = adapter.get("volumes")
    if raw_vols is not None:
        if not isinstance(raw_vols, list) or len(raw_vols) > 16:
            raise ValueError("tier3_docker.volumes must be a list of at most 16 entries")
        for vol in raw_vols:
            if not isinstance(vol, str) or ":" not in vol:
                raise ValueError(f"Invalid tier3_docker volume spec: {vol!r} (expected 'relative_subpath:/container_path')")
            host_part, rest = vol.split(":", 1)
            rest_parts = rest.split(":")
            container_p = rest_parts[0].strip()
            vol_ro = len(rest_parts) > 1 and rest_parts[1].strip().lower() == "ro"
            low_vol = vol.lower()
            if any(tok in low_vol for tok in _FORBIDDEN_MOUNT_TOKENS):
                raise ValueError(f"Forbidden docker socket mount blocked: {vol!r}")
            subpath = validate_relative_subpath(host_part, field_name="volumes[].host")
            if (
                not container_p
                or container_p == "/"
                or ".." in container_p.split("/")
                or not _SAFE_CONTAINER_PATH_RE.fullmatch(container_p)
            ):
                raise ValueError(f"Invalid tier3_docker container mount target: {container_p!r}")
            v_entry: dict[str, Any] = {"subpath": subpath, "container": container_p}
            if vol_ro:
                v_entry["read_only"] = True
            clean_mounts.append(v_entry)

    raw_cmd = adapter.get("command")
    clean_cmd: list[str] = []
    if raw_cmd is not None:
        if not isinstance(raw_cmd, list) or not all(isinstance(a, str) for a in raw_cmd):
            raise ValueError("tier3_docker.command must be an array of strings")
        if len(raw_cmd) > 64:
            raise ValueError("tier3_docker.command has too many arguments (max 64)")
        for arg in raw_cmd:
            if "\x00" in arg:
                raise ValueError("tier3_docker.command cannot contain NUL bytes")
            clean_cmd.append(arg)

    clean_env = validate_env_map(adapter.get("env"))
    clean_install_script = ""
    if adapter.get("install_script"):
        rel_s = validate_relative_subpath(str(adapter["install_script"]), field_name="tier3_docker.install_script")
        if not rel_s.startswith("scripts/"):
            raise ValueError("tier3_docker.install_script must be a relative path under scripts/")
        clean_install_script = rel_s

    # Container security hardening defaults & validated options
    raw_cap_drop = adapter.get("cap_drop")
    clean_cap_drop: list[str] = []
    if raw_cap_drop is not None:
        if not isinstance(raw_cap_drop, list) or len(raw_cap_drop) > 16:
            raise ValueError("tier3_docker.cap_drop must be a list of at most 16 capabilities")
        for cap in raw_cap_drop:
            c_up = str(cap or "").strip().upper()
            c_norm = c_up[4:] if c_up.startswith("CAP_") else c_up
            if not _SAFE_CAP_NAME_RE.fullmatch(c_norm):
                raise ValueError(f"Invalid tier3_docker.cap_drop capability: {cap!r}")
            if c_norm not in clean_cap_drop:
                clean_cap_drop.append(c_norm)

    raw_nnp = adapter.get("no_new_privileges", True)
    if not isinstance(raw_nnp, bool):
        raise ValueError("tier3_docker.no_new_privileges must be true or false")

    raw_ro = adapter.get("read_only", False)
    if not isinstance(raw_ro, bool):
        raise ValueError("tier3_docker.read_only must be true or false")

    # Run the container as the worker's own uid:gid instead of the image's user. For images with a fixed
    # non-root user (e.g. uid 1000) that must write their data folder, which belongs to the worker.
    raw_rwu = adapter.get("run_as_worker_user", False)
    if not isinstance(raw_rwu, bool):
        raise ValueError("tier3_docker.run_as_worker_user must be true or false")

    raw_tmpfs = adapter.get("tmpfs")
    clean_tmpfs: list[str] = []
    if raw_tmpfs is not None:
        if not isinstance(raw_tmpfs, list) or len(raw_tmpfs) > 8:
            raise ValueError("tier3_docker.tmpfs must be a list of at most 8 tmpfs specs")
        for item in raw_tmpfs:
            ts = str(item or "").strip()
            if (
                not ts
                or "\x00" in ts
                or ".." in ts.split(":")[0].split("/")
                or ts.split(":")[0] == "/"
                or not _SAFE_TMPFS_SPEC_RE.fullmatch(ts)
            ):
                raise ValueError(f"Invalid tier3_docker.tmpfs spec: {item!r}")
            opts = ts.split(":", 1)[1].lower() if ":" in ts else ""
            if "suid" in opts and "nosuid" not in opts:
                raise ValueError(f"Disallowed suid option in tier3_docker.tmpfs: {item!r}")
            clean_tmpfs.append(ts)

    raw_pids = adapter.get("pids_limit")
    clean_pids: int | None = None
    if raw_pids is not None:
        if isinstance(raw_pids, bool) or not isinstance(raw_pids, int) or not (16 <= raw_pids <= 8192):
            raise ValueError(f"tier3_docker.pids_limit must be an integer between 16 and 8192 (got {raw_pids!r})")
        clean_pids = int(raw_pids)

    # Optional entrypoint override for images whose ENTRYPOINT already names the program (Syncthing,
    # ntfy), so a profile can run a one-line setup step before it. A single executable path or name.
    raw_entry = adapter.get("entrypoint")
    clean_entry = ""
    if raw_entry is not None:
        clean_entry = str(raw_entry).strip()
        if not _SAFE_ENTRYPOINT_RE.fullmatch(clean_entry) or ".." in clean_entry.split("/"):
            raise ValueError(f"Invalid tier3_docker.entrypoint (one executable path or name): {raw_entry!r}")

    out: dict[str, Any] = {
        "image": raw_img,
        "network_mode": net_mode,
        "mounts": clean_mounts,
        "env": clean_env,
        "command": clean_cmd,
        "cap_drop": clean_cap_drop,
        "cap_add": clean_cap_add,
        "no_new_privileges": bool(raw_nnp),
        "run_as_worker_user": bool(raw_rwu),
        "read_only": bool(raw_ro),
        "tmpfs": clean_tmpfs,
    }
    if clean_pids is not None:
        out["pids_limit"] = clean_pids
    if clean_entry:
        out["entrypoint"] = clean_entry
    if clean_install_script:
        out["install_script"] = clean_install_script
    return out


def validate_ports_spec(raw_ports: Any) -> list[dict[str, Any]]:
    """Validate declarative service port list (`[{proto, internal, expose, allow_from?}]`).

    `allow_from` (optional) is a source allowlist of IPs / CIDRs, validated fail-closed; the key is
    kept only when the list is non-empty. Only `tier3_docker` with bridge networking can enforce it.
    """
    if raw_ports is None:
        return []
    if not isinstance(raw_ports, list) or len(raw_ports) > 16:
        raise ValueError("ports must be a list of at most 16 port objects")
    out: list[dict[str, Any]] = []
    for item in raw_ports:
        if not isinstance(item, dict):
            raise ValueError("Each port specification must be an object")
        proto = str(item.get("proto") or "tcp").strip().lower()
        if proto not in {"tcp", "udp"}:
            raise ValueError(f"Port proto must be 'tcp' or 'udp' (got {proto!r})")
        internal = item.get("internal")
        if isinstance(internal, bool) or not isinstance(internal, int) or not (1 <= internal <= 65535):
            raise ValueError(f"Invalid internal port: {internal!r}")
        expose = item.get("expose", internal)
        if expose is not None:
            if isinstance(expose, bool) or not isinstance(expose, int) or not (1 <= expose <= 65535):
                raise ValueError(f"Invalid expose port: {expose!r}")
        clean: dict[str, Any] = {"proto": proto, "internal": int(internal), "expose": int(expose) if expose is not None else None}
        allow = validate_allow_from(item.get("allow_from"), field_name=f"ports[{proto}:{internal}].allow_from")
        if allow:
            clean["allow_from"] = allow
        out.append(clean)
    host_port_uses: dict[tuple[str, int], int] = {}
    for p in out:
        key = (p["proto"], int(p["expose"] or p["internal"]))
        host_port_uses[key] = host_port_uses.get(key, 0) + 1
    for p in out:
        key = (p["proto"], int(p["expose"] or p["internal"]))
        if p.get("allow_from") and host_port_uses[key] > 1:
            raise ValueError(f"Port {key[0]}:{key[1]} is listed twice; allow_from needs one entry per published port")
    return out


def ports_need_guard(ports: list[dict[str, Any]] | None) -> bool:
    """True when any port carries a source allowlist (`allow_from`)."""
    return any(isinstance(p, dict) and p.get("allow_from") for p in ports or [])


def allow_from_unsupported_reason(adapter: str, adapter_cfg: Any) -> str:
    """Why `adapter` cannot enforce `allow_from` (empty string when it can)."""
    if adapter == "tier3_docker":
        mode = str((adapter_cfg or {}).get("network_mode") or "bridge").strip().lower() if isinstance(adapter_cfg, dict) else "bridge"
        if mode == "host":
            return (
                "allow_from cannot be enforced for a tier3_docker container with network_mode 'host': "
                "the app opens its ports directly on the phone, so there is no published port to guard"
            )
        return ""
    if adapter in {"tier2_debian", "tier1_termux"}:
        return (
            f"allow_from cannot be enforced by {adapter}: Tier 1 and Tier 2 run the app as a plain process "
            "that opens its own ports, which PhoneCluster cannot firewall. Deploy it on a Tier 3 (Docker) "
            "phone, or leave allow_from out"
        )
    return f"allow_from is not supported for adapter {adapter!r}"


# ---------------------------------------------------------------------------
# Tier 2 Native Debian 13 ARM64 Chroot Execution Helper
# ---------------------------------------------------------------------------

def resolve_chroot_path(preferred: str = "") -> str:
    """Resolve the active Tier 2 Debian 13 ARM64 chroot directory."""
    if preferred:
        return validate_chroot_path(preferred)
    for cand in DEFAULT_CHROOT_CANDIDATES:
        if Path(cand).is_dir():
            return cand
    return "/data/local/debian"


def build_chroot_shell_command(
    chroot_path: str,
    inner_cmd: str,
    *,
    env: dict[str, str] | None = None,
    workdir: str | None = None,
    bind_paths: list[str] | None = None,
    mount_cgroup: bool = False,
) -> str:
    """Build a strictly `shlex.quote`-escaped shell wrapper that idempotently mounts `/proc,/sys,/dev,/dev/pts` and runs inside `chroot`.

    `bind_paths` (absolute host folders, e.g. the app data root) are bind-mounted into the chroot at the
    same path, so a container engine inside sees the files the worker prepared. `mount_cgroup` mounts the
    cgroup2 hierarchy at /sys/fs/cgroup inside the chroot for Podman's memory and process limits.
    """
    cpath = validate_chroot_path(chroot_path)
    if not cpath:
        raise ValueError("chroot_path cannot be empty")
    q_root = shlex.quote(cpath)
    clean_env = validate_env_map(env)

    inner = str(inner_cmd or "").replace("\x00", "")
    if workdir:
        wdir = str(workdir).strip()
        if not wdir.startswith("/") or ".." in wdir.split("/") or "\x00" in wdir or "\n" in wdir or "\r" in wdir:
            raise ValueError(f"Invalid chroot workdir: {workdir!r}")
        inner = f"mkdir -p {shlex.quote(wdir)} && cd {shlex.quote(wdir)} && {{ {inner}\n}}"

    env_assigns = [
        "HOME=/root",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ]
    for k, v in clean_env.items():
        env_assigns.append(f"{k}={v}")
    env_part = " ".join(shlex.quote(pair) for pair in env_assigns)

    # Nearly always everything is mounted already, and then one look at /proc/mounts says so, where asking `mountpoint`
    # and `mkdir` for each folder starts up to a dozen processes. What it does not list is checked and mounted as ever.
    def mounted(target: str, mount: str) -> str:
        return f'case "$M" in *" "{target}" "*) ;; *) mkdir -p {target}; mountpoint -q {target} 2>/dev/null || {mount};; esac; '

    extra = ""
    for raw_bind in bind_paths or []:
        bpath = str(raw_bind)
        if not bpath.startswith("/") or ".." in bpath.split("/") or any(c in bpath for c in "\x00\n\r"):
            raise ValueError(f"Invalid chroot bind path: {raw_bind!r}")
        q_b = shlex.quote(bpath.rstrip("/") or "/")
        extra += mounted(f'"$R"{q_b}', f'mount --bind {q_b} "$R"{q_b}')
    if mount_cgroup:
        extra += mounted('"$R/sys/fs/cgroup"', 'mount -t cgroup2 none "$R/sys/fs/cgroup" 2>/dev/null || true')

    return (
        f"set -e; "
        f"R={q_root}; "
        "M=$(cat /proc/mounts 2>/dev/null) || M=; "
        + mounted('"$R/proc"', 'mount -t proc proc "$R/proc"')
        + mounted('"$R/sys"', 'mount -t sysfs sysfs "$R/sys"')
        + mounted('"$R/dev"', 'mount -o bind /dev "$R/dev"')
        + mounted('"$R/dev/pts"', 'mount -t devpts devpts "$R/dev/pts"')
        + mounted('"$R/dev/shm"', 'mount -t tmpfs -o size=256M tmpfs "$R/dev/shm" 2>/dev/null || true')
        + f"{extra}"
        f'exec chroot "$R" /usr/bin/env -i {env_part} /bin/bash -lc {shlex.quote(inner)}'
    )


def build_chroot_argv(
    chroot_path: str,
    inner_cmd: str,
    *,
    env: dict[str, str] | None = None,
    workdir: str | None = None,
    use_su: bool | None = None,
    bind_paths: list[str] | None = None,
    mount_cgroup: bool = False,
) -> list[str]:
    """Build argument list (`su -c ...` or `sh -c ...`) for safe `shell=False` Tier 2 chroot execution."""
    shell_script = build_chroot_shell_command(
        chroot_path, inner_cmd, env=env, workdir=workdir, bind_paths=bind_paths, mount_cgroup=mount_cgroup
    )
    need_su = (hasattr(os, "geteuid") and os.geteuid() != 0) if use_su is None else bool(use_su)
    if need_su:
        return ["su", "-c", shell_script]
    return ["sh", "-c", shell_script]


def chroot_exec(
    inner_cmd: str,
    *,
    chroot_path: str = "",
    timeout_sec: float = 120.0,
    env: dict[str, str] | None = None,
    workdir: str | None = None,
    use_su: bool | None = None,
    runner: CommandRunner | None = None,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute a command inside the Tier 2 Debian 13 ARM64 chroot with safe escaping and idempotent mounts."""
    cpath = resolve_chroot_path(chroot_path)
    argv = build_chroot_argv(cpath, inner_cmd, env=env, workdir=workdir, use_su=use_su)
    run_fn = runner or subprocess.run
    if input_text is not None:
        return run_fn(
            argv,
            input=input_text,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout_sec,
        )
    return run_fn(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout_sec,
    )


# ---------------------------------------------------------------------------
# `# pc-requires:` Auto-Dependency Bootstrapping for Inline Compute Scripts
# ---------------------------------------------------------------------------

def parse_script_requires(script_content: str, *, default_kind: str = "pip") -> dict[str, list[str]]:
    """Parse `# pc-requires:` directives from the first 40 lines of a script.

    Supports:
      - `# pc-requires: requests numpy` (uses `default_kind`, e.g. `pip` for `.py` scripts)
      - `# pc-requires: pip:requests, apt:jq, pkg:ffmpeg`
    Strictly validates every package token against `^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`.
    """
    reqs: dict[str, list[str]] = {"pip": [], "apt": [], "pkg": []}
    if not isinstance(script_content, str) or not script_content:
        return reqs
    def_k = default_kind if default_kind in reqs else "pip"
    for raw_line in script_content.splitlines()[:40]:
        line = raw_line.strip()
        if not line.startswith("#"):
            continue
        m = re.match(r"^#\s*pc-requires\s*:\s*(.+)$", line, flags=re.IGNORECASE)
        if not m:
            continue
        tokens = re.split(r"[\s,]+", m.group(1).strip())
        for tok in tokens:
            if not tok:
                continue
            if ":" in tok:
                kind_raw, pkg_raw = tok.split(":", 1)
                kind = kind_raw.strip().lower()
                pkg = pkg_raw.strip()
            elif "=" in tok and tok.split("=", 1)[0].strip().lower() in reqs:
                kind_raw, pkg_raw = tok.split("=", 1)
                kind = kind_raw.strip().lower()
                pkg = pkg_raw.strip()
            else:
                kind = def_k
                pkg = tok.strip()
            if kind not in reqs:
                raise ValueError(f"Unsupported pc-requires manager '{kind}' (use pip:, apt:, or pkg:)")
            if not _SAFE_PKG_RE.fullmatch(pkg):
                raise ValueError(f"Unsafe package identifier in # pc-requires: {pkg!r}")
            if pkg not in reqs[kind]:
                reqs[kind].append(pkg)
    return reqs


def bootstrap_script_requires(
    reqs: dict[str, list[str]],
    *,
    env: dict[str, str],
    state_dir: Path,
    runner: CommandRunner | None = None,
) -> tuple[str | None, list[str]]:
    """Install missing `# pc-requires:` packages safely (cached worker venv for pip; dpkg check for apt/pkg).

    Returns `(venv_python_or_None, log_messages)`.
    """
    run_fn = runner or subprocess.run
    logs: list[str] = []
    venv_python: str | None = None

    def _validate_pkg_list(raw_list: Any, kind: str) -> list[str]:
        out_p: list[str] = []
        for item in (raw_list or []):
            ps = str(item or "").strip()
            if not _SAFE_PKG_RE.fullmatch(ps):
                raise ValueError(f"Unsafe {kind} package name: {item!r}")
            if ps not in out_p:
                out_p.append(ps)
        return out_p

    pip_pkgs = _validate_pkg_list(reqs.get("pip"), "pip")
    apt_pkgs = _validate_pkg_list(reqs.get("apt"), "apt")
    pkg_pkgs = _validate_pkg_list(reqs.get("pkg"), "pkg")

    def _dpkg_is_installed(pkg_name: str) -> bool:
        chk = run_fn(
            ["dpkg-query", "-W", "-f=${Status}\n", pkg_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=15.0,
        )
        return chk.returncode == 0 and (chk.stdout or "").strip() == "install ok installed"

    with _BOOTSTRAP_LOCK:
        if pip_pkgs:
            venv_dir = state_dir / "job-venv"
            v_py = venv_dir / "bin" / "python3"
            v_pip = venv_dir / "bin" / "pip"
            if not v_py.exists():
                venv_dir.parent.mkdir(parents=True, exist_ok=True)
                res = run_fn(
                    [sys.executable, "-m", "venv", str(venv_dir)],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=90.0,
                )
                if res.returncode != 0:
                    raise RuntimeError(f"Failed creating cached job venv: {(res.stderr or res.stdout)[:240]}")
                logs.append(f"created job venv at {venv_dir}")
            marker_file = venv_dir / ".installed_pip.json"
            installed_set: set[str] = set()
            if marker_file.is_file():
                try:
                    loaded = json.loads(marker_file.read_text(encoding="utf-8"))
                    if isinstance(loaded, list):
                        installed_set = {str(x) for x in loaded}
                except (OSError, ValueError):
                    installed_set = set()
            missing_pip = [p for p in pip_pkgs if p not in installed_set]
            if missing_pip:
                pip_cmd = [str(v_pip) if v_pip.exists() else str(v_py), "install", "--quiet", "--disable-pip-version-check", *missing_pip]
                if not v_pip.exists():
                    pip_cmd = [str(v_py), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", *missing_pip]
                res = run_fn(
                    pip_cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=300.0,
                )
                if res.returncode != 0:
                    raise RuntimeError(f"pip bootstrap failed for {missing_pip}: {(res.stderr or res.stdout)[:300]}")
                installed_set.update(missing_pip)
                try:
                    fd, tmp = tempfile.mkstemp(prefix=".pip.", suffix=".tmp", dir=str(venv_dir))
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(json.dumps(sorted(installed_set)))
                    os.replace(tmp, marker_file)
                except OSError:
                    pass
                logs.append(f"pip installed: {', '.join(missing_pip)}")
            venv_python = str(v_py)

        if apt_pkgs and shutil.which("dpkg-query"):
            missing_apt = [p for p in apt_pkgs if not _dpkg_is_installed(p)]
            if missing_apt and shutil.which("apt-get"):
                apt_env = dict(env)
                apt_env["DEBIAN_FRONTEND"] = "noninteractive"
                run_fn(["apt-get", "update", "-qq"], stdin=subprocess.DEVNULL, capture_output=True, text=True, env=apt_env, timeout=120.0)
                res = run_fn(
                    ["apt-get", "install", "-y", "--no-install-recommends", *missing_apt],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    env=apt_env,
                    timeout=300.0,
                )
                if res.returncode != 0:
                    raise RuntimeError(f"apt bootstrap failed for {missing_apt}: {(res.stderr or res.stdout)[:300]}")
                logs.append(f"apt installed: {', '.join(missing_apt)}")

        if pkg_pkgs and shutil.which("pkg"):
            missing_t: list[str] = []
            for p in pkg_pkgs:
                if shutil.which("dpkg-query") and _dpkg_is_installed(p):
                    continue
                missing_t.append(p)
            if missing_t:
                # Termux only moves forward as a whole: a new package can need the newest openssl, asks for "any", and
                # then cannot start on a phone set up before that. Installing it by name also updates it.
                also = [p for p in ("openssl",) if p not in missing_t and _dpkg_is_installed(p)]
                pkg_env = {**env, "DEBIAN_FRONTEND": "noninteractive"}
                keep = ["--force-confdef", "--force-confold"]
                # If the phone went off during an installation, apt refuses all work until this has run.
                run_fn(["dpkg", *keep, "--configure", "-a"], stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       env=pkg_env, timeout=300.0)
                res = run_fn(
                    ["pkg", "install", "-y", *(f"-oDpkg::Options::={opt}" for opt in keep), "-oAPT::Get::Fix-Broken=true",
                     *missing_t, *also],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    env=pkg_env,
                    timeout=300.0,
                )
                if res.returncode != 0:
                    said = [ln for ln in f"{res.stdout or ''}\n{res.stderr or ''}".splitlines()
                            if ln.strip() and "stable CLI interface" not in ln]
                    raise RuntimeError(f"pkg bootstrap failed for {missing_t}: {' '.join(said)[-300:]}")
                logs.append(f"pkg installed: {', '.join(missing_t)}")

    return venv_python, logs


# ---------------------------------------------------------------------------
# Rolling Log File (max 5 MB x 3 rotated backups) + Bounded Tail Reader
# ---------------------------------------------------------------------------

_ENV_FILE_RE = re.compile(r"run-[a-z0-9_]{8}\.env")
_APP_LOG_RE = re.compile(r"(?P<app>.+)\.log(\.[1-9])?")


class RollingLogFile:
    """Thread-safe size-capped rotating log writer (`max_bytes=5MB`, `backups=3`)."""

    def __init__(
        self,
        path: Path,
        *,
        max_bytes: int = MAX_LOG_FILE_BYTES,
        backups: int = MAX_LOG_BACKUPS,
    ) -> None:
        self.path = path
        self.max_bytes = max(1024, int(max_bytes))
        self.backups = max(1, int(backups))
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _rotate_locked(self) -> None:
        oldest = Path(f"{self.path}.{self.backups}")
        try:
            oldest.unlink(missing_ok=True)
        except OSError:
            pass
        for idx in range(self.backups - 1, 0, -1):
            src = Path(f"{self.path}.{idx}")
            dst = Path(f"{self.path}.{idx + 1}")
            if src.exists():
                try:
                    os.replace(src, dst)
                except OSError:
                    pass
        if self.path.exists():
            try:
                os.replace(self.path, Path(f"{self.path}.1"))
            except OSError:
                pass

    def write_bytes(self, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            try:
                cur_sz = self.path.stat().st_size
            except OSError:
                cur_sz = 0
            if cur_sz + len(data) > self.max_bytes:
                self._rotate_locked()
            try:
                with self.path.open("ab") as fh:
                    fh.write(data)
            except OSError:
                pass

    def write_line(self, text: str) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        self.write_bytes(f"[{ts}] {text}\n".encode("utf-8", errors="replace"))


def read_tail_bounded(path: Path, tail: int = 200) -> str:
    """Read up to `tail` recent lines (hard-capped at 1000 lines & 256 KiB UTF-8 bytes)."""
    n_lines = max(1, min(MAX_LOG_TAIL_LINES, int(tail)))
    if not path.is_file():
        return ""
    try:
        size = path.stat().st_size
        read_sz = min(size, MAX_LOG_TAIL_BYTES)
        with path.open("rb") as fh:
            if size > read_sz:
                fh.seek(size - read_sz)
            raw = fh.read(read_sz)
    except OSError:
        return ""
    if size > read_sz:
        # Skip leading UTF-8 continuation bytes so decoding mid-character never expands into U+FFFD
        i = 0
        while i < len(raw) and (raw[i] & 0xC0) == 0x80:
            i += 1
        raw = raw[i:]
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    out = "\n".join(lines[-n_lines:])
    out_b = out.encode("utf-8")
    if len(out_b) > MAX_LOG_TAIL_BYTES:
        # Slice on exact UTF-8 byte boundary from the tail
        trimmed = out_b[-MAX_LOG_TAIL_BYTES:]
        i = 0
        while i < len(trimmed) and (trimmed[i] & 0xC0) == 0x80:
            i += 1
        out = trimmed[i:].decode("utf-8", errors="ignore")
    return out


def _stop_seconds(svc: ManagedService | None) -> float:
    return GAME_STOP_SEC if svc is not None and svc.manifest.get("category") == "gaming" else GROUP_STOP_SEC


def _terminate_proc_group(proc: subprocess.Popen[bytes], svc: ManagedService | None = None) -> None:
    """Stop a process and everything it started. Its first process is often just the shell of the start command."""
    deadline = time.monotonic() + _stop_seconds(svc)
    if proc.poll() is None:
        _terminate_leader(proc, deadline)
        if proc.poll() is None:
            return
    elif _process_start(proc.pid):
        return  # that number belongs to a new process by now, so nothing of ours is left
    else:
        with contextlib.suppress(OSError):
            os.killpg(proc.pid, signal.SIGTERM)
    try:
        while time.monotonic() < deadline:
            os.killpg(proc.pid, 0)
            time.sleep(0.05)
        os.killpg(proc.pid, signal.SIGKILL)
        deadline = time.monotonic() + 1.0  # they end a moment later, and the next start needs their ports
        while time.monotonic() < deadline:
            os.killpg(proc.pid, 0)
            time.sleep(0.01)
    except OSError:
        pass  # nothing left


def _terminate_leader(proc: subprocess.Popen[bytes], deadline: float) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.05)
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    try:
        proc.wait(timeout=1.0)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Managed Service Record & Worker Service Supervisor
# ---------------------------------------------------------------------------

@dataclass
class ManagedService:
    """Persisted & live state of one worker-supervised long-running app/service."""

    name: str
    adapter: str  # "tier3_docker" | "tier2_debian" | "tier1_termux"
    manifest: dict[str, Any]
    status: str = "stopped"  # "running" | "stopped" | "restarting" | "thermal_paused" | "failed"
    pid_or_id: str = ""
    restarts: int = 0
    started_at: float = 0.0
    ports: list[dict[str, Any]] = field(default_factory=list)
    persistent_dir: str = ""
    autostart: bool = True
    ram_mb_reserved: int = 0
    max_cpus: float | None = None
    thermal_pausable: bool = False
    desired_state: str = "running"  # "running" | "stopped" | "thermal_paused"
    last_error: str = ""
    chroot_path: str = ""
    env: dict[str, str] = field(default_factory=dict)
    bootstrap_pending: bool = False
    # Master addresses admitted on guarded ports that a Master ingress route relays (see allow_from).
    ingress_relay_from: list[str] = field(default_factory=list)
    secret_refs: list[str] = field(default_factory=list)
    # Stopped by the blackout guard, not by a person: started again once the power is back.
    power_hold: bool = False
    _runtime_secret_env: dict[str, str] = field(default_factory=dict, repr=False, compare=False)

    def to_persisted_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "adapter": self.adapter,
            "manifest": self.manifest,
            "ports": self.ports,
            "persistent_dir": self.persistent_dir,
            "autostart": self.autostart,
            "ram_mb_reserved": self.ram_mb_reserved,
            "max_cpus": self.max_cpus,
            "thermal_pausable": self.thermal_pausable,
            "desired_state": self.desired_state,
            "chroot_path": self.chroot_path,
            "env": self.env,
            "bootstrap_pending": self.bootstrap_pending,
            "ingress_relay_from": self.ingress_relay_from,
            "secret_refs": list(self.secret_refs),
            "power_hold": self.power_hold,
        }

    def to_status_dict(self) -> dict[str, Any]:
        uptime = max(0, int(time.time() - self.started_at)) if (self.status == "running" and self.started_at > 0) else 0
        rec = {
            "name": self.name,
            "deployment_id": self.manifest.get("_deployment_id", ""),
            "bootstrap_pending": self.bootstrap_pending,
            "adapter": self.adapter,
            "status": self.status,
            "desired_state": self.desired_state,
            "pid_or_id": self.pid_or_id,
            "restarts": self.restarts,
            "uptime_sec": uptime,
            "ports": self.ports,
            "persistent_dir": self.persistent_dir,
            "autostart": self.autostart,
            "ram_mb_reserved": self.ram_mb_reserved,
            "max_cpus": self.max_cpus,
            "thermal_pausable": self.thermal_pausable,
            "last_error": self.last_error,
            "ingress_relay_from": list(self.ingress_relay_from),
            "secret_refs": list(self.secret_refs),
            "power_hold": self.power_hold,
        }
        if self.image:
            rec["image"] = self.image
        return rec

    @property
    def image(self) -> str:
        cfg = (self.manifest.get("adapters") or {}).get("tier3_docker") if self.adapter == "tier3_docker" else None
        return str(cfg.get("image") or "").strip() if isinstance(cfg, dict) else ""


def _free_loopback_port(proto: str, avoid: set[int]) -> int:
    """Pick a currently free 127.0.0.1 port for a container's private (loopback-only) publish."""
    kind = socket.SOCK_DGRAM if proto == "udp" else socket.SOCK_STREAM
    for _ in range(32):
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind(("127.0.0.1", 0))
            port = int(probe.getsockname()[1])
        if port not in avoid:
            return port
    raise OSError("could not find a free loopback port for the guarded container port")


def host_cpu_cap(requested: float) -> float:
    """Cap a CPU limit at this machine's CPU count.

    Docker and Podman refuse `--cpus` above the host's CPUs ("range of CPUs is from 0.01 to 4.00").
    A profile's `max_cpus` is an upper bound, so on a smaller machine it simply means "all of them".
    """
    value = float(requested)
    host = os.cpu_count() or 0
    return min(value, float(host)) if host > 0 else value


def _taskset_cpus(max_cpus: float | None) -> str:
    """Choose logical CPUs from the launching thread's mask, or inherit it when unknown."""
    if max_cpus is None or not math.isfinite(max_cpus) or max_cpus <= 0:
        return ""
    try:
        allowed = sorted(os.sched_getaffinity(0))
    except (AttributeError, NotImplementedError, OSError):
        return ""
    cpus = allowed[:math.ceil(max_cpus)]
    if len(cpus) > 1 and cpus[-1] - cpus[0] + 1 == len(cpus):
        return f"{cpus[0]}-{cpus[-1]}"
    return ",".join(str(cpu) for cpu in cpus)


def _start_rank(svc: ManagedService) -> tuple[bool, str]:
    """Databases and brokers first: after a power cut the other apps look for them as they start."""
    manifest = svc.manifest if isinstance(svc.manifest, dict) else {}
    return (manifest.get("category") != "databases" and svc.name not in {"mosquitto"}, svc.name)


RUN_LABEL = "org.phonecluster.run"
CONTAINER_RECHECK_SEC = 60.0  # how long a living main process stands for its container's status
FIRST_RUN_SEC = 60.0  # `docker run` starts a container this soon after creating it, even on a slow phone


def _engine_time(raw: str) -> float | None:
    """Seconds since 1970 of a quoted engine timestamp such as "2026-12-23T16:46:28.123456789+01:00"."""
    match = re.fullmatch(r'"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)"', raw.strip())
    if match is None:
        return None
    zone = "+00:00" if match.group(3) == "Z" else match.group(3)
    try:
        return datetime.fromisoformat(match.group(1) + zone).timestamp() + float(match.group(2) or 0)
    except (ValueError, OverflowError):
        return None


IMAGE_PULL_TIMEOUT_SEC = 3600.0  # a large image on a slow line
PULL_ERROR_KEEP_SEC = 30.0
APP_BUSY_WAIT_SEC = 5.0  # at start-up, the next app goes first when somebody works on this one for longer
IMAGE_WAIT_SEC = 270.0  # the Master waits 320 s for a deploy, and the app still has to start after this


def _process_start(pid: int) -> str:
    """Start time of a live process (tells it from a later one with the same PID), or "" when there is none."""
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="utf-8", errors="replace") as fh:
            fields = fh.read().rsplit(") ", 1)[1].split()
        return "" if fields[0] in "ZXx" else fields[19]
    except (OSError, IndexError):
        return ""


def _answers(port: int, timeout_sec: float = 1.0) -> bool:
    """True when an app listens on a local TCP port. An engine accepts connections on a published port before the
    app listens and then drops them, so a connection that closes at once does not count."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout_sec) as sock:
            sock.settimeout(timeout_sec)
            try:
                return sock.recv(1) != b""
            except socket.timeout:
                return True  # open, and waiting for the client to speak first
    except OSError:
        return False


class _ImagePull:
    def __init__(self) -> None:
        self.done = threading.Event()
        self.error = ""


class ServiceSupervisor:
    """Manages long-running Tier 1/2/3 services on a worker phone with auto-restart, logs & thermal pause."""

    def __init__(
        self,
        worker_state: Any,
        *,
        state_dir: Path | None = None,
        docker_data_root: Path | None = None,
        cmd_runner: CommandRunner | None = None,
        chroot_path: str = "",
        thermal_poll_sec: float = 5.0,
        status_refresh_sec: float = 5.0,
        load_persisted: bool = True,
    ) -> None:
        self.worker_state = worker_state
        self.state_dir = (state_dir or (Path.home() / ".phonecluster")).resolve()
        self.logs_dir = self.state_dir / "logs"
        self.services_file = self.state_dir / "services.json"
        self.thermal_file = self.state_dir / "thermal.json"
        # One empty file per app whose data a backup replaced while its container ran.
        self.restored_dir = self.state_dir / "restored-apps"
        self.docker_data_root = (
            docker_data_root.resolve()
            if docker_data_root is not None
            else (Path.home() / "phonecluster" / "docker-data").resolve()
        )
        self._cmd_runner = cmd_runner or subprocess.run
        self._default_chroot_path = validate_chroot_path(chroot_path) if chroot_path else ""
        self._thermal_poll_sec = max(0.5, float(thermal_poll_sec))
        self._status_refresh_sec = max(0.5, float(status_refresh_sec))

        self._lock = threading.RLock()
        self._thermal_lock = threading.Lock()
        self._op_locks: dict[str, threading.Lock] = {}
        self._services: dict[str, ManagedService] = {}
        # What an upgrade replaced, so that it can be put back exactly. Gone with the next deploy or removal.
        self._previous: dict[str, ManagedService] = {}
        self._service_generations: dict[str, int] = {}
        self._last_inspect_ok: dict[str, bool] = {}
        self._engine_restarts: dict[str, tuple[str, int]] = {}  # app -> (container, restarts the engine counted)
        # Per running container: main process, its start time, generation and deployment it belongs to, when seen.
        self._container_procs: dict[str, tuple[int, str, int, str, float]] = {}
        self._snapshot_generation: int = 0
        self._status_refreshed_mono: float = 0.0
        self._refresh_lock = threading.Lock()
        self._refresh_inflight: threading.Event | None = None
        self._refresh_wake = threading.Event()
        self._refresh_thread: threading.Thread | None = None
        self._log_files: dict[str, tuple[int, Path | None]] = {}  # see `_podman_log_file`
        # Apps that ran before this worker started and wait for their turn, or start right now. Their status is
        # "restarting" meanwhile, which nobody takes for running, stopped or crashed.
        self._starting: dict[str, ManagedService] = {}
        self._start_thread: threading.Thread | None = None
        self._start_gate = threading.Condition()  # guards the next two, see `starts_paused`
        self._start_active = False
        self._start_pauses = 0
        self._stop_events: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._procs: dict[str, subprocess.Popen[bytes]] = {}
        # allow_from guards: per service, the stdlib proxies that own the public port of each
        # guarded container port (the container itself is published on 127.0.0.1 only).
        self._guards: dict[str, list[tuple[dict[str, Any], Any]]] = {}
        self._guard_caveats: dict[str, list[str]] = {}
        self._monitor_stop = threading.Event()
        self._monitor_thread: threading.Thread | None = None
        self._pulls: dict[str, _ImagePull] = {}
        self._pull_errors: dict[str, tuple[float, str]] = {}  # for a Master that asks again how a download went
        self._prefetch_queue: list[str] = []
        self._prefetch_thread: threading.Thread | None = None

        if load_persisted:
            self._load_persisted_thermal()
            self._load_persisted_services()

    def _mark_service_mutated_locked(self, name: str | None = None) -> None:
        """Bump deployment/snapshot generation on mutation and wake background status refresh."""
        if name is not None:
            self._service_generations[name] = self._service_generations.get(name, 0) + 1
            self._last_inspect_ok.pop(name, None)
            self._engine_restarts.pop(name, None)
            self._container_procs.pop(name, None)
            self._log_files.pop(name, None)
        self._snapshot_generation += 1
        self._status_refreshed_mono = 0.0
        self._refresh_wake.set()

    def _service_op_lock(self, name: str) -> threading.Lock:
        with self._lock:
            lk = self._op_locks.get(name)
            if lk is None:
                lk = threading.Lock()
                self._op_locks[name] = lk
            return lk

    def is_busy(self, name: str) -> bool:
        """True while somebody deploys, starts or stops this app, which can take minutes."""
        return self._service_op_lock(name).locked()

    def service_count(self) -> int:
        with self._lock:
            return len(self._services)

    def service_summaries(self, limit: int = 32) -> list[dict[str, Any]]:
        """Compact, secret-free list for `/health` (`pc top` services panel). No Docker calls."""
        now = time.time()
        with self._lock:
            out = [
                {
                    "name": svc.name,
                    "status": svc.status,
                    "adapter": svc.adapter,
                    "restarts": int(svc.restarts),
                    "uptime_sec": max(0, int(now - svc.started_at)) if (svc.status == "running" and svc.started_at > 0) else 0,
                    "ram_mb_reserved": int(svc.ram_mb_reserved or 0),
                }
                for svc in self._services.values()
            ]
        out.sort(key=lambda s: s["name"])
        return out[:limit]

    # ------------------------------------------------------------------
    # Persistence: services.json & thermal.json
    # ------------------------------------------------------------------
    def _atomic_write_json(self, path: Path, data: Any) -> None:
        raw = json.dumps(data, indent=2) + "\n"
        if self._already_saved(path, raw):
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                if hasattr(os, "fchmod"):
                    try:
                        os.fchmod(fh.fileno(), 0o600)
                    except OSError:
                        pass
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())  # a power cut must never leave an empty file behind the rename
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    @staticmethod
    def _already_saved(path: Path, raw: str) -> bool:
        """Starting an app saves the list again although nothing in it changed: spare the flash and two fsyncs."""
        try:
            st = path.lstat()
            return stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077 and path.read_bytes() == raw.encode("utf-8")
        except OSError:
            return False

    @staticmethod
    def _persisted_row(s: ManagedService) -> dict[str, Any]:
        row = s.to_persisted_dict()
        # Keep the bundled installer across worker restarts until the staged service first starts.
        mf = row.get("manifest")
        if not s.bootstrap_pending and isinstance(mf, dict) and "_install_script_content" in mf:
            mf_clean = dict(mf)
            mf_clean.pop("_install_script_content", None)
            row["manifest"] = mf_clean
        return row

    def _save_services_locked(self, *, strict: bool = False) -> None:
        payload = {
            "version": 1,
            "node_id": self.worker_state.node_id,
            "services": [self._persisted_row(s) for s in self._services.values()],
        }
        if self._previous:  # in this file, because it already holds the same settings and passwords
            payload["previous"] = [self._persisted_row(s) for s in self._previous.values()]
        try:
            try:
                self._atomic_write_json(self.services_file, payload)
            except OSError as exc:
                if exc.errno not in (errno.ENOSPC, errno.EDQUOT) or not self._reserve_file.is_file():
                    raise
                self._reserve_file.unlink()  # room for this one file, so that an app can be removed from a full phone
                self._atomic_write_json(self.services_file, payload)
        except OSError as exc:
            if strict:
                raise
            LOG.warning("Failed persisting %s: %s", self.services_file, exc)
            return
        self._keep_reserve()
        try:
            self._atomic_write_json(self.services_backup_file, payload)
        except OSError as exc:
            LOG.warning("Failed persisting %s: %s", self.services_backup_file, exc)

    @property
    def _reserve_file(self) -> Path:
        return self.services_file.with_name(".reserve")

    def _keep_reserve(self) -> None:
        """Hold a little space for the app list. Without it nothing can be removed any more once the storage is full."""
        path = self._reserve_file
        if path.exists():
            return
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(os.urandom(RESERVE_BYTES))  # not zeros: some file systems would not store those
            except OSError:
                path.unlink()
        except OSError:
            pass  # full already

    def _storage_problem(self) -> str:
        """Why nothing can be written, or ''. Asked before a running app is replaced: on a full phone it could not start again."""
        try:
            self._write_docker_env_file({"ROOM": "x" * 65536}).unlink()
        except (OSError, ValueError) as exc:
            return explain(str(exc))
        return ""

    @property
    def services_backup_file(self) -> Path:
        return self.services_file.with_name(self.services_file.name + ".bak")

    def _read_services_file(self) -> dict[str, Any] | None:
        """The saved app list, or its second copy when a power cut or a bad SD card damaged the first."""
        for path in (self.services_file, self.services_backup_file):
            if not path.is_file():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                LOG.error("Saved app list %s is unreadable: %s", path, exc)
                self._keep_damaged_copy(path)
                continue
            if isinstance(data, dict) and isinstance(data.get("services"), list):
                if path != self.services_file:
                    LOG.warning("Recovered %d app(s) from %s", len(data["services"]), path)
                return data
            self._keep_damaged_copy(path)
        return None

    @staticmethod
    def _keep_damaged_copy(path: Path) -> None:
        with contextlib.suppress(OSError):
            os.replace(path, path.with_name(path.name + ".damaged"))

    def _load_persisted_services(self) -> None:
        data = self._read_services_file()
        if data is None:
            return
        for item in data["services"]:
            svc = self._service_from_saved(item)
            if svc is not None:
                self._services[svc.name] = svc
        for item in data.get("previous") if isinstance(data.get("previous"), list) else []:
            svc = self._service_from_saved(item)
            if svc is not None and svc.name in self._services:
                self._previous[svc.name] = svc

    @staticmethod
    def _service_from_saved(item: Any) -> ManagedService | None:
        if not isinstance(item, dict):
            return None
        try:
            name = validate_app_name(str(item.get("name") or ""))
            adapter = str(item.get("adapter") or "")
            if adapter not in {"tier3_docker", "tier2_debian", "tier1_termux"}:
                return None
            desired_state = str(item.get("desired_state") or "running")
            initial_status = "thermal_paused" if desired_state == "thermal_paused" else "stopped"
            return ManagedService(
                name=name,
                adapter=adapter,
                manifest=item.get("manifest") if isinstance(item.get("manifest"), dict) else {},
                status=initial_status,
                ports=validate_ports_spec(item.get("ports")),
                persistent_dir=str(item.get("persistent_dir") or name),
                autostart=bool(item.get("autostart", True)),
                ram_mb_reserved=max(0, int(item.get("ram_mb_reserved") or 0)),
                max_cpus=float(item["max_cpus"]) if item.get("max_cpus") is not None else None,
                thermal_pausable=bool(item.get("thermal_pausable", False)),
                desired_state=desired_state,
                chroot_path=str(item.get("chroot_path") or ""),
                env=validate_env_map(item.get("env")),
                bootstrap_pending=bool(item.get("bootstrap_pending", False)),
                ingress_relay_from=validate_allow_from(item.get("ingress_relay_from"), field_name="ingress_relay_from"),
                secret_refs=[str(x).strip() for x in (item.get("secret_refs") or []) if str(x).strip()] if isinstance(item.get("secret_refs"), list) else [],
                power_hold=desired_state == "stopped" and item.get("power_hold") is True,
            )
        except (ValueError, TypeError) as exc:
            # Fail closed: a record whose ports or allowlist no longer validate is never started.
            LOG.warning("Skipping persisted service %r: %s", item.get("name"), exc)
            return None

    def _load_persisted_thermal(self) -> None:
        if not self.thermal_file.is_file():
            return
        try:
            data = json.loads(self.thermal_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            pol, _ = validate_thermal_policy(
                data.get("block_temp_c"),
                data.get("resume_temp_c"),
                data.get("pause_running_at_c"),
            )
            with self.worker_state.lock:
                self.worker_state.safety.max_temp_c = pol["block_temp_c"]
                self.worker_state.safety.resume_temp_c = pol["resume_temp_c"]
                self.worker_state.safety.pause_running_at_c = pol["pause_running_at_c"]
                self.worker_state.thermal_gate.update_limits(pol["block_temp_c"], pol["resume_temp_c"])
        except (OSError, ValueError, TypeError):
            return

    def apply_thermal_config(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Validate, apply live, and persist `{block_temp_c, resume_temp_c, pause_running_at_c}`."""
        if not isinstance(payload, dict):
            return 400, {"error": "Thermal payload must be a JSON object"}
        with self.worker_state.lock:
            cur_s = self.worker_state.safety
            raw_blk = payload.get("block_temp_c", payload.get("max_temp_c", cur_s.max_temp_c))
            raw_res = payload.get("resume_temp_c", cur_s.resume_temp_c)
            raw_pau = payload.get("pause_running_at_c", cur_s.pause_running_at_c)
        try:
            pol, lipo_warn = validate_thermal_policy(raw_blk, raw_res, raw_pau)
        except ValueError as exc:
            return 400, {"error": str(exc)}

        with self.worker_state.lock:
            self.worker_state.safety.max_temp_c = pol["block_temp_c"]
            self.worker_state.safety.resume_temp_c = pol["resume_temp_c"]
            self.worker_state.safety.pause_running_at_c = pol["pause_running_at_c"]
            self.worker_state.thermal_gate.update_limits(pol["block_temp_c"], pol["resume_temp_c"])
            self.worker_state._health_sample = None
            self.worker_state._health_wakeup.set()

        persisted = False
        try:
            self._atomic_write_json(self.thermal_file, pol)
            persisted = True
        except OSError as exc:
            LOG.warning("Failed persisting thermal limits to %s: %s", self.thermal_file, exc)

        # Immediately re-evaluate thermal auto-pause against current temp
        self.check_thermal_once()
        return 200, {
            "node_id": self.worker_state.node_id,
            "updated": True,
            "persisted": persisted,
            "thermal": pol,
            "warning": lipo_warn,
        }

    # ------------------------------------------------------------------
    # Lifecycle & Background Thermal Auto-Pause Monitor
    # ------------------------------------------------------------------
    def start(self, *, wait: bool = True) -> None:
        """Start background thermal monitor, status refresher, and persisted `autostart=True` services.

        With `wait=False` the services start in the background, so the worker can answer requests meanwhile.
        """
        self._sweep_cut_restores()
        with self._lock:
            self._monitor_stop.clear()
            for svc in self._services.values():
                if svc.autostart and not svc.bootstrap_pending and svc.desired_state == "running" and svc.status != "running":
                    self._await_start_locked(svc)
            if self._monitor_thread is None or not self._monitor_thread.is_alive():
                t = threading.Thread(target=self._monitor_loop, name="service-supervisor-monitor", daemon=True)
                t.start()
                self._monitor_thread = t
            if self._refresh_thread is None or not self._refresh_thread.is_alive():
                self._refresh_wake.clear()
                rt = threading.Thread(
                    target=self._status_refresh_loop, name="service-supervisor-refresh", daemon=True
                )
                rt.start()
                self._refresh_thread = rt
            if not wait and self._starting:
                self._start_thread = threading.Thread(target=self._start_waiting_apps, name="service-start", daemon=True)
                self._start_thread.start()
        if wait:
            self._start_waiting_apps()

    def _sweep_cut_restores(self) -> None:
        """Remove what a restore or a container start left behind when the last worker was killed. Nobody writes there yet."""
        try:
            for folder in (self.docker_data_root, self.state_dir / "services"):
                leftovers.sweep_folders(folder, leftovers.RESTORE_FOLDER, min_age_sec=None)
            leftovers.sweep(self.docker_data_root / DOCKER_ENV_FILE_DIR, _ENV_FILE_RE, min_age_sec=None)  # they hold logins
            marks = [] if self.restored_dir.is_symlink() else [p.name for p in self.restored_dir.iterdir()]
        except OSError:
            return
        for name in marks:
            self._sweep_app_data(name)
            svc = self._services.get(name)
            if svc is None or svc.adapter != "tier3_docker":  # only a container start removes the mark
                with contextlib.suppress(OSError):
                    os.unlink(self.restored_dir / name)

    def _sweep_app_data(self, name: str, persistent_dir: str = "") -> None:
        """Remove half-written files of a restore from an app's data."""
        svc = self._services.get(name)
        with contextlib.suppress(OSError, ValueError):
            validate_app_name(name)
            data = resolve_snap_safe_data_dir(persistent_dir or (svc.persistent_dir if svc else "") or name,
                                              base_root=self.docker_data_root, create=False)
            for folder in (data, self.state_dir / "services" / name):
                leftovers.sweep_tree(folder, leftovers.HALF_RESTORE)

    def _await_start_locked(self, svc: ManagedService) -> None:
        svc.status = "restarting"
        self._starting[svc.name] = svc

    def starting(self) -> bool:
        """Whether apps still wait for their first start since this worker started."""
        with self._lock:
            return bool(self._starting)

    def _start_waiting_apps(self) -> None:
        """Start the waiting apps one after another, databases first.

        Requests can change, stop or remove any of them meanwhile. Each start therefore holds the app's operation
        lock and first looks whether the app still waits. An app that is busy (its new image downloads, say) does
        not hold up the others.
        """
        with self._start_turn():
            with self._lock:
                names = [s.name for s in sorted(self._starting.values(), key=_start_rank)]
            try:
                left = set(self._keep_running_containers(names))
            except Exception as exc:
                LOG.warning("Could not check for running containers: %s", exc)
                left = set(names)
            with self._lock:
                for name in set(names) - left:
                    self._starting.pop(name, None)
        busy: set[str] = set()
        while not self._monitor_stop.is_set():
            with self._start_turn():
                with self._lock:
                    waiting = sorted(self._starting.values(), key=lambda s: (s.name in busy, _start_rank(s)))
                if not waiting:
                    break
                svc = waiting[0]
                op_lock = self._service_op_lock(svc.name)
                if not op_lock.acquire(timeout=APP_BUSY_WAIT_SEC):
                    busy.add(svc.name)
                    continue
                try:
                    self._start_waiting_app(svc)
                except Exception as exc:
                    LOG.warning("Autostart failed for service '%s': %s", svc.name, exc)
                    with self._lock:
                        if self._starting.get(svc.name) is svc:  # one try, like all the others
                            del self._starting[svc.name]
                            svc.status, svc.last_error = "failed", str(exc)[:300]
                finally:
                    op_lock.release()
        self._refresh_wake.set()

    def _start_waiting_app(self, svc: ManagedService) -> None:
        """Start one app that waits since the worker started. The caller holds the app's operation lock."""
        name = svc.name
        with self._lock:
            if self._monitor_stop.is_set() or self._starting.get(name) is not svc:
                return  # shutting down, or somebody started, stopped or replaced it meanwhile
            if self._services.get(name) is not svc or svc.desired_state != "running":
                del self._starting[name]
                svc.status = "thermal_paused" if svc.desired_state == "thermal_paused" else "stopped"
                self._mark_service_mutated_locked(name)
                return
        if svc.thermal_pausable:
            temp_c, limit_c = self._current_temp_c(), float(self.worker_state.safety.pause_running_at_c)
            if temp_c is not None and temp_c >= limit_c and self._thermal_pause_locked(name, temp_c, limit_c):
                return
        try:
            self._start_service_internal(name)
        finally:
            with self._lock:
                self._mark_service_mutated_locked(name)

    @contextlib.contextmanager
    def _start_turn(self) -> Iterator[None]:
        with self._start_gate:
            while self._start_pauses and not self._monitor_stop.is_set():
                self._start_gate.wait(1.0)
            self._start_active = True
        try:
            yield
        finally:
            with self._start_gate:
                self._start_active = False
                self._start_gate.notify_all()

    @contextlib.contextmanager
    def starts_paused(self, wait_sec: float = 60.0) -> Iterator[None]:
        """Let no waiting app start in this block. One that is starting already gets `wait_sec` to finish.

        With `wait_sec=0` the block does not care about that one and begins at once.
        """
        with self._start_gate:
            self._start_pauses += 1
        try:
            with self._start_gate:
                if wait_sec and not self._start_gate.wait_for(lambda: not self._start_active, wait_sec):
                    raise TimeoutError("An app on this phone is still starting. Nothing was changed. Try again in a few minutes")
            yield
        finally:
            with self._start_gate:
                self._start_pauses -= 1
                self._start_gate.notify_all()

    def stop(self) -> None:
        """Stop monitor/refresh threads and locally supervised process threads (Docker containers keep running).

        allow_from guards stop with the worker. Their containers keep running but stay reachable
        only on 127.0.0.1 until the next start recreates the container and its guard.
        """
        self._monitor_stop.set()
        self._refresh_wake.set()
        starter = self._start_thread
        if starter is not None and starter is not threading.current_thread():
            starter.join(timeout=APP_BUSY_WAIT_SEC + 1.0)  # so that no process starts after the ones below stopped
        with self._lock:
            for svc in self._starting.values():
                if svc.status == "restarting":
                    svc.status = "stopped"
            self._starting.clear()
            local = [(not _start_rank(s)[0], s.name) for s in self._services.values() if s.adapter != "tier3_docker"]
            guarded = list(self._guards.keys())
            rt = self._refresh_thread
        for databases in (False, True):  # databases last, once nothing writes to them any more
            stopping = [threading.Thread(target=self._stop_local_supervisor_thread, args=(name,), daemon=True)
                        for is_db, name in local if is_db is databases]
            for t in stopping:
                t.start()
            for t in stopping:
                t.join()
        for name in guarded:
            self._stop_port_guards(name)
        if rt is not None and rt.is_alive() and rt is not threading.current_thread():
            rt.join(timeout=1.0)

    def _status_refresh_loop(self) -> None:
        """Periodically refresh container statuses off the `GET /health` request path."""
        while not self._monitor_stop.is_set():
            self._refresh_wake.clear()
            try:
                self.refresh_docker_statuses(force=False, max_age_sec=self._status_refresh_sec * 0.5)
            except Exception as exc:
                LOG.warning("Supervisor status refresh error: %s", exc)
            # One timed wait per pass (no 0.25 s polling); stop() and callers wanting an early refresh set _refresh_wake.
            if not self._monitor_stop.is_set():
                slow = 3.0 if getattr(self.worker_state, "on_battery", False) is True else 1.0
                self._refresh_wake.wait(self._status_refresh_sec * slow)

    def _monitor_loop(self) -> None:
        while not self._monitor_stop.is_set():
            try:
                self.check_thermal_once()
            except Exception as exc:
                LOG.warning("Supervisor thermal monitor error: %s", exc)
            self._monitor_stop.wait(self._thermal_poll_sec)

    def check_thermal_once(self, temp_override_c: float | None = None) -> dict[str, Any]:
        """Auto-pause running `thermal_pausable` services at `pause_running_at_c` and resume at `resume_temp_c`."""
        with self._thermal_lock:
            temp_c = temp_override_c if temp_override_c is not None else self._current_temp_c()

            with self.worker_state.lock:
                pause_at = float(self.worker_state.safety.pause_running_at_c)
                resume_at = float(self.worker_state.safety.resume_temp_c)

            paused: list[str] = []
            resumed: list[str] = []
            if temp_c is None:
                return {"temp_c": None, "paused": paused, "resumed": resumed}

            if temp_c >= pause_at:
                with self._lock:
                    candidates = [
                        s.name for s in self._services.values()
                        if s.thermal_pausable and s.desired_state == "running" and s.status in {"running", "restarting"}
                    ]
                for name in candidates:
                    if self._thermal_pause_service(name, temp_c, pause_at):
                        paused.append(name)
            elif temp_c <= resume_at:
                with self._lock:
                    candidates = [
                        s.name for s in self._services.values()
                        if s.thermal_pausable and s.status == "thermal_paused" and s.desired_state == "thermal_paused"
                    ]
                for name in candidates:
                    if self._thermal_resume_service(name, temp_c, resume_at):
                        resumed.append(name)
            return {"temp_c": temp_c, "paused": paused, "resumed": resumed}

    def _current_temp_c(self) -> float | None:
        try:
            raw_t = self.worker_state.get_health().get("temp_c")
            if raw_t is not None and not isinstance(raw_t, bool) and math.isfinite(float(raw_t)):
                return float(raw_t)
        except Exception:
            pass
        return None

    def _thermal_pause_service(self, name: str, temp_c: float, limit_c: float) -> bool:
        op_lock = self._service_op_lock(name)
        # An app that starts or is deployed can take minutes. The other hot apps do not wait for it; the next check gets it.
        if not op_lock.acquire(blocking=False):
            return False
        try:
            return self._thermal_pause_locked(name, temp_c, limit_c)
        finally:
            op_lock.release()

    def _thermal_pause_locked(self, name: str, temp_c: float, limit_c: float) -> bool:
        with self._lock:
            svc = self._services.get(name)
            if svc is None or svc.desired_state != "running" or svc.status not in {"running", "restarting"}:
                return False
        LOG.warning("Thermal auto-pause '%s' at %.1fC (>= %.1fC)", name, temp_c, limit_c)
        if svc.adapter == "tier3_docker":
            if not self._stop_container(svc):
                LOG.warning("Thermal pause failed stopping Docker container '%s'; will retry", name)
                return False
            self._stop_port_guards(name)
        else:
            self._stop_local_supervisor_thread(name)
        with self._lock:
            self._starting.pop(name, None)
            svc = self._services.get(name)
            if svc is not None and svc.desired_state == "running":
                svc.status = "thermal_paused"
                svc.desired_state = "thermal_paused"
                svc.last_error = f"auto-paused at {temp_c:.1f}C (limit {limit_c:.1f}C)"
                self._mark_service_mutated_locked(name)
                self._save_services_locked()
                return True
        return False

    def _thermal_resume_service(self, name: str, temp_c: float, resume_c: float) -> bool:
        op_lock = self._service_op_lock(name)
        if not op_lock.acquire(blocking=False):
            return False  # as above
        try:
            with self._lock:
                svc = self._services.get(name)
                if svc is None or svc.status != "thermal_paused" or svc.desired_state != "thermal_paused":
                    return False
                LOG.info("Thermal auto-resume '%s' at %.1fC (<= %.1fC)", name, temp_c, resume_c)
                svc.desired_state = "running"
                svc.last_error = ""
                self._mark_service_mutated_locked(name)
                self._save_services_locked()
            ok, _err = self._start_service_internal(name)
            with self._lock:
                self._mark_service_mutated_locked(name)
            return ok
        finally:
            op_lock.release()

    # ------------------------------------------------------------------
    # Public Service API (wired to Worker HTTP endpoints)
    # ------------------------------------------------------------------
    def total_reserved_ram_mb(self) -> int:
        with self._lock:
            return sum(
                s.ram_mb_reserved
                for s in self._services.values()
                if s.status in {"running", "restarting", "thermal_paused"}
            )

    def power_held(self) -> list[str]:
        """Apps the blackout guard paused, databases first (the order they should start again)."""
        with self._lock:
            held = [s for s in self._services.values() if s.power_hold and s.desired_state == "stopped"]
        return [s.name for s in sorted(held, key=_start_rank)]

    def health_snapshot(self, summary_limit: int = 32) -> dict[str, Any]:
        """Return a consistent, bounded in-memory service snapshot for `GET /health`.

        Performs zero container-engine inspections and never exposes secret values.
        Counts, reserved RAM, and secret-hydration checks cover the full service inventory
        even beyond `summary_limit`. Services whose latest container inspection failed are
        excluded from secret hydration so an unavailable engine never forces redeployment.
        """
        now_wall = time.time()
        now_mono = time.monotonic()
        with self._lock:
            ram_reserved = 0
            summaries: list[dict[str, Any]] = []
            hydration_rows: list[dict[str, Any]] = []
            has_docker = False
            for svc in self._services.values():
                if svc.status in {"running", "restarting", "thermal_paused"}:
                    ram_reserved += int(svc.ram_mb_reserved or 0)
                if svc.adapter == "tier3_docker" and not svc.bootstrap_pending:
                    has_docker = True
                summaries.append(
                    {
                        "name": svc.name,
                        "deployment_id": str(svc.manifest.get("_deployment_id", "") or ""),
                        "status": svc.status,
                        "adapter": svc.adapter,
                        "restarts": int(svc.restarts),
                        "uptime_sec": max(0, int(now_wall - svc.started_at))
                        if (svc.status == "running" and svc.started_at > 0)
                        else 0,
                        "ram_mb_reserved": int(svc.ram_mb_reserved or 0),
                        "thermal_pausable": bool(svc.thermal_pausable),
                    }
                )
                if svc.power_hold:
                    summaries[-1]["power_hold"] = True
                if self._starting.get(svc.name) is svc:
                    # Its secret:// values are asked for after its turn, or it would start before its database.
                    summaries[-1]["starting"] = True
                    continue
                # Failed container inspection must not imply a stopped container or force secret redeploy.
                if svc.adapter == "tier3_docker" and self._last_inspect_ok.get(svc.name) is False:
                    summaries[-1]["inspection_ok"] = False
                    continue
                if svc.desired_state == "thermal_paused" and svc._runtime_secret_env:
                    continue  # has them, and starts again by itself once the phone has cooled down
                hydration_rows.append(svc.to_status_dict())
            count = len(self._services)
            refreshed_mono = self._status_refreshed_mono
            gen = self._snapshot_generation

        summaries.sort(key=lambda s: s["name"])
        from .secrets_store import collect_worker_needs_secret_hydration

        needs_hydration = collect_worker_needs_secret_hydration(hydration_rows)
        age_sec: float | None = None
        if refreshed_mono > 0.0:
            age_sec = round(max(0.0, now_mono - refreshed_mono), 3)
        elif not has_docker:
            age_sec = 0.0
        return {
            "ram_reserved_mb": ram_reserved,
            "managed_services_count": count,
            "managed_services": summaries[: max(0, int(summary_limit))],
            "needs_secret_hydration": needs_hydration,
            "service_snapshot_age_sec": age_sec,
            "service_snapshot_generation": gen,
        }

    def refresh_docker_statuses(
        self,
        *,
        force: bool = False,
        max_age_sec: float = 0.0,
        per_service_timeout_sec: float = 5.0,
        total_budget_sec: float = 15.0,
    ) -> dict[str, Any]:
        """Coalesced, bounded container-status refresh across all `tier3_docker` services.

        Never holds `self._lock` across external container engine commands.
        """
        wait_evt: threading.Event | None = None
        own_evt: threading.Event | None = None
        with self._refresh_lock:
            now_m = time.monotonic()
            if (
                not force
                and max_age_sec > 0.0
                and self._status_refreshed_mono > 0.0
                and (now_m - self._status_refreshed_mono) < max_age_sec
            ):
                return {"refreshed": 0, "coalesced": False, "skipped_fresh": True}
            if self._refresh_inflight is not None:
                wait_evt = self._refresh_inflight
            else:
                own_evt = threading.Event()
                self._refresh_inflight = own_evt

        if wait_evt is not None:
            wait_evt.wait(timeout=max(0.1, float(total_budget_sec)))
            return {"refreshed": 0, "coalesced": True, "skipped_fresh": False}

        assert own_evt is not None
        inspected = 0
        succeeded = 0
        try:
            with self._lock:
                docker_names = [
                    name
                    for name, svc in self._services.items()
                    # An app that waits for its start gets a new container soon: what the old one does says nothing.
                    if svc.adapter == "tier3_docker" and not svc.bootstrap_pending and self._starting.get(name) is not svc
                ]
            running = [name for name in docker_names if self._container_unchanged(name)]
            if running:
                docker_names = [name for name in docker_names if name not in running]
                inspected = succeeded = len(running)
                with self._lock:
                    self._snapshot_generation += 1
            deadline = time.monotonic() + max(0.5, float(total_budget_sec))
            # Ask the engine directly, or with one process for all containers: starting `docker` costs far more
            # than what it reports, and this runs every few seconds on a phone that may be on battery.
            samples = self._inspect_together(docker_names, float(per_service_timeout_sec)) if docker_names else {}
            for name in docker_names:
                if self._monitor_stop.is_set() and not force:
                    break
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                inspected += 1
                if self._refresh_docker_status(
                    name, timeout_sec=min(float(per_service_timeout_sec), rem), sample=samples.get(name)
                ):
                    succeeded += 1
            with self._lock:
                self._status_refreshed_mono = time.monotonic()
            return {"refreshed": inspected, "succeeded": succeeded, "coalesced": False, "skipped_fresh": False}
        finally:
            with self._refresh_lock:
                if self._refresh_inflight is own_evt:
                    self._refresh_inflight = None
            own_evt.set()

    def list_services(self, *, refresh: bool = True) -> list[dict[str, Any]]:
        if refresh:
            self.refresh_docker_statuses(force=True)
        with self._lock:
            return [self._status_with_guards(svc) for svc in self._services.values()]

    def _status_with_guards(self, svc: ManagedService) -> dict[str, Any]:
        """`svc.to_status_dict()` plus the live state of its allow_from guards; caller holds `_lock`."""
        rec = svc.to_status_dict()
        if self._starting.get(svc.name) is svc:
            rec["starting"] = True
        previous = self._previous.get(svc.name)
        if previous is not None:
            rec["previous"] = {"deployment_id": str(previous.manifest.get("_deployment_id") or ""), "image": previous.image}
        if svc.adapter == "tier3_docker" and self._last_inspect_ok.get(svc.name) is False:
            rec["inspection_ok"] = False
        guards = self._guards.get(svc.name)
        if guards:
            rows: list[dict[str, Any]] = []
            for info, proxy in guards:
                st = proxy.stats()
                rows.append({
                    **info,
                    "listening": bool(st.get("running")),
                    "denied_connections": int(st.get("denied_connections") or 0),
                    "last_denied_from": str(st.get("last_denied_from") or ""),
                    "active_connections": int(st.get("active_connections") or 0) + int(st.get("active_sessions") or 0),
                })
            rec["port_guards"] = rows
            if self._guard_caveats.get(svc.name):
                rec["guard_warnings"] = list(self._guard_caveats[svc.name])
        return rec

    def deploy_service(self, payload: dict[str, Any], *, create_only: bool = False,
                       require_absent: bool = False) -> tuple[int, dict[str, Any]]:
        """Validate manifest payload, bootstrap dependencies, persist, and start a supervised service.

        `upgrade` in the payload names the deployment it replaces. That one is kept, so `rollback` can put back
        exactly what ran before, and the logins that only this phone knows are carried over.
        """
        if not isinstance(payload, dict):
            return 400, {"error": "Deploy payload must be a JSON object"}
        try:
            name = validate_app_name(str(payload.get("name") or ""))
            adapters = payload.get("adapters")
            if not isinstance(adapters, dict) or not adapters:
                raise ValueError("Deploy manifest must contain a non-empty 'adapters' object")
            adapter = str(payload.get("adapter") or "").strip()
            if not adapter:
                adapter = self._choose_default_adapter(adapters)
            if adapter not in {"tier3_docker", "tier2_debian", "tier1_termux"} or adapter not in adapters:
                raise ValueError(f"Requested adapter '{adapter}' not available in manifest")

            ports = validate_ports_spec(payload.get("ports"))
            relay_from = validate_allow_from(payload.get("ingress_relay_from"), field_name="ingress_relay_from")
            if ports_need_guard(ports):
                refusal = allow_from_unsupported_reason(adapter, adapters.get(adapter))
                if refusal:
                    raise ValueError(refusal)
            pdir = validate_relative_subpath(str(payload.get("persistent_dir") or name), field_name="persistent_dir")
            env_defaults = validate_env_map(payload.get("env_defaults"))
            env_overrides = validate_env_map(payload.get("env"))
            merged_env = {**env_defaults, **env_overrides}
            svc_mode = str(payload.get("mode") or "service").strip().lower()
            if svc_mode not in {"service", "toolchain"}:
                raise ValueError(f"mode must be 'service' or 'toolchain' (got {svc_mode!r})")
            autostart = False if svc_mode == "toolchain" else bool(payload.get("autostart", True))
            thermal_pausable = bool(payload.get("thermal_pausable", False))

            raw_ram = payload.get("max_ram_mb") or payload.get("min_ram_mb") or 0
            if isinstance(raw_ram, bool) or not isinstance(raw_ram, (int, float)):
                raise ValueError("RAM limit must be an integer")
            ram_f = float(raw_ram)
            if not math.isfinite(ram_f):
                raise ValueError("RAM limit must be finite")
            ram_mb = max(0, min(65536, int(ram_f)))

            raw_cpus = payload.get("max_cpus")
            max_cpus: float | None = None
            if raw_cpus is not None:
                if isinstance(raw_cpus, bool) or not isinstance(raw_cpus, (int, float)):
                    raise ValueError("max_cpus must be a number")
                cf = float(raw_cpus)
                if not math.isfinite(cf) or not (0.1 <= cf <= 128.0):
                    raise ValueError("max_cpus must be between 0.1 and 128.0")
                max_cpus = round(cf, 2)

            chroot_path = validate_chroot_path(str(payload.get("chroot_path") or "")) if payload.get("chroot_path") else self._default_chroot_path

            # Validate optional embedded install script name early
            if payload.get("_install_script_name"):
                _validate_script_basename(str(payload["_install_script_name"]))

            # Validate adapter-specific rules upfront BEFORE modifying state!
            adapter_cfg = adapters[adapter]
            if adapter == "tier3_docker":
                validate_docker_adapter(adapter_cfg)
                # Ensure Snap-safe persistent dir validates
                resolve_snap_safe_data_dir(pdir, base_root=self.docker_data_root, create=False)
                for m in adapter_cfg.get("mounts") or []:
                    resolve_snap_safe_data_dir(pdir, str(m.get("subpath") or ""), base_root=self.docker_data_root, create=False)
            else:
                if not isinstance(adapter_cfg, dict):
                    raise ValueError(f"{adapter} adapter must be a JSON object")
                if svc_mode != "toolchain" and not str(adapter_cfg.get("start_cmd") or "").strip():
                    raise ValueError(f"{adapter} adapter requires a non-empty 'start_cmd'")
                if adapter_cfg.get("workdir"):
                    wdir_s = str(adapter_cfg["workdir"]).strip()
                    if "\x00" in wdir_s or "\n" in wdir_s or "\r" in wdir_s or "\\" in wdir_s or ".." in wdir_s.split("/"):
                        raise ValueError(f"Unsafe {adapter}.workdir: {wdir_s!r}")
                    if adapter == "tier2_debian" and not wdir_s.startswith("/"):
                        raise ValueError("tier2_debian.workdir must be an absolute path inside the chroot")
                for pkg_key in ("apt", "pkg", "pip"):
                    raw_pl = adapter_cfg.get(pkg_key)
                    if raw_pl is None:
                        continue
                    if not isinstance(raw_pl, list) or len(raw_pl) > 64:
                        raise ValueError(f"{adapter}.{pkg_key} package list must be an array of <= 64 entries")
                    for pkg in raw_pl:
                        if not _SAFE_PKG_RE.fullmatch(str(pkg or "").strip()):
                            raise ValueError(f"Unsafe package name in {adapter}.{pkg_key}: {pkg!r}")
            raw_sec_env = payload.get("secret_env")
            runtime_secret_env: dict[str, str] = {}
            if raw_sec_env is not None:
                if not isinstance(raw_sec_env, dict):
                    raise ValueError("secret_env must be a JSON object mapping env keys to strings")
                runtime_secret_env = validate_env_map(raw_sec_env)
            upgrade = self._validate_upgrade(payload.get("upgrade"), adapter, new_only=create_only or require_absent)
            keep = self._validate_keep(payload.get("keep"))
        except (ValueError, TypeError, OverflowError) as exc:
            return 400, {"error": str(exc)}

        move_id = payload.get("move_id") if create_only or require_absent else None
        if require_absent and not move_id:
            return 400, {"error": "A failover operation ID is required"}
        if move_id is not None and (not isinstance(move_id, str) or not re.fullmatch(r"[a-f0-9]{32}", move_id)):
            return 400, {"error": "Invalid move ID"}
        raw_sec_refs = payload.get("secret_refs")
        secret_refs: list[str] = [str(x).strip() for x in raw_sec_refs if str(x).strip()] if isinstance(raw_sec_refs, list) else []
        clean_manifest = {k: v for k, v in payload.items() if k not in ("secret_env", "upgrade", "keep")}
        clean_manifest["_deployment_id"] = move_id or (upgrade["deployment_id"] if upgrade else uuid.uuid4().hex)
        svc = ManagedService(
            name=name,
            adapter=adapter,
            manifest=clean_manifest,
            status="stopped",
            ports=ports,
            persistent_dir=pdir,
            autostart=autostart,
            ram_mb_reserved=ram_mb,
            max_cpus=max_cpus,
            thermal_pausable=thermal_pausable,
            desired_state="stopped" if create_only else "running",
            bootstrap_pending=create_only,
            chroot_path=chroot_path,
            env=merged_env,
            ingress_relay_from=relay_from if ports_need_guard(ports) else [],
            secret_refs=secret_refs,
            _runtime_secret_env=runtime_secret_env,
        )

        with self._service_op_lock(name):
            with self._lock:
                existing = self._services.get(name)
            if existing is not None and (create_only or require_absent):
                return 409, {"error": f"Service '{name}' already exists on {self.worker_state.node_id}"}
            kept_env: list[str] = []
            if upgrade:
                if existing is None or existing.manifest.get("_deployment_id", "") != upgrade["from_deployment_id"]:
                    return 409, {"error": f"The deployment of '{name}' has changed. Nothing was upgraded"}
                try:
                    kept_env = self._carry_env(existing, svc, upgrade)
                except ValueError as exc:
                    return 409, {"error": str(exc)}
            elif keep and existing is not None:  # deployed again: the Master says which values it misses
                if keep["keep_env"] is not None:
                    keep["keep_env"] = [n for n in keep["keep_env"] if n in existing.env]
                kept_env = self._carry_env(existing, svc, keep)
            if adapter == "tier3_docker" and not create_only:
                # Download first, so a running version stays up meanwhile, and stays if the download fails.
                problem = self._fetch_image(str(adapter_cfg["image"]).strip())
                if problem:
                    kept = f" The installed version of '{name}' was not changed." if existing is not None else ""
                    return 500, {"error": problem + kept}
                problem = self._storage_problem()
                if problem:
                    return 507, {"error": f"{problem}. Nothing was changed"}
            image_kept = ""
            if existing is not None and adapter == "tier3_docker":
                image_kept = self._newer_than(existing, str(adapter_cfg["image"]).strip())
                if image_kept and upgrade:
                    return 409, {"error": image_kept}
                if image_kept:
                    svc.manifest["adapters"] = {**adapters, adapter: {**adapter_cfg, "image": existing.image}}
            # Stop any prior version of this service before re-deploying
            if existing is not None:
                self._stop_service_internal(name)

            if create_only:
                try:
                    if adapter == "tier3_docker":
                        resolve_snap_safe_data_dir(pdir, base_root=self.docker_data_root, create=True)
                    else:
                        (self.state_dir / "services" / name).mkdir(parents=True, exist_ok=True)
                except (OSError, ValueError) as exc:
                    return 507, {"error": f"Could not prepare destination directory: {exc}"}

            replaced: ManagedService | None = None
            with self._lock:
                undo = self._previous.get(name)
                self._services[name] = svc
                if upgrade and existing is not None:
                    replaced = self._previous.get(name)
                    self._previous[name] = existing
                else:
                    self._previous.pop(name, None)
                self._mark_service_mutated_locked(name)
                try:
                    self._save_services_locked(strict=create_only or require_absent)
                except OSError as exc:
                    self._services.pop(name, None)
                    self._mark_service_mutated_locked(name)
                    return 507, {"error": f"Could not save destination registration: {exc}"}
                if create_only:
                    return 200, {"deployed": True, "node_id": self.worker_state.node_id, "service": svc.to_status_dict()}

            try:
                ok, err = self._start_service_internal(name, bootstrap=True)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
                ok, err = False, str(exc)[:300]
            with self._lock:
                cur_svc = self._services.get(name)
                if cur_svc is None:
                    return 409, {"error": f"Service '{name}' was removed concurrently during deploy"}
                cur_svc.manifest.pop("_install_script_content", None)
                self._mark_service_mutated_locked(name)
                rec = self._status_with_guards(cur_svc)
            if kept_env:
                rec["kept_env"] = kept_env  # names only
            if image_kept:
                rec["image_kept"] = image_kept
            if not ok:
                err = err or "service deploy failed"
                if not upgrade and not require_absent:  # those two decide themselves what runs after a failure
                    err = f"{err.rstrip('. ')}. {self._undo_failed_deploy(cur_svc, existing, undo)}"
                return 500, {"error": err, "service": rec}
            if existing is not None and existing.adapter == "tier3_docker" != adapter:
                self._docker_action(name, "rm")  # it runs without a container now
            if replaced is not None:
                with contextlib.suppress(RuntimeError):  # the phone is short of processes
                    threading.Thread(target=self._drop_image, args=(replaced.image,), name="old-image", daemon=True).start()
            return 200, {"deployed": True, "node_id": self.worker_state.node_id, "service": rec}

    def _undo_failed_deploy(self, failed: ManagedService, existing: ManagedService | None, previous: ManagedService | None) -> str:
        """Put back what ran before a deploy that failed, so that the phone and the Master agree. Returns what to tell.

        Without this, a new app stays registered here as failed, and starts by surprise once the cause is gone.
        """
        name = failed.name
        if failed.adapter == "tier3_docker":
            self._docker_action(name, "rm")
            self._stop_port_guards(name)
        else:
            self._stop_local_supervisor_thread(name)
        with self._lock:
            if existing is None:
                self._services.pop(name, None)
            else:
                self._services[name] = existing
                if previous is not None:
                    self._previous[name] = previous
            self._mark_service_mutated_locked(name)
            self._save_services_locked()
        if existing is None:
            return f"'{name}' was not installed"
        if existing.desired_state != "running":
            return f"The settings from before were put back. '{name}' is stopped, as it was"
        ok, err = self._start_service_internal(name)
        return (f"'{name}' runs again as it was before" if ok else
                f"'{name}' could not be started again as it was before either: {err}. Try: pc apps start {name}")

    @staticmethod
    def _validate_upgrade(raw: Any, adapter: str, *, new_only: bool) -> dict[str, Any]:
        if raw is None:
            return {}
        if not isinstance(raw, dict) or new_only or adapter != "tier3_docker":
            raise ValueError("upgrade replaces a running container app")
        old, new = raw.get("from_deployment_id"), raw.get("deployment_id")
        if not isinstance(old, str) or not isinstance(new, str) or not re.fullmatch(r"[a-f0-9]{32}", new):
            raise ValueError("upgrade needs from_deployment_id and a new deployment_id")
        return {"from_deployment_id": old, "deployment_id": new, **ServiceSupervisor._validate_keep(raw)}

    @staticmethod
    def _validate_keep(raw: Any) -> dict[str, Any]:
        """Names of the settings whose values are carried over from the running version. See `_carry_env`."""
        if raw is None:
            return {}
        if not isinstance(raw, dict):
            raise ValueError("keep must be a JSON object")
        keep, known = raw.get("keep_env"), raw.get("known_env") or []
        for names in (keep if keep is not None else [], known):
            if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
                raise ValueError("keep_env and known_env must be lists of names")
        return {"keep_env": keep, "known_env": known}

    @staticmethod
    def _carry_env(old: ManagedService, new: ManagedService, upgrade: dict[str, Any]) -> list[str]:
        """Copy the values the Master never stored (passwords given with `--env`) from the running version.

        `keep_env` names them. Without it (a deployment from before the Master wrote those names down) every
        password-like value that would change or vanish is kept, except the ones the Master knows itself.
        """
        from .stack_sync import is_secret_env_key

        names = upgrade["keep_env"]
        if names is None:
            skip = {*upgrade["known_env"], *new._runtime_secret_env}
            names = [k for k, v in old.env.items()
                     if k not in skip and not k.startswith("PHONECLUSTER_") and not k.upper().endswith("_PROXY")
                     and not v.startswith("secret://") and is_secret_env_key(k, v) and new.env.get(k) != v]
        missing = sorted(set(names) - set(old.env))
        if missing:
            raise ValueError(f"This phone no longer has the value of {', '.join(missing)[:200]}. Deploy the app again with --env")
        kept = {k: old.env[k] for k in names}
        new.env = {**new.env, **kept}
        new.manifest["env"] = {**(new.manifest.get("env") or {}), **kept}
        return sorted(kept)

    def _check_service(self, name: str) -> tuple[int, dict[str, Any]]:
        """How a container app is doing right now, asked from its engine. Waits for no running operation."""
        with self._lock:
            svc = self._services.get(name)
            if svc is None:
                return 404, {"error": f"Managed service '{name}' not found on {self.worker_state.node_id}"}
            if svc.adapter != "tier3_docker":
                return 400, {"error": "Only container apps can be checked"}
            deployment, manifest, ports = str(svc.manifest.get("_deployment_id") or ""), svc.manifest, list(svc.ports)
            private = {(i["proto"], i["internal"]): i["loopback_port"] for i, _proxy in self._guards.get(name) or []}
            paused = ("too hot" if svc.desired_state == "thermal_paused" else "" if svc.desired_state != "stopped"
                      else "power cut" if svc.power_hold else "stopped by hand")
            starting = self._starting.get(name) is svc
        out: dict[str, Any] = {"deployment_id": deployment, "state": "missing", "restarts": 0, "health": ""}
        if starting and not paused:
            # "Paused" makes an upgrade wait. A container that is missing now would count as a new version that failed.
            return 200, {"ok": True, "check": {**out, "state": "restarting", "paused": "the phone is still starting its apps"}}
        eng = self._container_engine()
        fmt = "{{.State.Status}}|{{.RestartCount}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}"
        try:
            if eng is None:
                raise OSError("no container engine")
            res = self._cmd_runner(eng.argv(["inspect", "--type", "container", "--format", fmt, f"pc-app-{name}"]),
                                   stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0)
        except (OSError, subprocess.SubprocessError) as exc:
            return 503, {"error": f"The container engine did not answer: {exc}"[:300]}
        parts = (res.stdout or "").strip().split("|")
        if res.returncode == 0 and len(parts) == 3:
            out.update(state=parts[0].lower(), restarts=int(parts[1]) if parts[1].isdigit() else 0,
                       health=parts[2].lower() if parts[2].lower() in ("starting", "healthy", "unhealthy") else "")
        if paused:
            out["paused"] = paused
        tcp = [p for p in ports if p["proto"] == "tcp"]
        wanted = (manifest.get("healthcheck") or {}).get("tcp") if isinstance(manifest.get("healthcheck"), dict) else None
        port = next((p for p in tcp if p["internal"] == wanted), tcp[0] if tcp else None)
        if port is not None and out["state"] == "running":
            host_net = ((manifest.get("adapters") or {}).get("tier3_docker") or {}).get("network_mode") == "host"
            public = port["internal"] if host_net else port.get("expose") or port["internal"]
            out["port"] = {"port": int(public), "answers": _answers(int(private.get(("tcp", port["internal"]), public)))}
        return 200, {"ok": True, "check": out}

    def _rollback_locked(self, svc: ManagedService, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Put back what the last upgrade replaced. The caller holds the app's operation lock."""
        name, new_id = svc.name, payload.get("deployment_id")
        if not isinstance(new_id, str) or not re.fullmatch(r"[a-f0-9]{32}", new_id):
            return 400, {"error": "rollback needs a new deployment_id"}
        with self._lock:
            previous = self._previous.get(name)
        if previous is None or previous.manifest.get("_deployment_id", "") != payload.get("to_deployment_id"):
            return 409, {"error": f"{self.worker_state.node_id} no longer has the previous version of '{name}'"}
        try:
            secret_env = validate_env_map(payload.get("env")) if payload.get("env") is not None else None
        except ValueError as exc:
            return 400, {"error": str(exc)}
        problem = self._fetch_image(previous.image)
        if problem:
            return 500, {"error": problem}
        self._stop_service_internal(name)
        with self._lock:
            previous.manifest = {**previous.manifest, "_deployment_id": new_id}
            previous.desired_state, previous.status, previous.power_hold = "running", "stopped", False
            previous.last_error, previous.restarts = "", 0
            if secret_env is not None:
                previous._runtime_secret_env = secret_env
            self._services[name] = previous
            self._previous.pop(name, None)
            self._mark_service_mutated_locked(name)
            self._save_services_locked()
        ok, err = self._start_service_internal(name, bootstrap=False)
        with self._lock:
            self._mark_service_mutated_locked(name)
            rec = self._status_with_guards(previous)
        return (200, {"ok": True, "action": "rollback", "service": rec}) if ok else (500, {"ok": False, "error": err, "service": rec})

    def service_action(self, name: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Execute `start`, `stop`, `restart`, `remove`, or `rollback` on a managed service, or `check` it."""
        try:
            clean_name = validate_app_name(name)
        except ValueError as exc:
            return 400, {"error": str(exc)}
        if not isinstance(payload, dict):
            return 400, {"error": "Action payload must be a JSON object"}
        action = str(payload.get("action") or "").strip().lower()
        if action == "check":
            return self._check_service(clean_name)
        if action not in {"start", "stop", "restart", "recreate", "remove", "power_resume", "rollback"}:
            return 400, {"error": "action must be 'start', 'stop', 'restart', 'recreate', or 'remove'"}
        for_power = action == "stop" and payload.get("reason") == "power"
        purge_data = bool(payload.get("purge_data", False))

        with self._service_op_lock(clean_name):
            with self._lock:
                svc = self._services.get(clean_name)
            if svc is None:
                return 404, {"error": f"Managed service '{clean_name}' not found on {self.worker_state.node_id}"}
            expected = payload.get("if_deployment_id")
            if expected is not None and expected != svc.manifest.get("_deployment_id", ""):
                return 409, {"error": f"The deployment of '{clean_name}' has changed. Check the current instance"}
            if action == "rollback":
                return self._rollback_locked(svc, payload)

            if action == "power_resume":
                with self._lock:
                    if not svc.power_hold:  # started, stopped or already resumed by someone else meanwhile
                        return 200, {"ok": True, "action": action, "changed": False, "service": self._status_with_guards(svc)}
                action = "start"

            if for_power and svc.desired_state == "stopped":
                # Someone stopped this app before the power cut: it must stay stopped afterwards too.
                with self._lock:
                    return 200, {"ok": True, "action": action, "changed": False, "service": self._status_with_guards(svc)}

            if action == "stop":
                if not self._stop_service_internal(clean_name):
                    return 503, {"error": f"Could not confirm stop of {clean_name}. Check the worker and retry"}
                with self._lock:
                    svc.desired_state = "stopped"
                    svc.status = "stopped"
                    svc.power_hold = for_power
                    self._mark_service_mutated_locked(clean_name)
                    self._save_services_locked()
                    return 200, {"ok": True, "action": action, "service": self._status_with_guards(svc)}

            if svc.bootstrap_pending and action in {"start", "restart"}:
                ok, err = self._start_service_internal(clean_name, bootstrap=True)
                if not ok:
                    with self._lock:
                        return 500, {"ok": False, "error": err, "service": self._status_with_guards(svc)}
                with self._lock:
                    svc.bootstrap_pending = False
                    svc.desired_state = "stopped" if svc.status == "stopped" else "running"
                    try:
                        self._save_services_locked(strict=True)
                    except OSError as exc:
                        svc.bootstrap_pending = True
                        svc.desired_state = "stopped"
                        return 507, {"error": f"Could not checkpoint first start: {exc}. Retry start on this worker"}
                    svc.manifest.pop("_install_script_content", None)
                    self._mark_service_mutated_locked(clean_name)
                    # With the guard state, so the Master can confirm allow_from on a moved app.
                    return 200, {"ok": True, "action": action, "service": self._status_with_guards(svc)}

            if action in {"start", "restart", "recreate"} and svc.adapter == "tier3_docker":
                problem = self._storage_problem()
                if problem:
                    with self._lock:
                        return 507, {"ok": False, "error": problem, "service": self._status_with_guards(svc)}

            if action == "start":
                if svc.adapter == "tier3_docker" and svc.status == "running":
                    self._stop_container(svc)  # it is replaced by a new one: let it save first
                with self._lock:
                    svc.desired_state = "running"
                    svc.power_hold = False
                    svc.last_error = ""
                    self._mark_service_mutated_locked(clean_name)
                    self._save_services_locked()
                ok, err = self._start_service_internal(clean_name, bootstrap=False)
                with self._lock:
                    self._mark_service_mutated_locked(clean_name)
                    rec = self._status_with_guards(svc)
                return (200, {"ok": True, "action": action, "service": rec}) if ok else (500, {"ok": False, "error": err, "service": rec})

            if action in {"restart", "recreate"}:
                recreate_secret_env: dict[str, str] | None = None
                if action == "recreate" and payload.get("env") is not None:
                    raw_re_env = payload.get("env")
                    if not isinstance(raw_re_env, dict):
                        return 400, {"error": "recreate 'env' must be a JSON object"}
                    try:
                        recreate_secret_env = validate_env_map(raw_re_env)
                    except ValueError as exc:
                        return 400, {"error": str(exc)}
                self._stop_service_internal(clean_name)
                with self._lock:
                    if recreate_secret_env is not None:
                        svc._runtime_secret_env = dict(recreate_secret_env)
                    svc.desired_state = "running"
                    svc.power_hold = False
                    svc.last_error = ""
                    self._mark_service_mutated_locked(clean_name)
                    self._save_services_locked()
                ok, err = self._start_service_internal(clean_name, bootstrap=False)
                with self._lock:
                    self._mark_service_mutated_locked(clean_name)
                    rec = self._status_with_guards(svc)
                return (200, {"ok": True, "action": action, "service": rec}) if ok else (500, {"ok": False, "error": err, "service": rec})

            # action == "remove"
            with self._lock:
                previous = svc.desired_state
                svc.desired_state = "stopped"
                try:
                    self._save_services_locked(strict=True)
                except OSError as exc:
                    svc.desired_state = previous
                    return 507, {"error": f"Could not save removal intent for {clean_name}: {exc}"}
            if svc.adapter == "tier3_docker":
                staged_id = svc.manifest.get("_deployment_id") if svc.bootstrap_pending else None
                if svc.status == "running" and not payload.get("purge_data"):
                    self._stop_container(svc)  # its data stays, so let it save: removing kills it at once
                if not self._docker_action(clean_name, "rm", deployment_id=staged_id):
                    return 503, {"error": f"Docker could not confirm removal of pc-app-{clean_name}. Check Docker and retry"}
                # The container is gone, so close its allow_from guard (the public port) as well.
                self._stop_port_guards(clean_name)
            else:
                self._stop_service_internal(clean_name)
                try:
                    from .secrets_store import cleanup_tier2_ephemeral_secret_env

                    cleanup_tier2_ephemeral_secret_env(clean_name)
                except (OSError, RuntimeError, ValueError):
                    pass
            data_purged = False
            service_home = self.state_dir / "services" / clean_name
            marker_p = service_home / ".installed"
            try:
                if not svc.bootstrap_pending and marker_p.exists():
                    marker_p.unlink()
            except OSError:
                pass
            if purge_data:
                self._drop_app_logs(lambda app, _age: app == clean_name)
                try:
                    if service_home.exists():
                        shutil.rmtree(service_home)
                        data_purged = True
                    if svc.adapter == "tier3_docker" and svc.persistent_dir:
                        target_dir = resolve_snap_safe_data_dir(svc.persistent_dir, base_root=self.docker_data_root, create=False)
                        if target_dir.exists():
                            shutil.rmtree(target_dir)
                            data_purged = True
                except (OSError, ValueError) as exc:
                    return 500, {"error": f"Data cleanup incomplete for {clean_name}. Check the worker and retry: {exc}"}
            with self._lock:
                self._services.pop(clean_name, None)
                self._previous.pop(clean_name, None)
                self._mark_service_mutated_locked(clean_name)
                try:
                    self._save_services_locked(strict=True)
                except OSError as exc:
                    svc.status = "stopped"
                    self._services[clean_name] = svc
                    self._mark_service_mutated_locked(clean_name)
                    return 507, {"error": f"Could not clear the registration for {clean_name}. Check storage and retry: {exc}"}
            return 200, {"ok": True, "action": "remove", "name": clean_name, "data_purged": data_purged}

    def _drop_app_logs(self, unwanted: Callable[[str, float], bool]) -> int:
        """Delete the logs (up to 20 MB per app) for which `unwanted(app, seconds since the last line)` holds."""
        freed = 0
        try:
            if self.logs_dir.is_symlink():
                return 0
            for path in list(self.logs_dir.iterdir()):
                m = _APP_LOG_RE.fullmatch(path.name)
                st = path.lstat()
                if m and stat.S_ISREG(st.st_mode) and unwanted(m["app"], time.time() - st.st_mtime):
                    path.unlink(missing_ok=True)
                    freed += st.st_size
        except OSError:  # no log yet, or one that is being rotated right now
            pass
        return freed

    def drop_logs_of_removed_apps(self) -> int:
        with self._lock:
            here = {*self._services, "apt-hook"}  # the second one belongs to scripts/install_apt_hook.sh
        return self._drop_app_logs(lambda app, age: app not in here and age > REMOVED_APP_LOG_KEEP_SEC)

    def hydrate_service_secrets(
        self,
        name: str,
        secret_env: dict[str, Any],
        *,
        recreate: bool = True,
    ) -> tuple[int, dict[str, Any]]:
        """Inject transient resolved `secret://` values into a service without persisting plaintext to disk."""
        try:
            clean_name = validate_app_name(name)
            clean_env = validate_env_map(secret_env)
        except ValueError as exc:
            return 400, {"error": str(exc)}
        with self._service_op_lock(clean_name):
            with self._lock:
                svc = self._services.get(clean_name)
                if svc is None:
                    return 404, {"error": f"Managed service '{clean_name}' not found on {self.worker_state.node_id}"}
                svc._runtime_secret_env = dict(clean_env)
                adapter = svc.adapter
                # Paused by heat or a power cut, or stopped, since the Master looked: it gets them at its next start.
                recreate = recreate and svc.desired_state == "running"
            if adapter != "tier3_docker" and clean_env:
                try:
                    from .secrets_store import write_tier2_ephemeral_secret_env

                    write_tier2_ephemeral_secret_env(clean_name, clean_env)
                except (OSError, RuntimeError, ValueError):
                    pass
            if recreate:
                self._stop_service_internal(clean_name)
                ok, err = self._start_service_internal(clean_name, bootstrap=False)
                with self._lock:
                    self._mark_service_mutated_locked(clean_name)
                    rec = self._status_with_guards(svc)
                if not ok:
                    return 500, {"ok": False, "error": err, "service": rec}
                return 200, {"ok": True, "hydrated": True, "recreated": True, "service": rec}
            with self._lock:
                self._mark_service_mutated_locked(clean_name)
                rec = self._status_with_guards(svc)
            return 200, {"ok": True, "hydrated": True, "recreated": False, "service": rec}

    def get_service_logs(self, name: str, tail: int = 200) -> tuple[int, dict[str, Any]]:
        """Return recent log lines for `name` (hard-capped at 1000 lines / 256 KiB)."""
        try:
            clean_name = validate_app_name(name)
        except ValueError as exc:
            return 400, {"error": str(exc)}
        n_lines = max(1, min(MAX_LOG_TAIL_LINES, int(tail)))
        with self._lock:
            svc = self._services.get(clean_name)
        if svc is None:
            return 404, {"error": f"Managed service '{clean_name}' not found"}

        if svc.adapter == "tier3_docker" and self._container_engine() is None:
            return 200, {"name": clean_name, "logs": "", "warning": "no container engine found (Docker or Podman)"}
        try:
            _mark, text = self._read_service_logs(svc, n_lines)
        except (OSError, subprocess.SubprocessError) as exc:
            return 500, {"error": f"docker logs failed: {exc}"}
        return 200, {"name": clean_name, "adapter": svc.adapter, "logs": text}

    def get_many_service_logs(self, payload: Any) -> tuple[int, dict[str, Any]]:
        """The logs of several apps in one answer, for a viewer who follows them all.

        `apps` lists `{name, tail, mark}`. An app whose log did not change since the answer that carried `mark`
        is only reported as `same`. Apps that no longer fit into this answer or its time are named in `later`.
        """
        rows = payload.get("apps") if isinstance(payload, dict) else None
        if not isinstance(rows, list) or len(rows) > MAX_LOG_APPS_PER_REQUEST:
            return 400, {"error": f"'apps' must be a list of at most {MAX_LOG_APPS_PER_REQUEST} apps"}
        apps: dict[str, dict[str, Any]] = {}
        later: list[str] = []
        left = MAX_LOG_REPLY_BYTES
        deadline = time.monotonic() + LOG_REPLY_SEC
        for row in rows:
            try:
                name = validate_app_name(str(row["name"]))
                tail = max(1, min(MAX_LOG_TAIL_LINES, int(row.get("tail") or 200)))
                known = str(row.get("mark") or "")
            except (AttributeError, KeyError, TypeError, ValueError, OverflowError):
                return 400, {"error": "Each app needs a valid name and tail"}
            if apps and time.monotonic() >= deadline:
                later.append(name)
                continue
            with self._lock:
                svc = self._services.get(name)
            if svc is None:
                apps[name] = {"error": f"Managed service '{name}' not found"}
                continue
            try:
                mark, text = self._read_service_logs(svc, tail, known)
            except (OSError, subprocess.SubprocessError) as exc:
                apps[name] = {"error": f"logs failed: {exc}"[:300]}
                continue
            entry: dict[str, Any] = {"mark": mark, "adapter": svc.adapter, "pid_or_id": svc.pid_or_id,
                                     "deployment_id": svc.manifest.get("_deployment_id", "")}
            if text is None:
                entry["same"] = True
            else:
                size = len(json.dumps(text))
                if size > left and apps:
                    later.append(name)
                    continue
                while size > MAX_LOG_REPLY_BYTES:  # control characters grow sixfold in JSON
                    text = text[len(text) // 2:]
                    size = len(json.dumps(text))
                left -= size
                entry["logs"] = text
            apps[name] = entry
        return 200, {"node_id": self.worker_state.node_id, "apps": apps, "later": later}

    def _read_service_logs(self, svc: ManagedService, n_lines: int, known: str = "") -> tuple[str, str | None]:
        """`(mark, last lines)` of an app's log; None instead of the lines when `known` is still its mark."""

        def file_mark(path: Path) -> str:
            st = path.stat()
            return f"{st.st_ino:x}-{st.st_size:x}-{st.st_mtime_ns:x}-{n_lines}"

        if svc.adapter != "tier3_docker":
            path = self.logs_dir / f"{svc.name}.log"
            try:
                mark = file_mark(path)
            except OSError:
                mark = ""
            return mark, None if mark and mark == known else read_tail_bounded(path, tail=n_lines)

        eng = self._container_engine()
        if eng is None:
            return "", ""
        log_file = self._podman_log_file(eng, svc.name)
        if log_file is not None:
            from .container_engine import read_podman_log

            try:
                mark = file_mark(log_file)
                return mark, None if mark == known else read_podman_log(log_file, n_lines, MAX_LOG_TAIL_BYTES).strip()
            except (OSError, ValueError):
                with self._lock:
                    self._log_files.pop(svc.name, None)
        text = self._container_logs(eng, f"pc-app-{svc.name}", n_lines)
        seen = [svc.manifest.get("_deployment_id", ""), svc.pid_or_id[:12], n_lines, text]
        mark = hashlib.sha256(json.dumps(seen).encode("utf-8")).hexdigest()[:32]
        return mark, None if mark == known else text

    def _podman_log_file(self, eng: Any, name: str) -> Path | None:
        """Where Podman writes this container's log, if this worker may read it there.

        A follower asks every 1.5 s for every app: too often to start `podman logs` each time.
        """
        if eng.kind == "docker":
            return None
        with self._lock:
            generation = self._service_generations.get(name, 0)
            cached = self._log_files.get(name)
        if cached is not None and cached[0] == generation:
            return cached[1]
        try:
            res = self._cmd_runner(
                eng.argv(["inspect", "--type", "container", "--format",
                          "{{.HostConfig.LogConfig.Type}}|{{.HostConfig.LogConfig.Path}}", f"pc-app-{name}"]),
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10.0,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        kind, _, raw = (res.stdout or "").strip().partition("|")
        if res.returncode != 0:
            return None
        path: Path | None = None
        if kind in {"json-file", "k8s-file"} and raw.startswith("/"):
            path = Path(eng.chroot_path or "/") / raw.lstrip("/")
            if not os.access(path, os.R_OK):
                path = None
        with self._lock:
            self._log_files[name] = (generation, path)
        return path

    def _engine_socket(self, eng: Any) -> str:
        """The engine's socket when it can be asked directly instead of by starting its CLI, else ""."""
        return str(getattr(eng, "socket_path", "") or "") if self._cmd_runner is subprocess.run else ""

    def _container_logs(self, eng: Any, cname: str, n_lines: int) -> str:
        """The last lines a container wrote, stdout and stderr in the order they were written.

        That order matters to a viewer who follows the log: with all of stderr behind all of stdout, every new
        line lands in the middle, and the Master would take the whole tail for new.
        """
        sock = self._engine_socket(eng)
        if sock:
            from .container_engine import logs_over_socket

            try:
                return logs_over_socket(sock, cname, n_lines, 10.0, MAX_LOG_TAIL_BYTES).strip()
            except socket.timeout:
                raise  # the engine hangs: its CLI would too
            except (OSError, ValueError):
                pass
        res = self._cmd_runner(
            eng.argv(["logs", "--tail", str(n_lines), cname]),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=10.0,
        )
        combined = (res.stdout or "").strip()
        raw_b = combined.encode("utf-8", errors="replace")
        if len(raw_b) > MAX_LOG_TAIL_BYTES:
            combined = raw_b[-MAX_LOG_TAIL_BYTES:].decode("utf-8", errors="ignore")
        return combined

    def audit_containers(self) -> dict[str, Any]:
        """Audit running Tier 3 Docker containers for `no-new-privileges`, memory cap, and PIDs limit."""
        findings: list[dict[str, Any]] = []
        eng = self._container_engine()
        live_inspected: set[str] = set()
        with self._lock:
            svcs_copy = list(self._services.values())
        managed_container_names = {
            f"pc-app-{svc.name}" for svc in svcs_copy if svc.adapter == "tier3_docker"
        }

        if eng is not None:
            try:
                ps_res = self._cmd_runner(
                    eng.argv(["ps", "--format", "{{.Names}}"]),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=8.0,
                )
                cnames = [ln.strip() for ln in (ps_res.stdout or "").splitlines() if ln.strip()]
            except (OSError, subprocess.SubprocessError):
                cnames = []
            for cname, inspected in self._inspect_each(eng, cnames[:64]):
                try:
                    hc = inspected.get("HostConfig") or {}
                    cfg_obj = inspected.get("Config") or {}
                    labels = cfg_obj.get("Labels") if isinstance(cfg_obj.get("Labels"), dict) else {}
                    managed_by_pc = bool(
                        str(labels.get("phonecluster.managed") or "").strip().lower() == "true"
                        or bool(labels.get("org.phonecluster.deployment"))
                        or cname.startswith("pc-app-")
                        or cname in managed_container_names
                    )
                    sec_opts = [str(s).lower() for s in (hc.get("SecurityOpt") or [])]
                    has_nnp = any("no-new-privileges" in s and not s.endswith("false") for s in sec_opts)
                    mem_lim = int(hc.get("Memory") or 0)
                    pids_lim = int(hc.get("PidsLimit") or 0)
                    cap_drop = list(hc.get("CapDrop") or [])
                    cap_add = list(hc.get("CapAdd") or [])
                    read_only = bool(hc.get("ReadonlyRootfs", False))
                    issues: list[str] = []
                    if bool(hc.get("Privileged")):
                        issues.append("running privileged")
                    for ca in cap_add:
                        ca_up = str(ca or "").strip().upper()
                        ca_norm = ca_up[4:] if ca_up.startswith("CAP_") else ca_up
                        if ca_norm not in _ALLOWED_DOCKER_CAP_ADD:
                            issues.append(f"dangerous cap_add: {ca}")
                    if not has_nnp:
                        issues.append("missing no-new-privileges")
                    if mem_lim <= 0:
                        issues.append("missing memory limit")
                    if pids_lim <= 0:
                        issues.append("missing pids_limit")
                    live_inspected.add(cname)
                    findings.append(
                        {
                            "name": cname,
                            "container": cname,
                            "status": str((inspected.get("State") or {}).get("Status") or "running"),
                            "source": "docker_live",
                            "managed_by_phonecluster": managed_by_pc,
                            "no_new_privileges": has_nnp,
                            "memory_bytes": mem_lim,
                            "pids_limit": pids_lim,
                            "cap_drop": cap_drop,
                            "cap_add": cap_add,
                            "read_only": read_only,
                            "issues": issues,
                            "hardened": len(issues) == 0,
                        }
                    )
                except (OSError, subprocess.SubprocessError, ValueError):
                    continue

        # Also audit managed `tier3_docker` services recorded in supervisor state if not live-inspected
        for svc in svcs_copy:
            if svc.adapter != "tier3_docker":
                continue
            cname = f"pc-app-{svc.name}"
            if cname in live_inspected:
                continue
            ad = (svc.manifest.get("adapters") or {}).get("tier3_docker") or {}
            has_nnp = bool(ad.get("no_new_privileges", True))
            mem_mb = int(svc.ram_mb_reserved or 0)
            pids_lim = int(ad.get("pids_limit") or 0)
            issues = []
            if not has_nnp:
                issues.append("missing no-new-privileges")
            if mem_mb <= 0:
                issues.append("missing memory limit")
            if pids_lim <= 0:
                issues.append("missing pids_limit")
            findings.append(
                {
                    "name": cname,
                    "container": cname,
                    "status": svc.status,
                    "service": svc.name,
                    "source": "manifest",
                    "managed_by_phonecluster": True,
                    "no_new_privileges": has_nnp,
                    "memory_bytes": mem_mb * 1024 * 1024,
                    "pids_limit": pids_lim,
                    "cap_drop": list(ad.get("cap_drop") or []),
                    "read_only": bool(ad.get("read_only", False)),
                    "issues": issues,
                    "hardened": len(issues) == 0,
                }
            )

        flagged = [f for f in findings if f["issues"]]
        managed_flagged = [f for f in flagged if f.get("managed_by_phonecluster", True)]
        external = [f for f in findings if not f.get("managed_by_phonecluster", True)]
        return {
            "node_id": self.worker_state.node_id,
            "containers_checked": len(findings),
            "flagged_count": len(flagged),
            "managed_flagged_count": len(managed_flagged),
            "external_count": len(external),
            "external_containers": [f["name"] for f in external],
            "containers": findings,
        }

    def _inspect_each(self, eng: Any, cnames: list[str]) -> Iterator[tuple[str, dict[str, Any]]]:
        """`(name, details)` per container, from one engine call. What that call did not tell is asked one by one."""

        def ask(names: list[str]) -> list[Any]:
            try:
                res = self._cmd_runner(eng.argv(["inspect", *names]), stdin=subprocess.DEVNULL, capture_output=True,
                                       text=True, timeout=8.0)
                rows = json.loads(res.stdout or "[]")
            except subprocess.TimeoutExpired:
                hangs.append(True)
                return []
            except (OSError, subprocess.SubprocessError, ValueError):
                return []
            return rows if isinstance(rows, list) and (res.returncode == 0 or len(names) > 1) else []

        hangs: list[bool] = []  # an engine that hangs once would hang for every other container too
        found: dict[str, dict[str, Any]] = {}
        if len(cnames) > 1:
            for row in ask(cnames):
                if isinstance(row, dict) and row.get("Name"):
                    found[str(row["Name"]).lstrip("/")] = row
        for cname in cnames:
            row = found.get(cname) or (None if hangs else next(iter(ask([cname])), None))
            if isinstance(row, dict) and row:
                yield cname, row

    # ------------------------------------------------------------------
    # Internal Adapter Implementations
    # ------------------------------------------------------------------
    def _container_engine(self) -> Any:
        """Docker, Podman on PATH, or Podman inside the Tier 2 chroot once its test container passed; else None."""
        from .container_engine import resolve_container_engine

        return resolve_container_engine(chroot_path=self._default_chroot_path, data_root=self.docker_data_root,
                                        find=find_executable)

    def _ask_engine(self, eng: Any, method: str, path: str, timeout_sec: float) -> int | None:
        """HTTP status of one request to the engine's socket; None when its CLI has to do it instead.

        Raises socket.timeout when the engine hangs.
        """
        sock = self._engine_socket(eng)
        if not sock:
            return None
        from .container_engine import request_over_socket

        try:
            return request_over_socket(sock, method, path, timeout_sec)
        except socket.timeout:
            raise
        except (OSError, ValueError):
            return None

    def _image_present(self, eng: Any, image: str) -> bool:
        try:
            status = self._ask_engine(eng, "GET", f"/images/{image}/json", 20.0)
            if status in (200, 404):
                return status == 200
            res = self._cmd_runner(eng.argv(["image", "inspect", "--format", "{{.Id}}", image]),
                                   stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20.0)
        except (OSError, subprocess.SubprocessError):
            return True  # cannot tell: let `docker run` find out, as it always did
        return res.returncode == 0

    def _pull(self, eng: Any, image: str) -> "_ImagePull":
        """Start downloading `image`, or join the download that is already running."""
        with self._lock:
            pull = self._pulls.get(image)
            if pull is not None:
                return pull
            pull = self._pulls[image] = _ImagePull()

        def run() -> None:
            try:
                res = self._cmd_runner(eng.argv(["pull", "-q", image]), stdin=subprocess.DEVNULL,
                                       capture_output=True, text=True, errors="replace", timeout=IMAGE_PULL_TIMEOUT_SEC)
                if res.returncode != 0:
                    pull.error = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()[-300:]
            except (OSError, subprocess.SubprocessError) as exc:
                pull.error = str(exc)[:300]
            finally:
                with self._lock:
                    self._pulls.pop(image, None)
                    self._pull_errors.pop(image, None)
                    if pull.error:
                        self._pull_errors[image] = (time.monotonic(), pull.error)
                        while len(self._pull_errors) > 32:
                            self._pull_errors.pop(next(iter(self._pull_errors)))
                pull.done.set()

        try:
            threading.Thread(target=run, name="image-pull", daemon=True).start()
        except RuntimeError as exc:  # the phone is short of processes: the next request may try again
            with self._lock:
                self._pulls.pop(image, None)
            pull.error = str(exc)
            pull.done.set()
        return pull

    def _drop_image(self, image: str) -> None:
        """Delete the image from before the last version, which nothing can go back to any more.

        Otherwise each upgrade would cost the phone hundreds of megabytes for good. Without `--force` the engine
        refuses while any container uses the image, also one that is not from PhoneCluster.
        """
        with self._lock:
            wanted = {s.image for s in (*self._services.values(), *self._previous.values())}
            if not image or image in wanted or image in self._pulls or image in self._prefetch_queue:
                return
        eng = self._container_engine()
        if eng is None:
            return
        try:
            res = self._cmd_runner(eng.argv(["image", "rm", image]), stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, errors="replace", timeout=300.0)
        except (OSError, subprocess.SubprocessError) as exc:
            LOG.info("Could not delete the old image %s: %s", image, exc)
            return
        if res.returncode == 0:
            LOG.info("Deleted the image %s. Two newer versions of its app are on this phone", image)
        else:
            LOG.info("The old image %s stays: %s", image, (res.stderr or "").strip()[-200:])

    def _fetch_image(self, image: str) -> str:
        """Have `image` on this phone before a deploy goes on. Returns what went wrong ('' = it is here)."""
        eng = self._container_engine()
        if eng is None or self._image_present(eng, image):
            return ""  # without an engine the start below explains what is missing
        pull = self._pull(eng, image)
        if not pull.done.wait(IMAGE_WAIT_SEC):
            return f"{image} is still downloading and goes on in the background. Deploy again in a few minutes."
        return f"Could not download {image}: {explain(pull.error).rstrip('.')}." if pull.error else ""

    def _newer_than(self, old: ManagedService, image: str) -> str:
        """Why `old`, deployed from a moving tag (`latest`, `16`), must not be replaced by `image` ('' = it may be).

        `latest` can be newer than the version the catalog names, and an app's older version often cannot read
        files that the newer one already converted. Both images are on this phone, so ask them: the version they
        carry counts, and the day they were built when that says nothing.
        """
        from .pin_updates import parse_image_reference, parse_version

        cfg = (old.manifest.get("adapters") or {}).get("tier3_docker") if old.adapter == "tier3_docker" else None
        eng = self._container_engine()
        if eng is None or not isinstance(cfg, dict) or not (cfg.get("mounts") or cfg.get("volumes")):
            return ""
        try:
            ran, wanted = parse_image_reference(old.image), parse_image_reference(image)
            known, target = parse_version(ran.tag), parse_version(wanted.tag)
            # `16` moves too, within its line: it can be newer than 16.4
            line = known is not None and target is not None and known.precision < target.precision and (
                target.nums[:known.precision] == known.nums)
            if ran.digest or target is None or not (known is None or line):
                return ""
            res = self._cmd_runner(eng.argv(["image", "inspect", old.image, image]), stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=20.0)
            infos = json.loads(res.stdout or "[]") if res.returncode == 0 else []
        except (OSError, ValueError, subprocess.SubprocessError):
            return ""
        if not isinstance(infos, list) or len(infos) != 2 or not all(isinstance(i, dict) for i in infos):
            return ""
        versions, built = [], []
        for info in infos:
            labels = (info.get("Config") or {}).get("Labels") or {}
            versions.append(parse_version(str(labels.get("org.opencontainers.image.version") or "")))
            built.append(_engine_time(json.dumps(info.get("Created"))) or 0.0)
        have, new = versions
        shorter = min(new.precision, target.precision) if new else 0
        # Some images only pass on the label of the system they are built on, so it must fit the image's own tag.
        if have and new and new.nums[:shorter] == target.nums[:shorter] and not have.prerelease and have.family == new.family:
            shorter = min(have.precision, new.precision)
            newer = have.nums[:shorter] > new.nums[:shorter]
            label = have.tag
        else:
            newer = min(built) > 978307200 and built[0] > built[1]  # some images carry a made-up date, such as 1980
            label = f"'{ran.tag or 'latest'}' of {time.strftime('%Y-%m-%d', time.gmtime(built[0]))}"
        if not newer:
            return ""
        return (f"'{old.name}' runs a newer version ({label}) than {wanted.tag} from this PhoneCluster, and an older version "
                "often cannot read newer data. It stays on its version until an update of PhoneCluster brings a newer one")

    def prefetch_images(self, payload: Any) -> tuple[int, dict[str, Any]]:
        """Download images that a template needs next, one after another, in the background.

        With `wait_sec` the reply also says how each download is doing, after waiting that long at most.
        """
        images = payload.get("images") if isinstance(payload, dict) else None
        if not isinstance(images, list) or len(images) > 32:
            return 400, {"error": "'images' must be a list of at most 32 image names"}
        for image in images:
            if not isinstance(image, str) or not _SAFE_DOCKER_IMAGE_RE.fullmatch(image):
                return 400, {"error": f"Invalid image name: {str(image)[:80]!r}"}
        wait_sec = payload.get("wait_sec")
        if wait_sec is not None and (isinstance(wait_sec, bool) or not isinstance(wait_sec, (int, float)) or not 0 <= wait_sec <= 60):
            return 400, {"error": "wait_sec must be between 0 and 60"}
        if self._container_engine() is None or getattr(self.worker_state, "on_battery", False) is True:
            if wait_sec is not None:
                why = "this phone runs on battery" if self._container_engine() is not None else "this phone has no container engine"
                return 200, {"ok": True, "queued": 0, "images": {i: {"state": "error", "error": why} for i in images}}
            return 200, {"ok": True, "queued": 0}
        if wait_sec is not None:
            return 200, {"ok": True, "queued": 0, "images": self._await_images(list(dict.fromkeys(images)), float(wait_sec))}
        with self._lock:
            fresh = [i for i in dict.fromkeys(images) if i not in self._prefetch_queue and i not in self._pulls]
            self._prefetch_queue.extend(fresh)
            if fresh and self._prefetch_thread is None:
                thread = threading.Thread(target=self._prefetch_loop, name="image-prefetch", daemon=True)
                try:
                    thread.start()
                    self._prefetch_thread = thread
                except RuntimeError as exc:  # short of processes: each deploy downloads its image itself
                    LOG.warning("Cannot download images ahead of time: %s", exc)
                    self._prefetch_queue.clear()
        return 200, {"ok": True, "queued": len(fresh)}

    def _await_images(self, images: list[str], wait_sec: float) -> dict[str, dict[str, str]]:
        eng, deadline = self._container_engine(), time.monotonic() + wait_sec
        out: dict[str, dict[str, str]] = {}
        for image in images:
            if self._image_present(eng, image):
                out[image] = {"state": "present"}
                continue
            with self._lock:  # a download that failed since the last question: say so once instead of starting over
                failed = self._pull_errors.pop(image, None)
            if failed is not None and time.monotonic() - failed[0] < PULL_ERROR_KEEP_SEC:
                out[image] = {"state": "error", "error": failed[1]}
                continue
            pull = self._pull(eng, image)
            if not pull.done.wait(max(0.0, deadline - time.monotonic())):
                out[image] = {"state": "downloading"}
            elif pull.error:
                with self._lock:
                    self._pull_errors.pop(image, None)
                out[image] = {"state": "error", "error": pull.error}
            else:
                out[image] = {"state": "present"}
        return out

    def _prefetch_loop(self) -> None:
        while True:
            with self._lock:
                if not self._prefetch_queue or self._monitor_stop.is_set():
                    self._prefetch_queue.clear()
                    self._prefetch_thread = None
                    return
                image = self._prefetch_queue.pop(0)
            eng = self._container_engine()
            if eng is not None and not self._image_present(eng, image):
                pull = self._pull(eng, image)
                pull.done.wait()
                if pull.error:
                    LOG.info("Downloading %s ahead of time failed; its deploy will try again: %s", image, pull.error)

    def _choose_default_adapter(self, adapters: dict[str, Any]) -> str:
        os_env = detect_os_environment()
        if (is_ubuntu_touch_os(os_env) or find_executable("docker")) and "tier3_docker" in adapters:
            return "tier3_docker"
        if os_env == "termux" and "tier1_termux" in adapters:
            return "tier1_termux"
        if "tier2_debian" in adapters:
            return "tier2_debian"
        for k in ("tier3_docker", "tier2_debian", "tier1_termux"):
            if k in adapters:
                return k
        return ""

    def _start_service_internal(self, name: str, *, bootstrap: bool = False) -> tuple[bool, str]:
        ok, err = False, "the start was interrupted"
        try:
            ok, err = self._start_with_adapter(name, bootstrap=bootstrap)
            return ok, err
        except Exception as exc:
            err = str(exc)[:300]
            raise
        finally:
            with self._lock:  # whoever started it, it waits no longer
                svc = self._starting.pop(name, None)
                if svc is not None and not ok and svc.status == "restarting":
                    svc.status, svc.last_error = "failed", err

    def _start_with_adapter(self, name: str, *, bootstrap: bool) -> tuple[bool, str]:
        with self._lock:
            svc = self._services.get(name)
            if svc is None:
                return False, "service not found"
            adapter = svc.adapter
            # Never start a record whose allowlist this adapter would silently ignore (e.g. an
            # edited services.json); deploy_service already refuses these.
            refusal = (
                allow_from_unsupported_reason(adapter, (svc.manifest.get("adapters") or {}).get(adapter))
                if ports_need_guard(svc.ports)
                else ""
            )
            if refusal:
                svc.status = "failed"
                svc.last_error = refusal
                return False, refusal
        if adapter == "tier3_docker":
            return self._start_docker_service(name)
        return self._start_supervised_process_service(name, bootstrap=bootstrap)

    def _stop_service_internal(self, name: str) -> bool:
        with self._lock:
            svc = self._services.get(name)
            if svc is None:
                return True
            adapter = svc.adapter
        stopped = True
        if adapter == "tier3_docker":
            stopped = self._stop_container(svc)
            # Close the public port even if the container did not stop: it then stays loopback-only.
            self._stop_port_guards(name)
        else:
            self._stop_local_supervisor_thread(name)
        if stopped:
            with self._lock:
                self._starting.pop(name, None)
        return stopped

    def _stop_container(self, svc: ManagedService) -> bool:
        staged_id = svc.manifest.get("_deployment_id") if svc.bootstrap_pending else None
        if self._docker_action(svc.name, "stop", deployment_id=staged_id):
            return True
        with self._lock:
            waiting = self._starting.get(svc.name) is svc or svc.status == "failed"
        # An app that still waits for its start, or could not start, may have no container to stop. Removing also succeeds without one.
        return waiting and self._docker_action(svc.name, "rm")

    # ------------------------------------------------------------------
    # allow_from guards (Tier 3 Docker)
    # ------------------------------------------------------------------
    # Where Docker keeps daemon.json (Docker Engine, then Snap Docker on Ubuntu Touch) and the IPv4
    # forwarding switch. Class attributes so tests can point them at fixtures.
    DOCKER_DAEMON_JSON_PATHS: tuple[str, ...] = (
        "/etc/docker/daemon.json",
        "/var/snap/docker/current/config/daemon.json",
    )
    IP_FORWARD_PATH = "/proc/sys/net/ipv4/ip_forward"

    def _guard_node_label(self) -> str:
        try:
            return validate_node_id(str(self.worker_state.node_id or ""))
        except ValueError:
            return "local"

    def _docker_guard_caveats(self, eng: Any) -> list[str]:
        """Docker setups in which neighbours can reach a guarded container without the guard.

        The guard owns the published port, but the container also has a bridge address. Docker
        Engine 28.0 added iptables rules that keep LAN hosts away from 127.0.0.1-published ports and
        container addresses; older releases, and any release with `"iptables": false` while the
        phone forwards IP packets, do not. Best effort: only what can be detected is reported.
        """
        caveats: list[str] = []
        try:
            if eng.kind != "docker":
                return [f"{eng.label}: the allow_from guard owns the published port; check that the phone does not "
                        "forward packets to the container network (sysctl net.ipv4.ip_forward=0)."]
            res = self._cmd_runner(
                eng.argv(["version", "--format", "{{.Server.Version}}"]),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10.0,
            )
            match = re.match(r"\s*(\d+)\.(\d+)", str(res.stdout or "")) if res.returncode == 0 else None
        except (OSError, subprocess.SubprocessError, ValueError):
            match = None
        if match and int(match.group(1)) < 28:
            caveats.append(
                f"Docker {match.group(1)}.{match.group(2)} is older than 28.0: hosts on the same network can reach "
                "ports published on 127.0.0.1 and containers' bridge addresses directly, past the allow_from guard. "
                "Update Docker to 28.3.3 or newer."
            )
        iptables_off = False
        for raw_path in self.DOCKER_DAEMON_JSON_PATHS:
            try:
                with open(raw_path, "rb") as fh:
                    daemon_cfg = json.loads(fh.read(65536).decode("utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(daemon_cfg, dict) and daemon_cfg.get("iptables") is False:
                iptables_off = True
                break
        if iptables_off:
            try:
                forwarding = Path(self.IP_FORWARD_PATH).read_text(encoding="ascii").strip() != "0"
            except OSError:
                forwarding = True  # Unknown: assume the worse case
            if forwarding:
                caveats.append(
                    'Docker runs with "iptables": false and this phone forwards IP packets, so hosts on the LAN '
                    "that route to the container's bridge address reach every container port directly; "
                    "allow_from guards only the published port."
                )
        return caveats

    def _start_port_guards(
        self,
        name: str,
        guarded: list[tuple[dict[str, Any], int]],
        relay_from: list[str],
    ) -> list[tuple[dict[str, Any], Any]]:
        """Open the public side of every guarded port: a stdlib proxy that admits only allowed peers.

        `guarded` pairs each port spec with the private 127.0.0.1 port the container is published
        on. Raises OSError/ValueError (after closing whatever it opened) if any port cannot be
        opened, so a service never runs with a port that is published but unguarded.
        """
        from .config import IngressRouteConfig
        from .ingress import TcpIngressProxy, UdpIngressProxy

        started: list[tuple[dict[str, Any], Any]] = []
        try:
            for spec, loop_port in guarded:
                proto = spec["proto"]
                host_port = int(spec.get("expose") or spec["internal"])
                relayed = bool(spec.get("expose")) and bool(relay_from)
                effective = merge_allow_from(spec["allow_from"], relay_from if relayed else [])
                proxy: Any = None
                last_exc: Exception | None = None
                # Dual-stack first so IPv6 peers keep working as with a plain `docker -p`; fall back
                # to IPv4 on phones without IPv6.
                for bind_host in ("::", "0.0.0.0"):
                    route = IngressRouteConfig(
                        listen_port=host_port,
                        target_node=self._guard_node_label(),
                        target_port=loop_port,
                        proto=proto,
                        bind_host=bind_host,
                        app_name=name,
                        max_connections=GUARD_MAX_CONNECTIONS,
                        max_sessions=GUARD_MAX_SESSIONS,
                        idle_timeout_sec=GUARD_UDP_IDLE_SEC if proto == "udp" else GUARD_TCP_IDLE_SEC,
                        allow_from=effective,
                    )
                    target = ("127.0.0.1", loop_port)
                    label = f"allow_from guard {name} {proto.upper()} :{host_port}"
                    cand: Any = (
                        UdpIngressProxy(route, lambda t=target: t, dual_stack=True, label=label)
                        if proto == "udp"
                        else TcpIngressProxy(route, lambda t=target: t, dual_stack=True, label=label)
                    )
                    try:
                        cand.start()
                    except OSError as exc:
                        last_exc = exc
                        continue
                    proxy = cand
                    break
                if proxy is None:
                    raise OSError(f"could not open guarded port {proto}:{host_port}: {last_exc}")
                info = {
                    "proto": proto,
                    "port": host_port,
                    "internal": int(spec["internal"]),
                    "loopback_port": loop_port,
                    "bind": proxy.route.bind_host,
                    "allow_from": list(spec["allow_from"]),
                    "relay_from": list(relay_from) if relayed else [],
                }
                started.append((info, proxy))
        except Exception:
            for _info, prox in started:
                prox.stop()
            raise
        return started

    def _stop_port_guards(self, name: str) -> None:
        with self._lock:
            guards = self._guards.pop(name, None)
            self._guard_caveats.pop(name, None)
        for _info, proxy in guards or []:
            try:
                proxy.stop()
            except Exception as exc:  # pragma: no cover - stop() only closes sockets
                LOG.warning("Stopping allow_from guard for '%s' failed: %s", name, exc)

    def _port_user(self, port: int, asking: str) -> str:
        """The other app of this phone that publishes `port`, or ''."""
        with self._lock:
            return next((s.name for s in self._services.values() if s.name != asking and s.desired_state != "stopped"
                         and any(port == (p.get("expose") or p.get("internal")) for p in s.ports)), "")

    def _start_docker_service(self, name: str) -> tuple[bool, str]:
        with self._lock:
            svc = self._services.get(name)
            if svc is None:
                return False, "service not found"
            adapter_cfg = validate_docker_adapter(svc.manifest["adapters"]["tier3_docker"])
            merged_env = {**adapter_cfg["env"], **svc.env}
            ports = list(svc.ports)
            relay_from = list(svc.ingress_relay_from)
            pdir = svc.persistent_dir

        def _fail(err: str) -> tuple[bool, str]:
            with self._lock:
                svc.status = "failed"
                svc.last_error = err
            return False, err

        if ports_need_guard(ports) and adapter_cfg["network_mode"] == "host":
            return _fail(allow_from_unsupported_reason("tier3_docker", adapter_cfg))

        eng = self._container_engine()
        if eng is None:
            err = ("no container engine found (install Snap Docker on Ubuntu Touch or Docker Engine; on a rooted "
                   "Tier 2 phone run scripts/10_tier2_podman_setup.sh)")
            with self._lock:
                svc.status = "failed"
                svc.last_error = err
            return False, err

        host_args: list[str] = []
        if adapter_cfg["network_mode"] != "host":
            try:  # before the old container goes: after a power cut the router may not answer yet, and that one runs
                host_args = container_host_args(svc.env.get(HOSTS_ENV, ""))
            except ValueError as exc:
                return _fail(str(exc))

        cname = f"pc-app-{name}"
        # Prepare Snap-confined persistent directories (and stage bundled app script if included)
        try:
            app_root_dir = resolve_snap_safe_data_dir(pdir, base_root=self.docker_data_root, create=True)
            script_content = svc.manifest.get("_install_script_content")
            raw_script_name = str(svc.manifest.get("_install_script_name") or "")
            if isinstance(script_content, str) and script_content and raw_script_name:
                target_sub = adapter_cfg["mounts"][0]["subpath"] if adapter_cfg["mounts"] else ""
                stage_base = (
                    resolve_snap_safe_data_dir(pdir, target_sub, base_root=self.docker_data_root, create=True)
                    if target_sub
                    else app_root_dir
                )
                _stage_script_atomically(stage_base, raw_script_name, script_content, allowed_root=self.docker_data_root)
            mount_args = self._mount_args(pdir, adapter_cfg, create=True)
        except (OSError, ValueError) as exc:
            return _fail(explain(str(exc)))

        if svc.bootstrap_pending:
            # Docker rejects a conflicting name. Only a container from this very move may be retried.
            if not self._docker_action(name, "rm", deployment_id=svc.manifest["_deployment_id"]):
                return False, f"The container engine did not say in time whether an older container of '{name}' is gone. Try again in a minute"
        else:
            self._docker_action(name, "rm")

        # allow_from: the container publishes a guarded port on 127.0.0.1 only, and a guard opened
        # here (before the container starts) owns the public port. If any guard cannot open, the
        # container is not started at all.
        self._stop_port_guards(name)
        loopback_by_idx: dict[int, int] = {}
        guards: list[tuple[dict[str, Any], Any]] = []
        if ports_need_guard(ports):
            try:
                avoid = {int(p.get("expose") or p["internal"]) for p in ports}
                pairs: list[tuple[dict[str, Any], int]] = []
                for idx, p in enumerate(ports):
                    if not p.get("allow_from"):
                        continue
                    loop_port = _free_loopback_port(p["proto"], avoid)
                    avoid.add(loop_port)
                    loopback_by_idx[idx] = loop_port
                    pairs.append((p, loop_port))
                guards = self._start_port_guards(name, pairs, relay_from)
            except (OSError, ValueError) as exc:
                return _fail(explain(f"allow_from guard: {exc}", port_user=lambda port: self._port_user(port, name)))

        def _fail_closing_guards(err: str) -> tuple[bool, str]:
            for _info, proxy in guards:
                proxy.stop()
            return _fail(err)

        runtime_secret_env = dict(getattr(svc, "_runtime_secret_env", None) or {})
        options = self._container_options(svc, adapter_cfg, ports, loopback_by_idx, host_args)
        tail = self._container_tail(adapter_cfg)
        cmd: list[str] = ["run", "-d", "--name", cname, *options]
        if not guards and not runtime_secret_env and not svc.bootstrap_pending:
            cmd.extend(["--label", f"{RUN_LABEL}={self._run_fingerprint(svc, options, mount_args, merged_env, tail)}"])
        # Env values (generated passwords among them) go through a private, short-lived --env-file so
        # they never appear in the host's process list. Transient `secret://` values go via bare `-e KEY`
        # + subprocess `env=` (zero `=VALUE` in argv and zero `/run` files that Snap AppArmor blocks).
        base_merged_env = {k: v for k, v in merged_env.items() if k not in runtime_secret_env}
        file_env = {k: str(v) for k, v in base_merged_env.items() if "\n" not in str(v) and "\r" not in str(v)}
        env_file: Path | None = None
        if file_env:
            try:
                env_file = self._write_docker_env_file(file_env)
            except (OSError, ValueError) as exc:
                return _fail_closing_guards(explain(f"could not write the container env file: {exc}"))
            cmd.extend(["--env-file", str(env_file)])
        for k, v in sorted(base_merged_env.items()):
            if k not in file_env:
                cmd.extend(["-e", f"{k}={v}"])
        docker_subproc_env: dict[str, str] | None = None
        if runtime_secret_env and not eng.passes_process_env:
            return _fail_closing_guards(f"{eng.label} cannot take secret:// values yet; use generated secrets or a Tier 3 phone")
        if runtime_secret_env:
            from .secrets_store import build_tier3_docker_secret_flags

            sec_flags, docker_subproc_env = build_tier3_docker_secret_flags(runtime_secret_env, base_env=dict(os.environ))
            cmd.extend(sec_flags)
        cmd.extend(mount_args)
        cmd.extend(tail)

        try:
            run_kwargs: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "capture_output": True,
                "text": True,
                "errors": "replace",
                "timeout": 300.0,
            }
            if docker_subproc_env is not None:
                run_kwargs["env"] = docker_subproc_env
            res = self._cmd_runner(eng.argv(cmd), **run_kwargs)
        except (OSError, subprocess.SubprocessError) as exc:
            return _fail_closing_guards(f"{eng.label} run failed: {exc}")
        finally:
            if env_file is not None:
                with contextlib.suppress(OSError):
                    env_file.unlink()

        if res.returncode != 0:
            return _fail_closing_guards(explain((res.stderr or res.stdout or f"docker run exited {res.returncode}").strip()[-2000:],
                                                port_user=lambda port: self._port_user(port, name)))

        cid = (res.stdout or "").strip().splitlines()[0][:24] if (res.stdout or "").strip() else cname
        caveats = self._docker_guard_caveats(eng) if guards else []
        with self._lock:
            stale_guards = self._guards.pop(name, None) or []
            if guards:
                self._guards[name] = guards
                self._guard_caveats[name] = caveats
            svc.status = "running"
            svc.pid_or_id = cid
            svc.started_at = time.time()
            svc.last_error = ""
            self._save_services_locked()
        with contextlib.suppress(OSError):
            os.unlink(self.restored_dir / name)
        for _info, proxy in stale_guards:
            proxy.stop()
        return True, ""

    @staticmethod
    def _container_options(svc: ManagedService, adapter_cfg: dict[str, Any], ports: list[dict[str, Any]],
                           loopback_by_idx: dict[int, int], host_args: list[str]) -> list[str]:
        """The `docker run` options that follow from the app's settings (without name, env and mounts)."""
        cmd: list[str] = [
            "--restart",
            "unless-stopped",
            # Without a limit a chatty app fills the SD card or the phone. Named, because the host's own
            # default (journald on some) refuses these options.
            "--log-driver",
            "json-file",
            "--log-opt",
            "max-size=10m",
            "--log-opt",
            "max-file=3",
            "--label",
            "phonecluster.managed=true",
        ]
        if svc.manifest.get("category") == "gaming":
            cmd.extend(["--stop-timeout", str(GAME_STOP_SEC)])
        if svc.bootstrap_pending:
            cmd.extend(["--label", f"org.phonecluster.deployment={svc.manifest['_deployment_id']}"])
        if adapter_cfg.get("no_new_privileges", True):
            cmd.extend(["--security-opt", "no-new-privileges:true"])
        for cap in adapter_cfg.get("cap_drop") or []:
            cmd.extend(["--cap-drop", str(cap)])
        for cap in adapter_cfg.get("cap_add") or []:
            cmd.extend(["--cap-add", str(cap)])
        if adapter_cfg.get("read_only"):
            cmd.append("--read-only")
        for tf_spec in adapter_cfg.get("tmpfs") or []:
            cmd.extend(["--tmpfs", str(tf_spec)])
        if adapter_cfg.get("pids_limit"):
            cmd.extend(["--pids-limit", str(int(adapter_cfg["pids_limit"]))])
        if svc.max_cpus is not None and svc.max_cpus > 0:
            cmd.extend(["--cpus", f"{host_cpu_cap(svc.max_cpus):g}"])
        if svc.ram_mb_reserved > 0:
            cmd.extend(["--memory", f"{svc.ram_mb_reserved}m"])
        if adapter_cfg["network_mode"] == "host":
            cmd.extend(["--network", "host"])
            return cmd
        cmd.extend(host_args)
        for idx, p in enumerate(ports):
            internal = int(p["internal"])
            expose = int(p["expose"]) if p.get("expose") else internal
            public = f"127.0.0.1:{loopback_by_idx[idx]}" if idx in loopback_by_idx else str(expose)
            cmd.extend(["-p", f"{public}:{internal}/{p['proto']}"])
        return cmd

    @staticmethod
    def _container_tail(adapter_cfg: dict[str, Any]) -> list[str]:
        cmd: list[str] = []
        if adapter_cfg.get("run_as_worker_user") and hasattr(os, "getuid"):
            cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
        if adapter_cfg.get("entrypoint"):
            cmd.extend(["--entrypoint", adapter_cfg["entrypoint"]])
        return [*cmd, adapter_cfg["image"], *adapter_cfg["command"]]

    @staticmethod
    def _run_fingerprint(svc: ManagedService, options: list[str], mount_args: list[str],
                         env: dict[str, str], tail: list[str]) -> str:
        """Everything a container was started with, so a restarted worker can tell whether it still fits."""
        parts = [str(svc.manifest.get("_deployment_id") or ""), options, mount_args, env, tail]
        return hashlib.sha256(json.dumps(parts, sort_keys=True).encode("utf-8")).hexdigest()

    def _keep_running_containers(self, names: list[str]) -> list[str]:
        """Take over containers that ran on while the worker restarted; returns the apps that still need a start.

        Only a healthy container in its first run, started with exactly the settings the app has now and from
        the image its tag names now, is kept. When anything about it cannot be confirmed, it starts anew.
        One that the engine started again (after a power cut, or because the app crashed) is replaced as
        before, so databases still come up first. Apps with allow_from need a new guard and private port,
        and apps with secret:// values need those from the Master: both start anew too. So does an app whose
        files were restored from a backup, because it still has the old ones open.
        """
        wanted: dict[str, str] = {}
        images: dict[str, str] = {}
        seen: dict[str, tuple[ManagedService, int]] = {}
        with self._lock:
            found = [(name, self._services.get(name), self._service_generations.get(name, 0)) for name in names]
        if found:  # without the lock: looking up a phone's name can take long while the router still starts
            for name, svc, generation in found:
                if (svc is None or svc.adapter != "tier3_docker" or svc.secret_refs or svc._runtime_secret_env
                        or ports_need_guard(svc.ports) or not svc.manifest.get("_deployment_id")
                        or os.path.lexists(self.restored_dir / name)):
                    continue
                try:
                    cfg = validate_docker_adapter(svc.manifest["adapters"]["tier3_docker"])
                    mounts = self._mount_args(svc.persistent_dir, cfg, create=False)
                    hosts = [] if cfg["network_mode"] == "host" else container_host_args(svc.env.get(HOSTS_ENV, ""))
                except (KeyError, TypeError, OSError, ValueError):
                    continue
                images[name] = str(cfg["image"])
                seen[name] = svc, generation
                wanted[name] = self._run_fingerprint(svc, self._container_options(svc, cfg, svc.ports, {}, hosts), mounts,
                                                     {**cfg["env"], **svc.env}, self._container_tail(cfg))
        eng = self._container_engine() if wanted else None
        if eng is None:
            return names
        fmt = ('{{.Name}}|{{.State.Status}}|{{.RestartCount}}|{{.ID}}|{{json .Created}}|{{json .State.StartedAt}}|'
               '{{index .Config.Labels "' + RUN_LABEL + '"}}|{{.Image}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}')
        try:
            res = self._cmd_runner(
                eng.argv(["inspect", "--type", "container", "--format", fmt, *(f"pc-app-{n}" for n in wanted)]),
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20.0,
            )
        except (OSError, subprocess.SubprocessError):
            return names
        fits: dict[str, tuple[str, float, str]] = {}
        for line in (res.stdout or "").splitlines():
            parts = line.strip().lstrip("/").split("|")
            name = parts[0][len("pc-app-"):]
            if len(parts) != 9 or parts[0] != f"pc-app-{name}" or name not in wanted:
                continue
            _cname, status, restarts, cid, created, started, label, image_id, health = parts
            created_at, started_at = _engine_time(created), _engine_time(started)
            if (status != "running" or restarts != "0" or label != wanted[name] or created_at is None
                    or started_at is None or not 0 <= started_at - created_at <= FIRST_RUN_SEC
                    or health not in {"", "healthy"}):  # "" = the image has no health check
                continue
            fits[name] = (cid[:12], started_at, image_id)
        tags = sorted({images[n] for n in fits})
        ids: list[str] = []
        if tags:
            try:
                res = self._cmd_runner(eng.argv(["image", "inspect", "--format", "{{.Id}}", *tags]),
                                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=20.0)
                ids = (res.stdout or "").split() if res.returncode == 0 else []
            except (OSError, subprocess.SubprocessError):
                pass
        current = dict(zip(tags, ids)) if len(ids) == len(tags) else {}
        kept: set[str] = set()
        for name, (cid, started_at, image_id) in fits.items():
            # A newer image under the same tag is used from the next start on, as before.
            if not image_id or current.get(images[name], "").split(":")[-1] != image_id.split(":")[-1]:
                continue
            with self._lock:
                svc, generation = seen[name]
                if (self._services.get(name) is not svc or self._service_generations.get(name, 0) != generation
                        or svc.desired_state != "running"):
                    continue  # stopped, started, replaced or removed while the engine was asked
                svc.status = "running"
                svc.pid_or_id = cid
                svc.started_at = started_at
                svc.last_error = ""
            kept.add(name)
        if kept:
            LOG.info("Kept %d running app(s): %s", len(kept), ", ".join(sorted(kept)))
        return [n for n in names if n not in kept]

    def _mount_args(self, persistent_dir: str, adapter_cfg: dict[str, Any], *, create: bool) -> list[str]:
        """The `-v` options. With `create=False` a data folder that is gone raises ValueError."""
        args: list[str] = []
        for m in adapter_cfg["mounts"]:
            host_dir = resolve_snap_safe_data_dir(persistent_dir, m["subpath"], base_root=self.docker_data_root, create=create)
            if not create and not host_dir.is_dir():
                raise ValueError(f"{host_dir} is missing")
            args.extend(["-v", f"{host_dir}:{m['container']}{':ro' if m.get('read_only') else ''}"])
        return args

    _ENV_FILE_MAX_AGE_SEC = 600.0

    def _write_docker_env_file(self, env: dict[str, str]) -> Path:
        """Write `KEY=VALUE` lines to a new 0600 file for `docker run --env-file`; the caller deletes it.

        It lives under the docker data root because Snap-confined Docker (Ubuntu Touch) cannot read
        hidden top-level folders of $HOME such as ~/.phonecluster.
        """
        env_dir = self.docker_data_root / DOCKER_ENV_FILE_DIR
        if env_dir.is_symlink():
            raise ValueError(f"Refusing symlinked env-file directory {env_dir}")
        env_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(env_dir, 0o700)
        now = time.time()
        for stale in env_dir.glob("run-*.env"):  # Left behind only if a worker died mid-start
            with contextlib.suppress(OSError):
                if now - stale.lstat().st_mtime > self._ENV_FILE_MAX_AGE_SEC:
                    stale.unlink()
        fd, tmp = tempfile.mkstemp(prefix="run-", suffix=".env", dir=str(env_dir))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                for key, value in sorted(env.items()):
                    fh.write(f"{key}={value}\n")
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        return Path(tmp)

    def _docker_action(self, name: str, subcmd: str, *, deployment_id: str | None = None) -> bool:
        eng = self._container_engine()
        if eng is None:
            return False
        cname = f"pc-app-{name}"
        target = cname
        svc = self._services.get(name)
        limit = 10.0 + (_stop_seconds(svc) if subcmd == "stop" else 10.0)
        try:
            if deployment_id is not None:
                listing = self._cmd_runner(
                    eng.argv(["ps", "-aq", "--no-trunc", "--filter", f"name=^/?{cname}$",
                              "--filter", f"label=org.phonecluster.deployment={deployment_id}"]),
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15.0,
                )
                if listing.returncode:
                    return False
                target = (listing.stdout or "").strip()
                if not target:
                    return True
                if not re.fullmatch(r"[a-f0-9]{64}", target):
                    return False
            # "Already stopped" (304) is as good as stopped, and "no such container" (404) as good as removed.
            if subcmd == "stop":
                status = self._ask_engine(eng, "POST", f"/containers/{target}/stop", limit)
                if status in (204, 304, 404):
                    return status != 404
            elif subcmd == "rm":
                status = self._ask_engine(eng, "DELETE", f"/containers/{target}?force=1", 20.0)
                if status in (204, 404):
                    return True
            args = eng.argv(["rm", "-f", target] if subcmd == "rm" else [subcmd, target])
            res = self._cmd_runner(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=limit)
            # A retry after Docker already removed the named container can finish local cleanup.
            err_low = (res.stderr or "").strip().lower()
            absent = subcmd == "rm" and (
                err_low.endswith(f"no such container: {target}")  # Docker
                or (f'"{target}"' in err_low and err_low.endswith("no such container"))  # Podman
            )
            return res.returncode == 0 or absent
        except (OSError, subprocess.SubprocessError):
            return False

    def _note_container_process(self, name: str, pid: int, cid: str, generation: int, deployment: str) -> None:
        """Remember the main process of a container that was just seen running; see `_container_unchanged`."""
        started = _process_start(pid)
        try:
            # Only if it is this container's process here: a PID from another PID namespace names some other process.
            ours = bool(started) and len(cid) >= 12 and cid in Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
        except (OSError, ValueError):
            ours = False
        with self._lock:
            if ours:
                self._container_procs[name] = (pid, started, generation, deployment, time.monotonic())
            else:
                self._container_procs.pop(name, None)

    def _container_unchanged(self, name: str) -> bool:
        """Whether the container last seen running still is, told from its main process instead of by its engine.

        Without a socket every question costs a `podman` start (on a Tier 2 phone also `su` and `chroot`), every few
        seconds. A container that stops, restarts or is replaced loses its process, so as long as that one lives
        its status, restart count and ID are what they were. The engine is still asked once a minute.
        """
        with self._lock:
            svc = self._services.get(name)
            seen = self._container_procs.get(name)
            if (svc is None or seen is None or svc.status != "running" or self._last_inspect_ok.get(name) is not True
                    or seen[2:4] != (self._service_generations.get(name, 0), str(svc.manifest.get("_deployment_id", "")))
                    or time.monotonic() - seen[4] >= CONTAINER_RECHECK_SEC):
                return False
        return _process_start(seen[0]) == seen[1]

    def _inspect_together(self, names: list[str], timeout_sec: float) -> dict[str, tuple[str, int, str]]:
        """`{app: (output line, generation, deployment)}` for every container one `inspect` call could answer for."""
        eng = self._container_engine()
        if eng is None:
            return {}
        with self._lock:
            gens = {
                n: (self._service_generations.get(n, 0), str(self._services[n].manifest.get("_deployment_id", "")))
                for n in names if n in self._services
            }
        sock = self._engine_socket(eng)
        if sock:
            from .container_engine import inspect_over_socket

            try:
                lines = inspect_over_socket(sock, [f"pc-app-{n}" for n in gens], max(0.5, timeout_sec))
            except socket.timeout:
                return {}  # the engine hangs: its CLI would too
            except (OSError, ValueError):
                lines = {}
            if len(lines) == len(gens):
                return {n: (lines[f"pc-app-{n}"], *gens[n]) for n in gens}
        if len(names) < 2:
            return {}
        try:
            res = self._cmd_runner(
                eng.argv(["inspect", "--format", "{{.Name}}|{{.State.Status}}|{{.RestartCount}}|{{.Id}}|{{.State.Pid}}",
                          *(f"pc-app-{n}" for n in gens)]),
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=max(0.5, timeout_sec),
            )
        except (OSError, subprocess.SubprocessError):
            return {}
        # A missing container only costs its own line (and an exit code); the others are still valid.
        out: dict[str, tuple[str, int, str]] = {}
        for line in (res.stdout or "").splitlines():
            cname, sep, rest = line.strip().lstrip("/").partition("|")
            name = cname[len("pc-app-"):] if cname.startswith("pc-app-") else ""
            if sep and name in gens and rest.count("|") in (2, 3):
                out[name] = (rest, *gens[name])
        return out

    def _refresh_docker_status(
        self, name: str, *, timeout_sec: float = 5.0, sample: tuple[str, int, str] | None = None
    ) -> bool:
        """Update one app from its container. `sample` is its `_inspect_together` line, when there is one."""
        with self._lock:
            svc_snap = self._services.get(name)
            if svc_snap is None or svc_snap.adapter != "tier3_docker" or svc_snap.bootstrap_pending:
                return False
            captured_gen = self._service_generations.get(name, 0)
            captured_dep_id = str(svc_snap.manifest.get("_deployment_id", ""))
            was_up, captured_start = svc_snap.status in ("running", "restarting"), svc_snap.started_at
            if sample is not None and sample[1:] != (captured_gen, captured_dep_id):
                return False  # started, stopped or replaced since that inspect: the next round tells

        def _mark_inspect_failed() -> None:
            with self._lock:
                cur = self._services.get(name)
                if (
                    cur is svc_snap
                    and self._service_generations.get(name, 0) == captured_gen
                    and str(cur.manifest.get("_deployment_id", "")) == captured_dep_id
                ):
                    self._last_inspect_ok[name] = False

        eng = self._container_engine() if sample is None else None
        if eng is None and sample is None:
            _mark_inspect_failed()
            return False
        cname = f"pc-app-{name}"
        try:
            if sample is not None:
                line = sample[0]
            else:
                res = self._cmd_runner(
                    eng.argv(["inspect", "--format", "{{.State.Status}}|{{.RestartCount}}|{{.Id}}|{{.State.Pid}}", cname]),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=max(0.5, float(timeout_sec)),
                )
                if res.returncode != 0:
                    _mark_inspect_failed()
                    if was_up and "no such" in (res.stderr or "").lower():
                        with self._lock:
                            if (self._services.get(name) is svc_snap and self._starting.get(name) is not svc_snap
                                    and self._service_generations.get(name, 0) == captured_gen
                                    and svc_snap.started_at == captured_start and svc_snap.status in ("running", "restarting")):
                                svc_snap.status = "failed"
                                svc_snap.last_error = f"Its container was removed outside of PhoneCluster. To start it again: pc apps start {name}"
                    return False
                line = res.stdout or ""
            parts = line.strip().split("|")
            d_st = (parts[0] if parts else "").lower()
            r_cnt = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
            cid = parts[2][:12] if len(parts) > 2 else ""
            pid = int(parts[3]) if d_st == "running" and len(parts) > 3 and parts[3].isdigit() else 0
            with self._lock:
                svc = self._services.get(name)
                if (
                    svc is not svc_snap
                    or self._starting.get(name) is svc
                    or self._service_generations.get(name, 0) != captured_gen
                    or str(svc.manifest.get("_deployment_id", "")) != captured_dep_id
                ):
                    # Service was removed, replaced, or mutated while inspect ran: discard stale sample.
                    return False
                self._last_inspect_ok[name] = True
                if cid:
                    svc.pid_or_id = cid
                svc.restarts = max(svc.restarts, r_cnt)
                seen_cid, seen_count = self._engine_restarts.get(name, ("", 0))
                self._engine_restarts[name] = (cid, r_cnt)
                if d_st == "running" and cid == seen_cid and r_cnt > seen_count:  # the engine started it again after it stopped by itself
                    svc.started_at = time.time()
                self._snapshot_generation += 1
                if svc.status == "thermal_paused" and d_st in {"exited", "created", "paused"}:
                    return True
                if d_st == "running":
                    if svc.status == "failed":
                        svc.last_error = ""
                    svc.status = "running"
                elif d_st == "restarting":
                    svc.status = "restarting"
                elif d_st in {"exited", "dead"} or (d_st == "created" and was_up and svc.started_at == captured_start):
                    # "created" after it ran: Podman gave up starting it again. Before that it is only being started.
                    svc.status = "stopped" if svc.desired_state == "stopped" else "failed"
                    if svc.status == "failed":
                        svc.last_error = svc.last_error or f"It stopped by itself. Its log may say why: pc apps logs {name}"
            if pid > 0:  # an engine asked over its socket does not tell the PID, and is cheap to ask again
                self._note_container_process(name, pid, parts[2], captured_gen, captured_dep_id)
            return True
        except (OSError, subprocess.SubprocessError, ValueError):
            _mark_inspect_failed()
            return False

    # ------------------------------------------------------------------
    # Tier 2 Debian Chroot & Tier 1 Termux Supervised Daemon Loop
    # ------------------------------------------------------------------
    def _build_polite_cmd(self, start_cmd: str, max_cpus: float | None) -> str:
        """Wrap `start_cmd` with `nice -n 19` and optional `taskset` core pinning."""
        cpu_range = _taskset_cpus(max_cpus)
        if cpu_range:
            return (
                f"if command -v taskset >/dev/null 2>&1 && command -v nice >/dev/null 2>&1; then "
                f"exec taskset -c {cpu_range} nice -n 19 sh -c {shlex.quote(start_cmd)}; "
                f"elif command -v nice >/dev/null 2>&1; then "
                f"exec nice -n 19 sh -c {shlex.quote(start_cmd)}; "
                f"else exec sh -c {shlex.quote(start_cmd)}; fi"
            )
        return (
            f"if command -v nice >/dev/null 2>&1; then "
            f"exec nice -n 19 sh -c {shlex.quote(start_cmd)}; "
            f"else exec sh -c {shlex.quote(start_cmd)}; fi"
        )

    def _bootstrap_local_service(self, svc: ManagedService, logger: RollingLogFile) -> tuple[bool, str]:
        adapter_cfg = svc.manifest["adapters"][svc.adapter]
        service_home = self.state_dir / "services" / svc.name
        service_home.mkdir(parents=True, exist_ok=True)
        marker = service_home / ".installed"
        env = os.environ.copy()
        env.update(svc.env)

        # Stage optional embedded install script (e.g. scripts/apps/install_paper.sh)
        script_content = svc.manifest.get("_install_script_content")
        raw_script_name = str(svc.manifest.get("_install_script_name") or "install.sh")
        if isinstance(script_content, str) and script_content:
            script_name = _validate_script_basename(raw_script_name)
            wdir_str = str(adapter_cfg.get("workdir") or "").strip()
            if svc.adapter == "tier2_debian":
                cpath = svc.chroot_path or resolve_chroot_path("")
                in_chroot_dir = wdir_str if wdir_str.startswith("/") else f"/srv/phonecluster/{svc.name}"
                c_root = Path(cpath).resolve()
                c_target = c_root / in_chroot_dir.lstrip("/")
                try:
                    _stage_script_atomically(c_target, script_name, script_content, allowed_root=c_root)
                except OSError:
                    # Non-root worker: stream script over stdin via POSIX sh inside chroot (no E2BIG argv limit, no python3 prereq)
                    dest_in_chroot = f"{in_chroot_dir.rstrip('/')}/{script_name}"
                    tmp_in_chroot = f"{dest_in_chroot}.tmp.$$"
                    stage_cmd = (
                        f"mkdir -p {shlex.quote(in_chroot_dir)} && "
                        f"TMP={shlex.quote(tmp_in_chroot)} && "
                        f"trap 'rm -f \"$TMP\"' EXIT && "
                        f"cat > \"$TMP\" && "
                        f"chmod 755 \"$TMP\" && "
                        f"mv -f \"$TMP\" {shlex.quote(dest_in_chroot)} && "
                        f"trap - EXIT"
                    )
                    try:
                        sres = chroot_exec(
                            stage_cmd,
                            chroot_path=cpath,
                            env=svc.env,
                            timeout_sec=30.0,
                            runner=self._cmd_runner,
                            input_text=script_content,
                        )
                        if sres.returncode != 0:
                            _stage_script_atomically(service_home, script_name, script_content, allowed_root=self.state_dir)
                    except (OSError, subprocess.SubprocessError):
                        _stage_script_atomically(service_home, script_name, script_content, allowed_root=self.state_dir)
            else:
                _stage_script_atomically(service_home, script_name, script_content, allowed_root=self.state_dir)

        if svc.adapter == "tier2_debian":
            cpath = svc.chroot_path or resolve_chroot_path("")
            apt_pkgs = [str(p).strip() for p in (adapter_cfg.get("apt") or []) if str(p).strip()]
            if apt_pkgs and not marker.exists():
                pkg_args = " ".join(shlex.quote(p) for p in apt_pkgs)
                apt_cmd = (
                    f"MISSING=''; for p in {pkg_args}; do "
                    f'dpkg-query -W -f=\'${{Status}}\\n\' "$p" 2>/dev/null | grep -qx \'install ok installed\' || MISSING="$MISSING $p"; '
                    f"done; "
                    f'if [ -n "$MISSING" ]; then export DEBIAN_FRONTEND=noninteractive; '
                    # After an installation that was cut off (phone off, time limit) apt refuses all work until this has run.
                    f'dpkg --force-confdef --force-confold --configure -a </dev/null || true; apt-get update -qq && '
                    f'apt-get install -y --no-install-recommends $MISSING; fi'
                )
                logger.write_line(f"Checking/installing Tier 2 Debian apt packages: {', '.join(apt_pkgs)}")
                try:
                    res = chroot_exec(
                        apt_cmd,
                        chroot_path=cpath,
                        env=svc.env,
                        timeout_sec=300.0,
                        runner=self._cmd_runner,
                    )
                    if res.returncode != 0:
                        err = (res.stderr or res.stdout or "apt install failed")[:300]
                        logger.write_line(f"apt install error: {err}")
                        return False, err
                except (OSError, subprocess.SubprocessError) as exc:
                    logger.write_line(f"apt install exception: {exc}")
                    return False, str(exc)

            pip_pkgs = [str(p).strip() for p in (adapter_cfg.get("pip") or []) if str(p).strip()]
            if pip_pkgs and not marker.exists():
                wdir_in = str(adapter_cfg.get("workdir") or f"/srv/phonecluster/{svc.name}").strip()
                venv_in = f"{wdir_in.rstrip('/')}/venv"
                pip_args = " ".join(shlex.quote(p) for p in pip_pkgs)
                pip_cmd = (
                    f"mkdir -p {shlex.quote(wdir_in)} && "
                    f"([ -x {shlex.quote(venv_in + '/bin/python3')} ] || python3 -m venv {shlex.quote(venv_in)}) && "
                    f"{shlex.quote(venv_in + '/bin/python3')} -m pip install --no-cache-dir --quiet --disable-pip-version-check {pip_args}"
                )
                logger.write_line(f"Installing Tier 2 Debian venv pip packages: {', '.join(pip_pkgs)}")
                try:
                    res = chroot_exec(
                        pip_cmd,
                        chroot_path=cpath,
                        env=svc.env,
                        timeout_sec=300.0,
                        runner=self._cmd_runner,
                    )
                    if res.returncode != 0:
                        err = (res.stderr or res.stdout or "pip install failed")[:300]
                        logger.write_line(f"pip install error: {err}")
                        return False, err
                except (OSError, subprocess.SubprocessError) as exc:
                    logger.write_line(f"pip install exception: {exc}")
                    return False, str(exc)

            install_cmd = str(adapter_cfg.get("install_cmd") or "").strip()
            if install_cmd and not marker.exists():
                logger.write_line(f"Running one-time Tier 2 install_cmd for {svc.name}")
                try:
                    res = chroot_exec(
                        install_cmd,
                        chroot_path=cpath,
                        env=svc.env,
                        workdir=str(adapter_cfg.get("workdir") or "") or None,
                        timeout_sec=300.0,
                        runner=self._cmd_runner,
                    )
                    if res.returncode != 0:
                        err = (res.stderr or res.stdout or "install_cmd failed")[:300]
                        logger.write_line(f"install_cmd error: {err}")
                        return False, err
                except (OSError, subprocess.SubprocessError) as exc:
                    logger.write_line(f"install_cmd exception: {exc}")
                    return False, str(exc)
            try:
                marker.write_text(str(int(time.time())), encoding="utf-8")
            except OSError:
                pass
            return True, ""

        # tier1_termux bootstrap (optional pkg / pip + one-time install_cmd)
        if not marker.exists():
            pkg_list = [str(p).strip() for p in (adapter_cfg.get("pkg") or []) if str(p).strip()]
            pip_list = [str(p).strip() for p in (adapter_cfg.get("pip") or []) if str(p).strip()]
            if pkg_list or pip_list:
                try:
                    _, b_logs = bootstrap_script_requires(
                        {"pip": pip_list, "pkg": pkg_list, "apt": []},
                        env=env,
                        state_dir=self.state_dir,
                        runner=self._cmd_runner,
                    )
                    for bl in b_logs:
                        logger.write_line(bl)
                except Exception as exc:
                    logger.write_line(f"bootstrap error: {exc}")
                    return False, str(exc)
            install_cmd = str(adapter_cfg.get("install_cmd") or "").strip()
            if install_cmd:
                logger.write_line(f"Running one-time Tier 1 install_cmd for {svc.name}")
                try:
                    res = self._cmd_runner(
                        ["sh", "-c", install_cmd],
                        cwd=str(service_home),
                        env=env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=300.0,
                    )
                    if res.returncode != 0:
                        err = (res.stderr or res.stdout or "install_cmd failed")[:300]
                        logger.write_line(f"install_cmd error: {err}")
                        return False, err
                except (OSError, subprocess.SubprocessError) as exc:
                    return False, str(exc)
            try:
                marker.write_text(str(int(time.time())), encoding="utf-8")
            except OSError:
                pass
        return True, ""

    def _start_supervised_process_service(self, name: str, *, bootstrap: bool = False) -> tuple[bool, str]:
        with self._lock:
            svc = self._services.get(name)
            if svc is None:
                return False, "service not found"
        logger = RollingLogFile(self.logs_dir / f"{name}.log")
        if bootstrap:
            ok, err = self._bootstrap_local_service(svc, logger)
            if not ok:
                with self._lock:
                    svc.status = "failed"
                    svc.last_error = err
                return False, err

        adapter_cfg = svc.manifest["adapters"][svc.adapter]
        if str(svc.manifest.get("mode") or "service").strip().lower() == "toolchain" and not str(adapter_cfg.get("start_cmd") or "").strip():
            with self._lock:
                svc.status = "stopped"
                svc.desired_state = "stopped"
                svc.last_error = ""
                self._save_services_locked()
            logger.write_line(f"Toolchain '{name}' installed and ready for `pc run` / `pc map` / `pc mpi-hostfile` jobs.")
            return True, ""

        self._stop_local_supervisor_thread(name)
        stop_ev = threading.Event()
        with self._lock:
            if self._monitor_stop.is_set():  # `stop` would miss it, and it would run on beside the next worker's copy
                return False, "this phone's worker is shutting down"
            self._stop_events[name] = stop_ev
            svc.status = "running"
            svc.started_at = time.time()
            svc.last_error = ""
            t = threading.Thread(
                target=self._supervise_loop,
                args=(name, stop_ev, logger),
                name=f"svc-{name}",
                daemon=True,
            )
            try:
                t.start()
            except RuntimeError as exc:  # the phone is short of processes
                self._stop_events.pop(name, None)
                svc.status = "failed"
                svc.last_error = str(exc)
                return False, svc.last_error
            self._threads[name] = t
        return True, ""

    def _stop_local_supervisor_thread(self, name: str) -> None:
        with self._lock:
            ev = self._stop_events.pop(name, None)
            proc = self._procs.pop(name, None)
            th = self._threads.pop(name, None)
            svc = self._services.get(name)
        if ev is not None:
            ev.set()
        if proc is not None:
            _terminate_proc_group(proc, svc)
        if th is not None and th is not threading.current_thread():
            th.join(timeout=3.5)

    def _supervise_loop(self, name: str, stop_ev: threading.Event, logger: RollingLogFile) -> None:
        backoff_idx = 0
        while not stop_ev.is_set():
            with self._lock:
                svc = self._services.get(name)
                if svc is None:
                    return
                adapter_cfg = svc.manifest["adapters"][svc.adapter]
                start_cmd = str(adapter_cfg.get("start_cmd") or "").strip()
                workdir = str(adapter_cfg.get("workdir") or "")
                has_pip = bool(adapter_cfg.get("pip"))
                if svc.adapter == "tier2_debian" and has_pip:
                    venv_bin = f"{(workdir or f'/srv/phonecluster/{name}').rstrip('/')}/venv/bin"
                    start_cmd = f"export PATH={shlex.quote(venv_bin)}:\"$PATH\"; {start_cmd}"
                polite_cmd = self._build_polite_cmd(start_cmd, svc.max_cpus)
                runtime_sec = dict(getattr(svc, "_runtime_secret_env", None) or {})
                env = os.environ.copy()
                env.update(svc.env)
                if runtime_sec:
                    env.update(runtime_sec)
                    if svc.adapter == "tier2_debian":
                        try:
                            from .secrets_store import write_tier2_ephemeral_secret_env

                            write_tier2_ephemeral_secret_env(svc.name, runtime_sec)
                        except (OSError, RuntimeError, ValueError):
                            pass
                if svc.adapter == "tier1_termux" and has_pip:
                    venv_bin_t1 = str(self.state_dir / "job-venv" / "bin")
                    env["PATH"] = f"{venv_bin_t1}:{env.get('PATH', '')}"
                use_chroot = svc.adapter == "tier2_debian" and not bool(adapter_cfg.get("direct_host"))
                cpath = svc.chroot_path or resolve_chroot_path("")

            started = time.monotonic()
            proc: subprocess.Popen[bytes] | None = None
            try:
                if use_chroot:
                    chroot_env = {**svc.env, **runtime_sec} if runtime_sec else svc.env
                    argv = build_chroot_argv(cpath, polite_cmd, env=chroot_env, workdir=workdir or None)
                    cwd_arg = None
                else:
                    service_home = self.state_dir / "services" / name
                    service_home.mkdir(parents=True, exist_ok=True)
                    argv = ["sh", "-c", polite_cmd]
                    cwd_arg = workdir if (workdir and Path(workdir).is_dir()) else str(service_home)
                proc = subprocess.Popen(
                    argv,
                    cwd=cwd_arg,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                )
            except (OSError, ValueError) as exc:
                logger.write_line(f"Failed spawning '{name}': {exc}")
                # Short of memory or processes, often the very reason why the app just died: that passes.
                passes = isinstance(exc, OSError) and exc.errno in _SHORTAGE_ERRNOS
                with self._lock:
                    if stop_ev.is_set():
                        return
                    svc = self._services.get(name)
                    if svc is not None:
                        svc.status = "restarting" if passes else "failed"
                        svc.last_error = str(exc)[:200]
                if not passes or stop_ev.wait(BACKOFF_STEPS_SEC[-1]):
                    return
                continue

            killed_early = False
            with self._lock:
                if stop_ev.is_set() or name not in self._services:
                    killed_early = True
                else:
                    self._procs[name] = proc
                    svc = self._services.get(name)
                    if svc is not None:
                        svc.status = "running"
                        svc.pid_or_id = str(proc.pid)
                        svc.started_at = time.time()
            if killed_early:
                _terminate_proc_group(proc, svc)
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                return

            # Stream bounded chunks into rolling log file (prevents OOM on newline-less floods). All
            # complete lines that are waiting go out in one write; the start of a line waits for its end.
            try:
                if proc.stdout is not None:
                    while True:
                        raw_chunk = proc.stdout.read1(65536)
                        if not raw_chunk:
                            break
                        cut = raw_chunk.rfind(b"\n") + 1
                        logger.write_bytes(raw_chunk[:cut])
                        rest = raw_chunk[cut:]
                        if 0 < len(rest) < 8192:
                            rest += proc.stdout.readline(8192 - len(rest))
                        logger.write_bytes(rest)
            except OSError:
                pass
            finally:
                if proc.stdout is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                rc = proc.wait()
                with self._lock:
                    if self._procs.get(name) is proc:
                        self._procs.pop(name, None)

            if stop_ev.is_set():
                return

            ran_for = time.monotonic() - started
            if ran_for >= HEALTHY_UPTIME_RESET_SEC:
                backoff_idx = 0
            delay = BACKOFF_STEPS_SEC[min(backoff_idx, len(BACKOFF_STEPS_SEC) - 1)]
            backoff_idx = min(backoff_idx + 1, len(BACKOFF_STEPS_SEC) - 1)
            logger.write_line(f"Service '{name}' exited (rc={rc}) after {ran_for:.1f}s; restarting in {delay:g}s...")
            with self._lock:
                svc = self._services.get(name)
                if svc is not None:
                    svc.restarts += 1
                    svc.status = "restarting"
                    svc.pid_or_id = ""
                    svc.last_error = f"exited rc={rc}, restarting in {delay:g}s"
            if stop_ev.wait(delay):
                return

    # ------------------------------------------------------------------
    # Persistent Profile Vault Helpers & Non-Destructive Reload Reconcile
    # ------------------------------------------------------------------

    collects_into = True  # `collect_app_backup_entries` takes `into`

    def collect_app_backup_entries(
        self,
        name: str,
        *,
        max_bytes: int = 256 * 1024 * 1024,
        report: dict[str, Any] | None = None,
        into: Any = None,
    ) -> tuple[dict[str, bytes], bool, str]:
        """Collect bounded persistent config/data for a registered service without stopping it.

        Returns `(entries_dict, truncated, warning_str)`. Keys are under `appdata/<name>/...`.
        With `into`, each file goes to `into[key]` as soon as it was read, and is not kept here.
        An optional report distinguishes intentional exclusions from missing required data.
        """

        clean = validate_app_name(name)
        reasons: dict[str, int] = {}
        omitted = skipped = excluded = 0

        def _issue(reason: str, *, directory: bool = False) -> None:
            nonlocal skipped, omitted
            reasons[reason] = reasons.get(reason, 0) + 1
            if directory:
                skipped += 1
            else:
                omitted += 1

        with self._lock:
            svc = self._services.get(clean)
            if svc is None:
                if report is not None:
                    report.update(complete=False, omitted_files=1, skipped_directories=0,
                                  reasons={"missing_service": 1})
                return {}, False, f"App '{clean}' disappeared during collection."
            meta_dict = svc.to_persisted_dict()
            mf = meta_dict.get("manifest")
            if not svc.bootstrap_pending and isinstance(mf, dict) and "_install_script_content" in mf:
                mf_clean = dict(mf)
                mf_clean.pop("_install_script_content", None)
                meta_dict["manifest"] = mf_clean
            adapter = svc.adapter
            persistent_dir = svc.persistent_dir

        cap = max(64 * 1024, int(max_bytes))
        entries: Any = {} if into is None else into
        meta_bytes = (json.dumps(meta_dict, indent=2) + "\n").encode("utf-8")
        entries[f"appdata/{clean}/meta.json"] = meta_bytes
        used = len(meta_bytes)
        if used > cap:
            # Keep metadata for diagnostics in general worker snapshots.
            reasons["metadata_over_limit"] = 1

        def _scan_dir(src_dir: Path, prefix: str, *, required: bool) -> None:
            nonlocal used, excluded
            # glob/rglob can suppress permission errors on an entire subtree.
            pending = [src_dir]
            while pending:
                current = pending.pop()
                try:
                    if not stat.S_ISDIR(current.lstat().st_mode):
                        _issue("invalid_directory", directory=True)
                        continue
                    children = sorted(current.iterdir())
                except FileNotFoundError:
                    if current != src_dir or required:
                        _issue("missing_directory", directory=True)
                    continue
                except OSError:
                    _issue("unreadable_directory", directory=True)
                    continue
                for p in children:
                    try:
                        before = p.lstat()
                        if stat.S_ISDIR(before.st_mode) and p.name != "__pycache__":
                            pending.append(p)
                            continue
                        if not stat.S_ISREG(before.st_mode) or p.name.endswith((".tmp", ".lock", ".sock")):
                            excluded += 1
                            continue
                        if used + before.st_size > cap:
                            _issue("size_limit")
                            continue
                        data = p.read_bytes()
                        after = p.lstat()
                    except OSError:
                        _issue("unreadable_file")
                        continue
                    if (len(data) != before.st_size or before.st_size != after.st_size
                            or before.st_mtime_ns != after.st_mtime_ns or not os.path.samestat(before, after)):
                        _issue("changed_during_read")
                        continue
                    rel = p.relative_to(src_dir).as_posix()
                    entries[f"{prefix}/{rel}"] = data
                    used += len(data)

        if adapter == "tier3_docker" and persistent_dir:
            try:
                data_dir = resolve_snap_safe_data_dir(persistent_dir, base_root=self.docker_data_root, create=False)
                _scan_dir(data_dir, f"appdata/{clean}/docker-data", required=True)
            except (ValueError, OSError, RuntimeError):
                _issue("invalid_directory", directory=True)
        else:
            svc_home = self.state_dir / "services" / clean
            _scan_dir(svc_home, f"appdata/{clean}/service-home", required=False)

        if report is not None:
            report.update(complete=not reasons, omitted_files=omitted, skipped_directories=skipped,
                          excluded_entries=excluded, reasons=reasons)
        truncated = bool({"size_limit", "metadata_over_limit"} & reasons.keys())
        warning = ""
        if reasons.keys() - {"size_limit", "metadata_over_limit"}:
            details = ", ".join(f"{n} {reason.replace('_', ' ')}" for reason, n in sorted(reasons.items()))
            warning = f"App '{clean}' collection failed ({details})."
        return (entries if into is None else {}), truncated, warning

    def restore_new_app(self, app: str, entries: dict[str, bytes]) -> int:
        """Publish one complete, unregistered volume. Never merge with a previous installation."""
        name = validate_app_name(app)
        prefix = f"appdata/{name}/"
        meta = json.loads(entries.get(prefix + "meta.json", b"{}"))
        if not isinstance(meta, dict) or meta.get("name") != name:
            raise ValueError(f"Missing or mismatched metadata for '{name}'")
        docker = meta.get("adapter") == "tier3_docker"
        if docker:
            dest = resolve_snap_safe_data_dir(str(meta.get("persistent_dir") or name), base_root=self.docker_data_root)
        else:
            dest = self.state_dir / "services" / name
            if dest.parent.is_symlink() or dest.is_symlink():
                raise ValueError(f"Invalid service home for '{name}'")
        bucket = prefix + ("docker-data/" if docker else "service-home/")
        files = {key: value for key, value in entries.items() if key.startswith(prefix) and key != prefix + "meta.json"}
        if not files or any(not key.startswith(bucket) for key in files):
            raise ValueError(f"Missing or unexpected data for '{name}'")

        def check_destination() -> None:
            if name in self._services:
                raise FileExistsError(f"'{name}' is already registered on this phone")
            if docker:
                for svc in self._services.values():
                    if svc.adapter != "tier3_docker":
                        continue
                    other = resolve_snap_safe_data_dir(svc.persistent_dir or svc.name, base_root=self.docker_data_root)
                    if dest.is_relative_to(other) or other.is_relative_to(dest):
                        raise FileExistsError(f"Restore would overlap an existing volume of '{svc.name}'")
            if dest.is_symlink() or (dest.exists() and (not dest.is_dir() or any(dest.iterdir()))):
                raise FileExistsError(f"Destination for '{name}' is not empty. Preserve and inspect it before restoring")

        with self._service_op_lock(name):
            with self._lock:
                check_destination()
            dest.parent.mkdir(parents=True, exist_ok=True)
            leftovers.sweep_folders(dest.parent, re.compile(rf"\.restore-{re.escape(name)}-[a-z0-9_]{{8}}"), min_age_sec=None)
            # A sibling directory gives us a single same-filesystem publication point.
            with tempfile.TemporaryDirectory(prefix=f".restore-{name}-", dir=dest.parent) as tmp:
                staged = Path(tmp) / "volume"
                staged.mkdir(mode=0o700)
                for key, raw in files.items():
                    parts = key[len(bucket):].split("/")
                    if any(part in ("", ".", "..") for part in parts):
                        raise ValueError("Invalid relative file name in app backup")
                    target = staged.joinpath(*parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("xb") as fh:
                        os.fchmod(fh.fileno(), 0o600)
                        fh.write(raw)
                        fh.flush()
                        os.fsync(fh.fileno())
                    # Keep read-back memory bounded on phones with large single-file volumes.
                    with target.open("rb") as check:
                        view = memoryview(raw)
                        while view:
                            chunk = check.read(min(len(view), 128 * 1024))
                            if not chunk or chunk != view[:len(chunk)]:
                                raise OSError("Restored file failed its read-back check")
                            view = view[len(chunk):]
                        if check.read(1):
                            raise OSError("Unexpected trailing content in restored file")
                with self._lock:
                    check_destination()
                    os.replace(staged, dest)
        return len(files)

    def restore_app_backup_entries(self, app_files: dict[str, bytes]) -> list[str]:
        """Atomically restore `appdata/<name>/(docker-data|service-home)/...` files within confined dirs."""
        restored: list[str] = []
        if not isinstance(app_files, dict):
            return restored

        # Map service name -> persistent_dir from current services.json / metadata
        pdir_map: dict[str, str] = {}
        with self._lock:
            for sname, svc in self._services.items():
                pdir_map[sname] = svc.persistent_dir or sname
        for key, raw in app_files.items():
            parts = key.split("/")
            if len(parts) == 3 and parts[0] == "appdata" and parts[2] == "meta.json":
                try:
                    sname = validate_app_name(parts[1])
                    meta = json.loads(raw.decode("utf-8"))
                    if isinstance(meta, dict) and meta.get("persistent_dir"):
                        pdir_map[sname] = validate_relative_subpath(str(meta["persistent_dir"]), field_name="persistent_dir")
                except (ValueError, UnicodeDecodeError):
                    pass

        noted: set[str] = set()
        for key, raw in sorted(app_files.items()):
            parts = key.split("/")
            if len(parts) < 4 or parts[0] != "appdata":
                continue
            try:
                sname = validate_app_name(parts[1])
            except ValueError:
                continue
            if sname not in noted:
                noted.add(sname)
                self.restored_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                (self.restored_dir / sname).touch(mode=0o600)
                self._sweep_app_data(sname, pdir_map.get(sname, ""))
            bucket = parts[2]
            rel_sub = "/".join(parts[3:])
            if not rel_sub or ".." in parts[3:] or any(p in {"", "."} for p in parts[3:]):
                continue

            if bucket == "docker-data":
                pdir = pdir_map.get(sname) or sname
                base_dir = resolve_snap_safe_data_dir(pdir, base_root=self.docker_data_root, create=True)
            elif bucket == "service-home":
                base_dir = (self.state_dir / "services" / sname).resolve()
                base_dir.mkdir(parents=True, exist_ok=True)
            else:
                continue

            # Reject symlinks along destination path
            cur = base_dir
            symlink_hit = False
            for seg in parts[3:]:
                cur = cur / seg
                if cur.is_symlink():
                    symlink_hit = True
                    break
            if symlink_hit:
                continue
            target = cur.resolve()
            try:
                target.relative_to(base_dir.resolve())
            except ValueError:
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            # A name of our own, because an app may write `.name.random.tmp` files itself.
            fd, tmp = tempfile.mkstemp(prefix=f".{target.name[:40]}.", suffix=leftovers.RESTORE_MARK, dir=str(target.parent))
            try:
                with os.fdopen(fd, "wb") as fh:
                    try:
                        os.fchmod(fh.fileno(), 0o600)
                    except OSError:
                        pass
                    fh.write(raw)
                    fh.flush()
                os.replace(tmp, target)
                restored.append(key)
            except OSError:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        return restored

    def reconcile_from_disk(self) -> dict[str, Any]:
        """Reload `thermal.json` and `services.json` non-destructively (keeps running apps & Docker alive)."""
        self._load_persisted_thermal()
        data = self._read_services_file()
        if data is not None:
            with self._lock:
                for item in data["services"]:
                    if not isinstance(item, dict):
                        continue
                    try:
                        name = validate_app_name(str(item.get("name") or ""))
                        adapter = str(item.get("adapter") or "")
                        if adapter not in {"tier3_docker", "tier2_debian", "tier1_termux"}:
                            continue
                        desired_state = str(item.get("desired_state") or "running")
                        existing = self._services.get(name)
                        raw_refs = item.get("secret_refs")
                        parsed_refs = [str(x).strip() for x in raw_refs if str(x).strip()] if isinstance(raw_refs, list) else []
                        if existing is not None:
                            # Preserve live running status/PID while refreshing persisted metadata
                            existing.desired_state = desired_state
                            existing.power_hold = desired_state == "stopped" and item.get("power_hold") is True
                            existing.autostart = bool(item.get("autostart", existing.autostart))
                            new_ports = validate_ports_spec(item.get("ports"))
                            new_relay = validate_allow_from(item.get("ingress_relay_from"), field_name="ingress_relay_from")
                            existing.env = validate_env_map(item.get("env"))
                            existing.ports = new_ports
                            existing.ingress_relay_from = new_relay
                            existing.secret_refs = parsed_refs
                            continue
                        initial_status = "thermal_paused" if desired_state == "thermal_paused" else "stopped"
                        self._services[name] = ManagedService(
                            name=name,
                            adapter=adapter,
                            manifest=item.get("manifest") if isinstance(item.get("manifest"), dict) else {},
                            status=initial_status,
                            ports=validate_ports_spec(item.get("ports")),
                            persistent_dir=str(item.get("persistent_dir") or name),
                            autostart=bool(item.get("autostart", True)),
                            ram_mb_reserved=max(0, int(item.get("ram_mb_reserved") or 0)),
                            max_cpus=float(item["max_cpus"]) if item.get("max_cpus") is not None else None,
                            thermal_pausable=bool(item.get("thermal_pausable", False)),
                            desired_state=desired_state,
                            chroot_path=str(item.get("chroot_path") or ""),
                            env=validate_env_map(item.get("env")),
                            bootstrap_pending=bool(item.get("bootstrap_pending", False)),
                            ingress_relay_from=validate_allow_from(
                                item.get("ingress_relay_from"), field_name="ingress_relay_from"
                            ),
                            secret_refs=parsed_refs,
                            power_hold=desired_state == "stopped" and item.get("power_hold") is True,
                        )
                        self._mark_service_mutated_locked(name)
                    except (ValueError, TypeError):
                        continue
        # Ensure any autostart + desired running service that isn't running yet gets started
        with self._lock:
            missing = [
                s for s in self._services.values()
                if s.autostart and not s.bootstrap_pending and s.desired_state == "running" and s.status == "stopped"
            ]
            to_start = [s.name for s in missing]
            if self._starting:  # the worker still starts its apps: these take their turn, databases first
                for svc in missing:
                    self._await_start_locked(svc)
                to_start = []
        for name in to_start:
            op_lock = self._service_op_lock(name)
            if not op_lock.acquire(timeout=APP_BUSY_WAIT_SEC):
                continue  # somebody deploys, starts or removes it right now
            try:
                with self._lock:
                    svc = self._services.get(name)
                    wanted = svc is not None and svc.desired_state == "running" and svc.status == "stopped"
                if wanted:
                    self._start_service_internal(name)
            except Exception as exc:
                LOG.warning("Post-reload reconcile start failed for '%s': %s", name, exc)
            finally:
                op_lock.release()
        return {"reconciled": True, "services": self.list_services()}
