"""Zero-Config SSH & Tier 2 Chroot Helper (`pc ssh <node>`).

Resolves active reachable SSH endpoints via `controller.transport.control_ssh_endpoint(node)`
(supporting USB `/30` AND `FALLBACK_WIFI_ONLY`), strictly validates every SSH alias,
host, user, port, `via_master`, and chroot path against OpenSSH option/config injection,
and atomically writes `0600` `~/.ssh/config.d/phonecluster` without following symlinks.

Zero pip dependencies (Python 3.9+ stdlib only). Non-root safe (zero `sudo`).
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .config import validate_chroot_path, validate_node_id
from .ssh_host_keys import known_hosts_path, ssh_options, ssh_settings
from .state_vault import _atomic_write_bytes

DEFAULT_CHROOT_PATH = "/data/local/debian"
_ALIAS_OR_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_ALIAS_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]{0,32}$")
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_VIA_MASTER_RE = re.compile(r"^([A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+(:[0-9]{1,5})?$")
_INCLUDE_CONFIG_D_RE = re.compile(
    r"^\s*Include\s+(?:.*\s)?(?:~/\.ssh/)?config\.d/(?:\*|phonecluster)(?:\s|$)",
    re.IGNORECASE,
)


def _has_unsafe_raw_chars(raw: str) -> bool:
    return any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw)


def validate_ssh_alias(alias: str) -> str:
    """Strictly validate an SSH Host alias (`^[A-Za-z0-9._-]{1,64}$`, no leading `-` or whitespace)."""
    if not isinstance(alias, str) or not alias or _has_unsafe_raw_chars(alias):
        raise ValueError(f"Invalid SSH alias {alias!r}: empty or contains whitespace/control characters")
    if alias.startswith("-") or not _ALIAS_OR_USER_RE.fullmatch(alias):
        raise ValueError(
            f"Invalid SSH alias {alias!r} (must match ^[A-Za-z0-9._-]{{1,64}}$ and not start with '-')"
        )
    return alias


def validate_ssh_user(user: str) -> str:
    """Strictly validate an optional SSH username (`^[A-Za-z0-9._-]{1,64}$`, no leading `-`)."""
    if user is None or user == "":
        return ""
    if not isinstance(user, str) or _has_unsafe_raw_chars(user):
        raise ValueError(f"Invalid SSH user {user!r}: contains whitespace/control characters")
    if user.startswith("-") or not _ALIAS_OR_USER_RE.fullmatch(user):
        raise ValueError(
            f"Invalid SSH user {user!r} (must match ^[A-Za-z0-9._-]{{1,64}}$ and not start with '-')"
        )
    return user


def validate_ssh_host(host: str) -> str:
    """Strictly validate an SSH target host (IPv4, IPv6, or hostname `^[A-Za-z0-9.-]{1,253}$`)."""
    if not isinstance(host, str) or not host or _has_unsafe_raw_chars(host):
        raise ValueError(f"Invalid SSH host {host!r}: empty or contains whitespace/control characters")
    clean = host[1:-1] if (host.startswith("[") and host.endswith("]")) else host
    if not clean or clean.startswith("-") or "%" in clean:
        raise ValueError(f"Invalid SSH host {host!r}")
    try:
        addr = ipaddress.ip_address(clean)
        return str(addr)
    except ValueError:
        pass
    if not _HOSTNAME_RE.fullmatch(clean) or ".." in clean or clean.startswith(".") or clean.endswith("-"):
        raise ValueError(f"Invalid SSH hostname {host!r}")
    return clean


def validate_ssh_port(port: Any) -> int:
    """Strictly validate an SSH TCP port integer (`1..65535`)."""
    if isinstance(port, bool):
        raise ValueError("SSH port must be an integer, not a boolean")
    try:
        p = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid SSH port {port!r}") from exc
    if not (1 <= p <= 65535):
        raise ValueError(f"SSH port must be between 1 and 65535 (got {p})")
    return p


def validate_via_master(via_master: str) -> str:
    """Strictly validate `--via-master` jump spec (`^([A-Za-z0-9._-]+@)?[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)."""
    if not isinstance(via_master, str) or not via_master or _has_unsafe_raw_chars(via_master):
        raise ValueError(f"Invalid via_master jump spec {via_master!r}")
    if not _VIA_MASTER_RE.fullmatch(via_master):
        raise ValueError(
            f"Invalid via_master jump spec {via_master!r} (expected [user@]host[:port])"
        )
    rest = via_master
    if "@" in rest:
        user_part, rest = rest.split("@", 1)
        validate_ssh_user(user_part)
    if ":" in rest:
        host_part, port_part = rest.rsplit(":", 1)
        validate_ssh_host(host_part)
        validate_ssh_port(port_part)
    else:
        validate_ssh_host(rest)
    return via_master


def validate_chroot_dir(path: str) -> str:
    """Strictly validate a Tier 2 chroot path (no control chars, whitespace, `..`, or `/`)."""
    if not isinstance(path, str) or not path or _has_unsafe_raw_chars(path):
        raise ValueError(f"Invalid chroot path {path!r}")
    clean = validate_chroot_path(path)
    if not clean:
        raise ValueError("chroot path cannot be empty")
    return clean


def _resolve_node_ssh_endpoint(
    controller: Any,
    node: Any,
    *,
    plane: str = "auto",
) -> tuple[str, int, str]:
    """Resolve active `(host, ssh_port, active_plane)` via `controller.transport.control_ssh_endpoint`."""
    clean_plane = str(plane or "auto").strip().lower()
    if clean_plane not in {"auto", "usb", "wifi"}:
        raise ValueError(f"Invalid plane {plane!r} (expected 'auto', 'usb', or 'wifi')")
    transport = getattr(controller, "transport", None)
    if transport is not None and callable(getattr(transport, "control_ssh_endpoint", None)):
        if clean_plane == "auto":
            try:
                host, port, active_plane = transport.control_ssh_endpoint(node)
            except TypeError:
                host, port, active_plane = transport.control_ssh_endpoint(node, clean_plane)
        else:
            host, port, active_plane = transport.control_ssh_endpoint(node, clean_plane)
    else:
        host = str(getattr(node, "host", ""))
        port = int(getattr(node, "ssh_port", 8022))
        active_plane = "wifi"
    return validate_ssh_host(str(host)), validate_ssh_port(port), str(active_plane)


def _get_node_and_list(controller: Any, node_id: str | None = None) -> tuple[Any | None, list[Any]]:
    lock = getattr(controller, "config_lock", None)
    if lock is not None:
        with lock:
            if node_id is not None:
                return controller.config.get_node(node_id), []
            return None, list(controller.config.nodes)
    if node_id is not None:
        return controller.config.get_node(node_id), []
    return None, list(controller.config.nodes)


def _build_chroot_remote_command(chroot_dir: str, remote_cmd: list[str] | str | None = None) -> str:
    """Build a strictly `shlex.quote`-escaped non-sudo Tier 2 chroot entry command."""
    q_dir = shlex.quote(validate_chroot_dir(chroot_dir))
    env_args = (
        "/usr/bin/env -i HOME=/root TERM=\"${TERM:-xterm-256color}\" "
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    if remote_cmd:
        if isinstance(remote_cmd, list):
            if any("\x00" in str(a) for a in remote_cmd):
                raise ValueError("remote_cmd cannot contain NUL bytes")
            inner_cmd = " ".join(shlex.quote(str(a)) for a in remote_cmd)
        else:
            raw_cmd = str(remote_cmd)
            if "\x00" in raw_cmd:
                raise ValueError("remote_cmd cannot contain NUL bytes")
            inner_cmd = raw_cmd
        inner_shell = f"/bin/sh -lc {shlex.quote(inner_cmd)}"
    else:
        inner_shell = "/bin/sh -lc 'if [ -x /bin/bash ]; then exec /bin/bash -l; else exec /bin/sh -l; fi'"

    chroot_exec_cmd = f"chroot {q_dir} {env_args} {inner_shell}"
    return (
        f"if [ \"$(id -u)\" -eq 0 ]; then exec {chroot_exec_cmd}; "
        f"else exec su -c {shlex.quote(chroot_exec_cmd)}; fi"
    )


def build_ssh_command(
    controller: Any,
    node_id: str,
    *,
    chroot: bool = False,
    via_master: str | None = None,
    plane: str = "auto",
    remote_cmd: list[str] | str | None = None,
    ssh_bin: str = "ssh",
    chroot_path: str | None = None,
) -> list[str]:
    """Build a safe `shell=False` SSH argv list for `node_id` using its active control endpoint."""
    clean_id = validate_node_id(node_id)
    if not isinstance(ssh_bin, str) or not ssh_bin or _has_unsafe_raw_chars(ssh_bin) or ssh_bin.startswith("-"):
        raise ValueError(f"Invalid ssh_bin {ssh_bin!r}")

    node, _ = _get_node_and_list(controller, clean_id)
    host, ssh_port, _active_plane = _resolve_node_ssh_endpoint(controller, node, plane=plane)
    user = validate_ssh_user(str(getattr(node, "ssh_user", "") or ""))

    argv: list[str] = [
        ssh_bin,
        "-p",
        str(ssh_port),
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=30",
        "-o",
        "ServerAliveCountMax=3",
    ]

    if via_master is not None and via_master != "":
        clean_via = validate_via_master(via_master)
        # Prevent Master self-jump loop when user invokes with --via-master against master node
        if str(getattr(node, "role", "worker")) != "master":
            argv.extend(["-J", clean_via])

    if chroot:
        argv.append("-t")

    argv.extend(ssh_options(clean_id, known_hosts_path(getattr(controller, "config", None))))
    target = f"{user}@{host}" if user else host
    argv.append(target)

    if chroot:
        raw_cpath = chroot_path if chroot_path is not None else (getattr(node, "chroot_path", "") or DEFAULT_CHROOT_PATH)
        argv.append(_build_chroot_remote_command(str(raw_cpath), remote_cmd=remote_cmd))
    elif remote_cmd:
        if isinstance(remote_cmd, list):
            for arg in remote_cmd:
                s_arg = str(arg)
                if "\x00" in s_arg:
                    raise ValueError("remote_cmd cannot contain NUL bytes")
                argv.append(s_arg)
        else:
            raw_cmd = str(remote_cmd)
            if "\x00" in raw_cmd:
                raise ValueError("remote_cmd cannot contain NUL bytes")
            argv.append(raw_cmd)

    return argv


def run_ssh_session(
    controller: Any,
    node_id: str,
    *,
    chroot: bool = False,
    via_master: str | None = None,
    plane: str = "auto",
    remote_cmd: list[str] | str | None = None,
    runner: Any | None = None,
) -> int:
    """Execute an interactive or one-shot SSH session (`shell=False`) and return exit code."""
    argv = build_ssh_command(
        controller,
        node_id,
        chroot=chroot,
        via_master=via_master,
        plane=plane,
        remote_cmd=remote_cmd,
    )
    run_fn = runner if runner is not None else subprocess.run
    res = run_fn(argv, shell=False)
    return int(getattr(res, "returncode", 0))


def render_ssh_config(
    controller: Any,
    *,
    via_master: str | None = None,
    alias_prefix: str = "pc-",
) -> str:
    """Render an injection-safe OpenSSH config block for all configured cluster nodes."""
    if not isinstance(alias_prefix, str) or _has_unsafe_raw_chars(alias_prefix):
        raise ValueError(f"Invalid alias_prefix {alias_prefix!r}")
    if alias_prefix.startswith("-") or not _ALIAS_PREFIX_RE.fullmatch(alias_prefix):
        raise ValueError(f"Invalid alias_prefix {alias_prefix!r}")

    clean_via = ""
    if via_master is not None and via_master != "":
        clean_via = validate_via_master(via_master)

    _, nodes = _get_node_and_list(controller)
    lines: list[str] = [
        "# Managed by PhoneCluster (`pc ssh --write-ssh-config`).",
        "# Do not edit manually; re-run `pc ssh --write-ssh-config` to refresh.",
        "",
    ]

    for node in nodes:
        nid = validate_node_id(str(getattr(node, "id", "")))
        alias = validate_ssh_alias(f"{alias_prefix}{nid}")
        host, ssh_port, active_plane = _resolve_node_ssh_endpoint(controller, node, plane="auto")
        user = validate_ssh_user(str(getattr(node, "ssh_user", "") or ""))
        role = str(getattr(node, "role", "worker"))
        tier = int(getattr(node, "tier", 0) or 0)

        lines.append(f"# node={nid} role={role} tier={tier} plane={active_plane}")
        lines.append(f"Host {alias}")
        lines.append(f"    HostName {host}")
        lines.append(f"    Port {ssh_port}")
        if user:
            lines.append(f"    User {user}")
        if clean_via and role != "master":
            lines.append(f"    ProxyJump {clean_via}")
        # With a jump host the config is for another computer, which does not have this file.
        for name, value in [] if clean_via else ssh_settings(nid, known_hosts_path(getattr(controller, "config", None))):
            lines.append(f"    {name} {value}")
        lines.append("    ServerAliveInterval 30")
        lines.append("    ServerAliveCountMax 3")
        lines.append("")

    return "\n".join(lines)


def _check_ssh_config_include(ssh_config_path: Path) -> bool:
    """Return True if `~/.ssh/config` contains an active `Include config.d/*` (or phonecluster) directive."""
    if not ssh_config_path.exists() or ssh_config_path.is_symlink() or not ssh_config_path.is_file():
        return False
    try:
        content = ssh_config_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _INCLUDE_CONFIG_D_RE.match(stripped):
            return True
    return False


def write_ssh_config(
    controller: Any,
    *,
    ssh_dir: Path | str | None = None,
    via_master: str | None = None,
    alias_prefix: str = "pc-",
) -> dict[str, Any]:
    """Atomically write `0600` `~/.ssh/config.d/phonecluster` (refusing symlinks) and check Include."""
    base_dir = Path(ssh_dir).expanduser() if ssh_dir is not None else (Path.home() / ".ssh")
    if base_dir.is_symlink():
        raise ValueError(f"Refusing to use symlinked SSH directory: {base_dir}")
    config_d = base_dir / "config.d"
    if config_d.is_symlink():
        raise ValueError(f"Refusing to use symlinked SSH config.d directory: {config_d}")
    target_file = config_d / "phonecluster"
    if target_file.is_symlink():
        raise ValueError(f"Refusing to overwrite symlinked SSH config file: {target_file}")

    rendered = render_ssh_config(controller, via_master=via_master, alias_prefix=alias_prefix)
    base_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(base_dir), 0o700)
    except OSError:
        pass
    config_d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(config_d), 0o700)
    except OSError:
        pass

    _atomic_write_bytes(target_file, rendered.encode("utf-8"), mode=0o600)

    main_cfg = base_dir / "config"
    include_configured = _check_ssh_config_include(main_cfg)
    warning = ""
    if not include_configured:
        warning = (
            f"OpenSSH config '{main_cfg}' does not include 'config.d/*'. "
            f"Add 'Include config.d/*' at the top of '{main_cfg}' to enable `ssh {alias_prefix}<node>`."
        )

    hosts_written = [
        line.split(None, 1)[1].strip()
        for line in rendered.splitlines()
        if line.startswith("Host ")
    ]
    return {
        "ok": True,
        "path": str(target_file),
        "mode": "0600",
        "hosts_written": hosts_written,
        "include_configured": include_configured,
        "ssh_config_path": str(main_cfg),
        "warning": warning,
    }
