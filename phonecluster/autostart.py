"""Make a worker start again after a reboot on plain Linux phones and boards.

Termux (Termux:Boot) and Ubuntu Touch (`06_ubuntu_touch_node_setup.sh --boot-only`) have their own paths in
`pc join`. Everything else with systemd gets a `systemd --user` service here; OpenRC systems
(postmarketOS, Alpine) need root for /etc/init.d, so `pc join` prints the one command to run and
`pc ssh-setup` runs it.
"""

from __future__ import annotations

import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

UNIT_NAME = "phonecluster-worker.service"
_NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def _run(argv: list[str], **kw: Any) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, **kw)


def init_system() -> str:
    if Path("/run/systemd/system").is_dir():
        return "systemd"
    if Path("/run/openrc").is_dir() or shutil.which("rc-service"):
        return "openrc"
    return ""


def boot_setup_disabled() -> str:
    """Why boot setup is skipped here ('' = go ahead). Sandboxes and tests must never touch the real user's services."""
    if os.environ.get("PHONECLUSTER_NO_BOOT_SETUP") == "1":
        return "PHONECLUSTER_NO_BOOT_SETUP=1"
    try:
        real_home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    except (KeyError, OSError):
        return "unknown user"
    if Path.home().resolve() != real_home:
        return "HOME is not this user's home folder"
    return ""


def systemd_user_unit(repo_root: Path, node_id: str, port: int, python: str = "") -> str:
    if not _NODE_RE.fullmatch(node_id):
        raise ValueError(f"Invalid node id {node_id!r}")
    if not 1 <= int(port) <= 65535:
        raise ValueError(f"Invalid port {port!r}")
    py = python or sys.executable or "/usr/bin/python3"
    root = str(Path(repo_root).resolve())
    for value in (py, root):
        if any(ch in value for ch in "\n\r\"'\\ %$`"):
            raise ValueError(f"Unsupported characters in {value!r}")
    cfg = f"{root}/config/cluster.json"
    return "\n".join([
        "# Written by PhoneCluster (pc join). Starts this phone's worker at boot.",
        "[Unit]",
        "Description=PhoneCluster worker",
        "After=network-online.target",
        "",
        "[Service]",
        f"Environment=PHONECLUSTER_CONFIG={cfg}",
        f"WorkingDirectory={root}",
        f"ExecStart={py} {root}/phonecluster_cli.py --config {cfg} worker --node-id {node_id} --bind 0.0.0.0 --port {int(port)}",
        "Restart=on-failure",
        "RestartSec=5",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ])


def install_systemd_user_worker(repo_root: Path, node_id: str, port: int, *, run: Runner = _run,
                                stop_pid_file: Path | None = None) -> dict[str, Any]:
    """Write, enable and start the `systemd --user` worker service. Returns {ok, message, linger}."""
    why = boot_setup_disabled()
    if why:
        return {"ok": False, "message": f"skipped ({why})", "linger": None}
    if not shutil.which("systemctl") or run(["systemctl", "--user", "show-environment"]).returncode != 0:
        return {"ok": False, "message": "no systemd user session here", "linger": None}
    unit_dir = Path.home() / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    (unit_dir / UNIT_NAME).write_text(systemd_user_unit(repo_root, node_id, port), encoding="utf-8")
    if stop_pid_file is not None:
        _stop_background_worker(stop_pid_file)
    for argv in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", UNIT_NAME],
                 ["systemctl", "--user", "restart", UNIT_NAME]):
        res = run(argv)
        if res.returncode != 0:
            return {"ok": False, "message": f"{' '.join(argv)}: {(res.stderr or res.stdout).strip()[:200]}",
                    "linger": None}
    user = pwd.getpwuid(os.getuid()).pw_name
    linger = False
    chk = run(["loginctl", "show-user", user, "--property=Linger", "--value"]) if shutil.which("loginctl") else None
    if chk is not None and chk.returncode == 0 and chk.stdout.strip() == "yes":
        linger = True
    elif shutil.which("loginctl") and run(["loginctl", "enable-linger", user]).returncode == 0:
        linger = True
    return {"ok": True, "message": f"systemd --user service {UNIT_NAME} enabled", "linger": linger, "user": user}


def _stop_background_worker(pid_file: Path) -> None:
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "ignore")
    except OSError:
        return
    if pid > 1 and "phonecluster" in cmdline:
        try:
            os.kill(pid, 15)
        except OSError:
            pass
    pid_file.unlink(missing_ok=True)


def openrc_boot_command(repo_root: Path, node_id: str, port: int, *, docker: bool = False) -> str:
    """The root command that installs the OpenRC service (postmarketOS, Alpine)."""
    if not _NODE_RE.fullmatch(node_id):
        raise ValueError(f"Invalid node id {node_id!r}")
    root = str(Path(repo_root).resolve())
    elevate = "doas" if shutil.which("doas") and not shutil.which("sudo") else "sudo"
    return (f"{elevate} sh {root}/scripts/09_postmarketos_node_setup.sh --node-id {node_id} --port {int(port)} "
            f"--repo-dir {root}" + ("" if docker else " --no-docker"))
