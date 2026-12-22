"""Make a worker start again after a reboot on plain Linux phones and boards.

Termux (Termux:Boot) and Ubuntu Touch (`06_ubuntu_touch_node_setup.sh --boot-only`) have their own paths in
`pc join`. Everything else with systemd gets a `systemd --user` service here; OpenRC systems
(postmarketOS, Alpine) need root for /etc/init.d, so `pc join` prints the one command to run and
`pc ssh-setup` runs it.

The Master's own worker takes the same path: `03_sync_cluster.sh` runs `python3 -m phonecluster.autostart ensure`.
"""

from __future__ import annotations

import argparse
import os
import pwd
import re
import shutil
import subprocess
import sys
import time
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


def systemd_user_unit(repo_root: Path, node_id: str, port: int | None, python: str = "",
                      config: Path | None = None) -> str:
    """The unit text. With `port=None` the worker reads its port from the config at every start."""
    if not _NODE_RE.fullmatch(node_id):
        raise ValueError(f"Invalid node id {node_id!r}")
    if port is not None and not 1 <= int(port) <= 65535:
        raise ValueError(f"Invalid port {port!r}")
    py = python or sys.executable or "/usr/bin/python3"
    root = str(Path(repo_root).resolve())
    cfg = os.path.abspath(config) if config is not None else f"{root}/config/cluster.json"
    for value in (py, root, cfg):
        if any(ch in value for ch in "\n\r\"'\\ %$`"):
            raise ValueError(f"Unsupported characters in {value!r}")
    return "\n".join([
        "# Written by PhoneCluster (pc join, pc sync). Starts this device's worker at boot.",
        "[Unit]",
        "Description=PhoneCluster worker",
        "After=network-online.target",
        "",
        "[Service]",
        f"Environment=PHONECLUSTER_CONFIG={cfg}",
        f"WorkingDirectory={root}",
        f"ExecStart={py} {root}/phonecluster_cli.py --config {cfg} worker --node-id {node_id} --bind 0.0.0.0"
        + (f" --port {int(port)}" if port is not None else ""),
        "Restart=on-failure",
        "RestartSec=5",
        "",
        "[Install]",
        "WantedBy=default.target",
        "",
    ])


def install_systemd_user_worker(repo_root: Path, node_id: str, port: int | None, *, run: Runner = _run,
                                stop_pid_file: Path | None = None, config: Path | None = None) -> dict[str, Any]:
    """Write, enable and start the `systemd --user` worker service. Returns {ok, message, linger}."""
    why = boot_setup_disabled()
    if why:
        return {"ok": False, "message": f"skipped ({why})", "linger": None}
    if not shutil.which("systemctl") or run(["systemctl", "--user", "show-environment"]).returncode != 0:
        return {"ok": False, "message": "no systemd user session here", "linger": None}
    unit = systemd_user_unit(repo_root, node_id, port, config=config)
    unit_dir = Path.home() / ".config" / "systemd" / "user"
    unit_dir.mkdir(parents=True, exist_ok=True)
    (unit_dir / UNIT_NAME).write_text(unit, encoding="utf-8")
    if stop_pid_file is not None:
        _stop_background_worker(stop_pid_file)
    for argv in (["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", UNIT_NAME],
                 ["systemctl", "--user", "restart", UNIT_NAME]):
        res = run(argv)
        if res.returncode != 0:
            return {"ok": False, "message": f"{' '.join(argv)}: {(res.stderr or res.stdout).strip()[:200]}",
                    "linger": None}
    user = pwd.getpwuid(os.getuid()).pw_name
    return {"ok": True, "message": f"systemd --user service {UNIT_NAME} enabled", "linger": ensure_linger(user, run=run),
            "user": user}


def ensure_linger(user: str, *, run: Runner = _run) -> bool:
    """Let the user's services run without a login, so they start at boot. False when that needs a sudo password."""
    if not shutil.which("loginctl"):
        return False
    chk = run(["loginctl", "show-user", user, "--property=Linger", "--value"])
    if chk.returncode == 0 and chk.stdout.strip() == "yes":
        return True
    if run(["loginctl", "enable-linger", user]).returncode == 0:
        return True
    # logind normally allows this, but not where polkit is missing or stricter. -n: sudo never prompts here.
    return bool(shutil.which("sudo")) and run(["sudo", "-n", "loginctl", "enable-linger", user]).returncode == 0


def _service_settled(run: Runner, seconds: float = 2.0) -> bool:
    """Whether the service stays up: a worker that cannot start (port taken, bad config) exits within a moment."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        time.sleep(0.4)
        if run(["systemctl", "--user", "is-active", UNIT_NAME]).stdout.strip() != "active":
            return False
    return True


def _missing_groups(run: Runner) -> list[str]:
    """Groups this shell has but the service lacks: a service keeps the groups its user had when systemd started it."""
    try:
        pid = int(run(["systemctl", "--user", "show", UNIT_NAME, "--property=MainPID", "--value"]).stdout.strip())
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        have = {int(g) for g in re.search(r"^Groups:(.*)$", status, re.M).group(1).split()}  # type: ignore[union-attr]
        import grp

        return sorted(grp.getgrgid(g).gr_name for g in set(os.getgroups()) - have - {os.getgid()})
    except (AttributeError, KeyError, OSError, ValueError):
        return []


def ensure_master_worker(repo_root: Path, node_id: str, config: Path, *, run: Runner = _run) -> dict[str, Any]:
    """Start the Master's own worker as a service that also starts at boot. Returns {ok, notes}.

    Not ok means nothing was left behind and the caller should start the worker the plain way.
    """
    from .telemetry import detect_os_environment, is_ubuntu_touch_os

    if "com.termux" in os.environ.get("PREFIX", "") or is_ubuntu_touch_os(detect_os_environment()):
        return {"ok": False, "notes": []}  # their setup scripts install the boot start
    if boot_setup_disabled():
        return {"ok": False, "notes": []}
    if os.geteuid() == 0 and os.environ.get("SUDO_USER", "root") != "root":
        return {"ok": False, "notes": [f"Not set up to start at boot, because this ran with sudo. Run it again without it: pc sync --node {node_id}"]}
    init = init_system()
    if init == "openrc":
        if Path("/etc/init.d/phonecluster-worker").exists():
            return {"ok": False, "notes": []}
        return {"ok": False, "notes": [f"To start this worker at boot too, run once: {openrc_boot_command(repo_root, node_id, None)}"]}
    if init != "systemd":
        return {"ok": False, "notes": []}
    try:
        res = install_systemd_user_worker(repo_root, node_id, None, run=run, config=config)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        res = {"ok": False, "message": str(exc)}
    if res["ok"] and not _service_settled(run):
        res = {"ok": False, "message": f"the service stopped right away (see: journalctl --user -u {UNIT_NAME} -n 20)"}
    if not res["ok"]:
        if (Path.home() / ".config" / "systemd" / "user" / UNIT_NAME).is_file():
            run(["systemctl", "--user", "disable", "--now", UNIT_NAME])  # or it would fight the plain worker for the port
        return {"ok": False, "notes": [f"This worker will not start by itself after a reboot: {res['message']}"]}
    notes = ["It starts again after a reboot." if res["linger"] else linger_note(res["user"])]
    missing = _missing_groups(run)
    if missing:
        notes.append(f"Restart this computer once: the worker does not have your new group(s) yet ({', '.join(missing)}).")
    return {"ok": True, "notes": notes}


def linger_note(user: str) -> str:
    return f"One step left, or it will not start after a reboot until {user} logs in. Run once: sudo loginctl enable-linger {user}"


def boot_status(node_id: str, *, system_dir: Path = Path("/etc/systemd/system"),
                linger_dir: Path = Path("/var/lib/systemd/linger")) -> dict[str, str]:
    """Whether this machine's own worker starts at boot: {state: ok | linger | missing | unknown, user}. Changes nothing."""
    from .telemetry import detect_os_environment, is_ubuntu_touch_os

    if boot_setup_disabled() or init_system() != "systemd" or is_ubuntu_touch_os(detect_os_environment()):
        return {"state": "unknown", "user": ""}
    user = pwd.getpwuid(os.getuid()).pw_name

    def enabled(unit_dir: Path, target: str) -> bool:
        try:
            text = (unit_dir / UNIT_NAME).read_text(encoding="utf-8")
            return (unit_dir / f"{target}.wants" / UNIT_NAME).is_symlink() and f"--node-id {node_id} " in text
        except OSError:
            return False

    if enabled(system_dir, "multi-user.target"):  # scripts/setup_pi_master.sh
        return {"state": "ok", "user": user}
    if not enabled(Path.home() / ".config" / "systemd" / "user", "default.target"):
        return {"state": "missing", "user": user}
    return {"state": "ok" if (linger_dir / user).exists() else "linger", "user": user}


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


def openrc_boot_command(repo_root: Path, node_id: str, port: int | None, *, docker: bool = False) -> str:
    """The root command that installs the OpenRC service (postmarketOS, Alpine)."""
    if not _NODE_RE.fullmatch(node_id):
        raise ValueError(f"Invalid node id {node_id!r}")
    root = str(Path(repo_root).resolve())
    elevate = "doas" if shutil.which("doas") and not shutil.which("sudo") else "sudo"
    return (f"{elevate} sh {root}/scripts/09_postmarketos_node_setup.sh --node-id {node_id} "
            + (f"--port {int(port)} " if port is not None else "") + f"--repo-dir {root}" + ("" if docker else " --no-docker"))


def main(argv: list[str] | None = None) -> int:
    """Used by scripts/03_sync_cluster.sh. Exit 0: the service runs the worker. Exit 3: start it the plain way."""
    ap = argparse.ArgumentParser(prog="python3 -m phonecluster.autostart")
    sub = ap.add_subparsers(dest="action", required=True)
    p = sub.add_parser("ensure", help="run this Master's worker as a service that starts at boot")
    p.add_argument("--node-id", required=True)
    p.add_argument("--repo-dir", required=True)
    p.add_argument("--config", required=True)
    sub.add_parser("linger", help="let an existing worker service start before anyone logs in")
    args = ap.parse_args(argv)
    if args.action == "linger":
        user = pwd.getpwuid(os.getuid()).pw_name
        if not boot_setup_disabled() and not ensure_linger(user):
            print(f"  {linger_note(user)}")
        return 0
    res = ensure_master_worker(Path(args.repo_dir), args.node_id, Path(args.config))
    for note in res["notes"]:
        print(f"  {note}")
    return 0 if res["ok"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
