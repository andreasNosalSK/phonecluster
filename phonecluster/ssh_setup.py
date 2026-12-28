"""`pc ssh-setup user@phone`: set up a Linux phone or board over SSH in one command.

For phones the Master reaches over SSH rather than ADB: postmarketOS, Mobian, Droidian, Manjaro ARM,
Ubuntu Touch with SSH on, a Raspberry Pi or an old laptop. Like `pc adb setup` it:

1. logs in and identifies the system (package manager, init system, user, address);
2. installs what is missing (bash, Python, OpenSSL, tar) with apk, apt, dnf or pacman, asking for
   the sudo/doas password on this terminal when it needs one;
3. copies the Master's own PhoneCluster code over (checked by SHA-256 on the phone);
4. pairs the phone with a one-time PIN sent on the setup script's stdin (never argv, never a file);
5. makes the worker start at boot (systemd --user via `pc join`, or the OpenRC service on
   postmarketOS/Alpine) and checks it answers over pinned TLS.

The worker never runs as root: logging in as root is refused.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .adb_setup import (
    DEFAULT_WORKER_PORT_ON_PHONE,
    AdbSetupError,
    ProgressFn,
    _node_healthy,
    _PairingWindow,
    _validate_android_path,
    build_code_bundle,
    drive_shell_setup,
    render_phone_setup_script,
)
from .config import ClusterConfig, NodeConfig, load_config, normalize_host, resolve_config_path, save_config, validate_host

_TARGET_RE = re.compile(r"^(?:([a-z_][a-z0-9_.-]{0,31})@)?([A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[[0-9A-Fa-f:.]+\])$")
_KV_RE = re.compile(r"^([a-z0-9_]{1,32})=(.{0,300})$")
SSH_TAG_PREFIX = "ssh-host:"
REQUIRED_TOOLS = ("bash", "python3", "openssl", "tar")

# Read-only facts about the phone, printed as key=value lines. POSIX sh only (no bash yet).
PROBE_SCRIPT = r"""#pc-probe
if [ -r /etc/os-release ]; then . /etc/os-release; fi
echo "os_id=${ID:-}"
echo "os_like=${ID_LIKE:-}"
echo "os_name=${PRETTY_NAME:-}"
if [ -f /etc/system-image/channel.ini ] || [ -f /etc/ubuntu-build ]; then echo "ut=1"; fi
echo "user=$(id -un)"
echo "uid=$(id -u)"
echo "home=$HOME"
for c in bash python3 openssl tar sudo doas systemctl rc-service apk apt-get dnf pacman loginctl; do
  if command -v "$c" >/dev/null 2>&1; then echo "has_$(echo "$c" | tr '-' '_')=1"; fi
done
if [ -d /run/systemd/system ]; then echo "init=systemd"; elif [ -d /run/openrc ]; then echo "init=openrc"; fi
ip4="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)"
echo "ip=${ip4}"
"""

# On Debian: if the phone went off during an installation, apt refuses all work until dpkg has finished it.
PACKAGE_COMMANDS = {
    "alpine": "apk add bash python3 openssl tar ca-certificates",
    "debian": "sh -c 'export DEBIAN_FRONTEND=noninteractive; dpkg --force-confdef --force-confold --configure -a; apt-get update && apt-get install -y bash python3 openssl tar ca-certificates'",
    "fedora": "dnf install -y bash python3 openssl tar ca-certificates",
    "arch": "pacman -S --needed --noconfirm bash python openssl tar ca-certificates",
}
DOCKER_COMMANDS = {
    "debian": "sh -c 'export DEBIAN_FRONTEND=noninteractive; dpkg --force-confdef --force-confold --configure -a; apt-get install -y docker.io && usermod -aG docker {user}'",
    "fedora": "sh -c 'dnf install -y moby-engine && systemctl enable --now docker && usermod -aG docker {user}'",
    "arch": "sh -c 'pacman -S --needed --noconfirm docker && systemctl enable --now docker && usermod -aG docker {user}'",
}


@dataclass
class LinuxPhoneInfo:
    target: str
    host: str
    os_id: str = ""
    os_like: str = ""
    os_name: str = ""
    family: str = "unknown"  # alpine | debian | fedora | arch | ubuntu-touch | unknown
    user: str = ""
    uid: int = -1
    home: str = ""
    init: str = ""
    ip: str = ""
    has: set[str] = field(default_factory=set)

    @property
    def missing(self) -> list[str]:
        return [t for t in REQUIRED_TOOLS if t not in self.has]

    @property
    def elevate(self) -> str:
        if self.uid == 0:
            return ""
        if "sudo" in self.has:
            return "sudo"
        if "doas" in self.has:
            return "doas"
        return "-"

    @property
    def label(self) -> str:
        return self.os_name or self.os_id or self.family


def parse_target(target: str) -> tuple[str, str, str]:
    """`user@host` or `host` -> (target, user, host). Refuses anything that could become an ssh option."""
    clean = str(target or "").strip()
    m = _TARGET_RE.fullmatch(clean)
    if not m:
        raise ValueError(f"Expected user@phone-address (for example user@192.168.1.60), got {target!r}")
    return clean, m.group(1) or "", m.group(2).strip("[]")


def classify(kv: dict[str, str]) -> str:
    os_id = kv.get("os_id", "").lower()
    like = kv.get("os_like", "").lower().split()
    if kv.get("ut") == "1" or os_id in {"ubuntu-touch", "ubports"}:
        return "ubuntu-touch"
    if os_id in {"alpine", "postmarketos", "pmos"} or "alpine" in like:
        return "alpine"
    if os_id in {"debian", "ubuntu", "mobian", "droidian", "raspbian", "kali", "pureos"} or "debian" in like or "ubuntu" in like:
        return "debian"
    if os_id in {"fedora", "centos", "rhel", "rocky", "almalinux"} or "fedora" in like or "rhel" in like:
        return "fedora"
    if os_id in {"arch", "archarm", "manjaro", "manjaro-arm", "endeavouros"} or "arch" in like:
        return "arch"
    return "unknown"


def parse_probe(target: str, host: str, text: str) -> LinuxPhoneInfo:
    kv: dict[str, str] = {}
    for line in (text or "").splitlines():
        m = _KV_RE.fullmatch(line.strip())
        if m:
            kv[m.group(1)] = m.group(2).strip()
    info = LinuxPhoneInfo(target=target, host=host)
    info.os_id, info.os_like, info.os_name = kv.get("os_id", ""), kv.get("os_like", ""), kv.get("os_name", "").strip('"')
    info.family = classify(kv)
    info.user, info.home, info.init = kv.get("user", ""), kv.get("home", ""), kv.get("init", "")
    try:
        info.uid = int(kv.get("uid", "-1"))
    except ValueError:
        info.uid = -1
    info.has = {k[4:].replace("_", "-") for k, v in kv.items() if k.startswith("has_") and v == "1"}
    ip = kv.get("ip", "")
    info.ip = ip if re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", ip) else ""
    return info


class SshClient:
    """Thin `ssh` wrapper: argv lists only, the remote command is one quoted string, secrets only on stdin."""

    def __init__(self, target: str, *, port: int = 22, identity: str = "", binary: str = "") -> None:
        self.target, _, _ = parse_target(target)
        self.binary = binary or os.environ.get("PHONECLUSTER_SSH", "") or shutil.which("ssh") or ""
        if not self.binary:
            raise AdbSetupError("The ssh client is not installed on the Master.",
                                fix="Install it: sudo apt install openssh-client (or your system's openssh package).")
        if not 1 <= int(port) <= 65535:
            raise ValueError(f"Invalid SSH port {port!r}")
        self.port = int(port)
        self.identity = str(identity or "")
        if self.identity and (self.identity.startswith("-") or "\n" in self.identity):
            raise ValueError("Invalid --identity path")
        # One shared connection for every step, so a password is asked for once, not five times.
        import tempfile

        self._ctl_dir = tempfile.mkdtemp(prefix="pc-ssh-")

    def _argv(self, remote: str, *, tty: bool) -> list[str]:
        argv = [self.binary, "-p", str(self.port), "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new",
                "-o", "ControlMaster=auto", "-o", f"ControlPath={self._ctl_dir}/%C", "-o", "ControlPersist=120"]
        if self.identity:
            argv += ["-i", self.identity]
        argv.append("-t" if tty else "-T")
        return argv + ["--", self.target, remote]

    def run(self, remote: str, *, stdin: bytes | str | None = None, timeout: float = 120.0) -> "subprocess.CompletedProcess[str]":
        data = stdin.encode() if isinstance(stdin, str) else stdin
        res = subprocess.run(self._argv(remote, tty=False), input=data, capture_output=True, timeout=timeout)
        return subprocess.CompletedProcess(res.args, res.returncode, res.stdout.decode("utf-8", "replace"),
                                           res.stderr.decode("utf-8", "replace"))

    def interactive(self, remote: str, *, timeout: float = 1800.0) -> int:
        """Run with a terminal so sudo/doas can ask for the password on this screen."""
        return subprocess.run(self._argv(remote, tty=True), timeout=timeout).returncode

    def popen(self, remote: str) -> subprocess.Popen:
        return subprocess.Popen(self._argv(remote, tty=False), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1)

    def close(self) -> None:
        try:
            subprocess.run([self.binary, "-o", f"ControlPath={self._ctl_dir}/%C", "-O", "exit", "--", self.target],
                           capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass
        shutil.rmtree(self._ctl_dir, ignore_errors=True)


@dataclass
class SshSetupOptions:
    target: str
    config_path: Optional[str] = None
    port: int = 22
    identity: str = ""
    master_host: str = ""
    pair_port: int = 0
    worker_port: int = DEFAULT_WORKER_PORT_ON_PHONE
    docker: bool = False
    force: bool = False
    dry_run: bool = False
    setup_timeout: float = 900.0
    health_timeout: float = 45.0
    docker_timeout: float = 60.0
    verify_health: bool = True
    ssh_binary: str = ""


def _node_for_host(cfg: Any, host: str) -> Any:
    tag = SSH_TAG_PREFIX + host
    for n in cfg.nodes:
        if n.role != "master" and tag in (n.tags or []):
            return n
    return None


def _docker_answers(cfg: ClusterConfig, node: NodeConfig) -> bool:
    from .master import MasterController

    health = MasterController(cfg).check_node_health(node).health
    return isinstance(health, dict) and health.get("docker_socket_accessible") is True


def setup_linux_phone(opts: SshSetupOptions, *, say: ProgressFn = print, ssh: Optional[SshClient] = None,
                      sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Set up one Linux phone over SSH. Returns a JSON-able result; raises AdbSetupError with a fix on failure."""
    target, _user, host = parse_target(opts.target)
    own = ssh is None
    ssh = ssh or SshClient(target, port=opts.port, identity=opts.identity, binary=opts.ssh_binary)
    try:
        return _setup(opts, target, host, ssh, say, sleep)
    finally:
        if own:
            ssh.close()


def _setup(opts: SshSetupOptions, target: str, host: str, ssh: SshClient, say: ProgressFn,
           sleep: Callable[[float], None]) -> dict[str, Any]:
    steps: list[str] = []

    def note(msg: str) -> None:
        steps.append(msg)
        say(f"{host}: {msg}")

    probe = ssh.run("sh -s", stdin=PROBE_SCRIPT, timeout=60.0)
    if probe.returncode != 0 or "uid=" not in probe.stdout:
        detail = (probe.stderr or probe.stdout or "").strip().splitlines()
        raise AdbSetupError(
            f"Could not log in to {target}: {detail[-1][:200] if detail else 'ssh exit ' + str(probe.returncode)}",
            fix=("Check the address and that SSH is on (postmarketOS: doas rc-service sshd start). "
                 f"To log in with a key instead of a password: ssh-copy-id {target}"),
        )
    info = parse_probe(target, host, probe.stdout)
    note(f"identified: {info.label} ({info.family}, {info.init or 'unknown init'}), user {info.user}")
    if info.uid == 0:
        raise AdbSetupError("You logged in as root; the worker must run as a normal user.",
                            fix=f"Use the phone's normal user: pc ssh-setup <user>@{host}")
    if not info.home or not info.user:
        raise AdbSetupError("Could not read the user's home folder on the phone.")
    home = _validate_android_path(info.home)

    cfg_path = resolve_config_path(opts.config_path)
    cfg = load_config(cfg_path) if cfg_path.exists() else None
    existing = _node_for_host(cfg, host) if cfg is not None else None
    if existing is not None and not opts.force and opts.verify_health and not opts.dry_run:
        healthy, _ = _node_healthy(cfg, existing)
        if healthy:
            note(f"already set up as {existing.id} and answering; nothing to do (use --force to redo)")
            return {"ok": True, "status": "skipped", "node_id": existing.id, "steps": steps, "os": info.family}

    install_cmd = PACKAGE_COMMANDS.get(info.family, "")
    if info.missing:
        if info.family == "ubuntu-touch":
            raise AdbSetupError(f"Missing on the phone: {', '.join(info.missing)} (Ubuntu Touch's system is read-only).",
                                fix="Use pc adb setup for Ubuntu Touch instead.")
        if not install_cmd:
            raise AdbSetupError(
                f"Missing on the phone: {', '.join(info.missing)}, and its package manager is unknown ({info.os_id or '?'}).",
                fix="Install bash, python3, openssl and tar on the phone yourself, then run pc ssh-setup again.")
        if info.elevate == "-":
            raise AdbSetupError(f"Missing on the phone: {', '.join(info.missing)}, and there is no sudo or doas to install them.",
                                fix=f"Log in as root once and run: {install_cmd}")

    plan = [f"install {', '.join(info.missing)} with {install_cmd.split()[0] if install_cmd else '?'}" if info.missing else "",
            "copy PhoneCluster over and pair it",
            {"systemd": "start it at boot with systemd --user", "openrc": "start it at boot with an OpenRC service"}.get(
                info.init, "start it now (no boot service on this system)"),
            "install Docker" if opts.docker else ""]
    if opts.dry_run:
        note("plan: " + "; ".join(p for p in plan if p))
        return {"ok": True, "status": "planned", "node_id": existing.id if existing else "", "steps": steps,
                "os": info.family}

    from .onboard import ensure_master_cluster_config

    if ensure_master_cluster_config(cfg_path, master_host=opts.master_host or "").get("created"):
        say(f"Created a new cluster config at {cfg_path}")
    master_host = opts.master_host
    if not master_host:
        from .discovery import detect_local_ip

        master_host = detect_local_ip()
    master_host = validate_host(normalize_host(master_host))

    if info.missing:
        note(f"installing {', '.join(info.missing)} (asks for the {info.elevate or 'root'} password if needed)")
        rc = ssh.interactive(f"{info.elevate} {install_cmd}".strip())
        if rc != 0:
            raise AdbSetupError("Installing packages on the phone failed (see the output above).",
                                fix="Fix it on the phone (network, password), then run pc ssh-setup again.")
        note("packages installed")

    if existing is not None and info.ip and normalize_host(existing.host) != info.ip:
        assert cfg is not None
        existing.host = info.ip
        save_config(cfg, cfg_path)
        note(f"updated {existing.id} to the phone's new address {info.ip}")

    key = secrets.token_hex(8)
    stage = _validate_android_path(f"{home}/.cache/phonecluster-setup/ssh-{key}")
    bundle = build_code_bundle()
    sha = hashlib.sha256(bundle).hexdigest()
    window = _PairingWindow(cfg_path, opts.pair_port)
    master_addr = f"{master_host}:{window.port}" if ":" not in master_host else f"[{master_host}]:{window.port}"
    try:
        script = render_phone_setup_script(run_key=key, channel="shell", master=master_addr, bundle_sha256=sha,
                                           bundle_path=f"{stage}/phonecluster.tar.gz", worker_port=opts.worker_port)
        q = shlex.quote
        for name, data in (("phonecluster.tar.gz", bundle), ("setup.sh", script.encode())):
            r = ssh.run(f"umask 077 && mkdir -p {q(stage)} && cat > {q(stage + '/' + name)}", stdin=data, timeout=300.0)
            if r.returncode != 0:
                raise AdbSetupError(f"Copying to the phone failed: {(r.stderr or r.stdout).strip()[:200]}",
                                    fix="Check there is free space in the phone's home folder, then run it again.")
        note("code and setup script copied to the phone")
        paired_before = len(window.paired())
        proc = ssh.popen(f"bash {q(stage + '/setup.sh')}; rc=$?; rm -rf {q(stage)}; exit $rc")
        drive_shell_setup(proc, window, opts.setup_timeout, note, rerun=f"pc ssh-setup {target}")
        paired = window.paired()[paired_before:]
    finally:
        window.close()

    cfg = load_config(cfg_path)
    node = next((n for n in cfg.nodes if paired and n.id == paired[-1]["id"]), None)
    if node is None:
        raise AdbSetupError("The phone did not finish pairing.", fix=f"Run pc ssh-setup {target} again; it is safe to repeat.")
    if not node.tls_fingerprint:
        raise AdbSetupError(f"{node.id} paired without a TLS certificate, so the Master will refuse it.",
                            fix="Install openssl on the phone, then run pc ssh-setup again.")
    tags = [t for t in (node.tags or []) if not t.startswith(SSH_TAG_PREFIX) and t != "ssh-setup"]
    node.tags = tags + [SSH_TAG_PREFIX + host, "ssh-setup"]
    node.notes = f"{info.label} via pc ssh-setup"[:200]
    save_config(cfg, cfg_path)

    repo = f"{home}/phonecluster"
    if info.init == "openrc" and info.family != "ubuntu-touch":
        if info.elevate == "-":
            note("WARNING: no sudo/doas, so no boot service; the worker runs until the next reboot")
        else:
            note("adding the OpenRC boot service (asks for the password if needed)")
            q = shlex.quote
            cmd = (f"{info.elevate} sh {q(repo + '/scripts/09_postmarketos_node_setup.sh')} --node-id {q(node.id)} "
                   f"--user {q(info.user)} --port {int(opts.worker_port)} --repo-dir {q(repo)}"
                   + ("" if opts.docker else " --no-docker")).strip()
            if ssh.interactive(cmd) == 0:
                note("OpenRC service phonecluster-worker added; it starts at boot")
            else:
                note("WARNING: the OpenRC service could not be added; the worker runs until the next reboot")
    elif info.init == "systemd" and info.family != "ubuntu-touch":
        lg = ssh.run(f"loginctl show-user {shlex.quote(info.user)} --property=Linger --value", timeout=30.0)
        if lg.stdout.strip() != "yes" and info.elevate not in {"-", ""}:
            note("letting the worker start before anyone logs in (loginctl enable-linger)")
            ssh.interactive(f"{info.elevate} loginctl enable-linger {shlex.quote(info.user)}")
    if opts.docker and info.init != "openrc":
        docker_cmd = DOCKER_COMMANDS.get(info.family, "")
        if docker_cmd and info.elevate != "-":
            note("installing Docker")
            if ssh.interactive(f"{info.elevate} {docker_cmd.format(user=shlex.quote(info.user))}") != 0:
                note("WARNING: Docker could not be installed; install it on the phone yourself")
            elif info.init == "systemd":  # the worker started before the user was in the docker group
                ssh.interactive(f"{info.elevate} sh -c 'systemctl restart user@$(id -u {shlex.quote(info.user)}).service'")
        else:
            note("Docker: install it on the phone yourself (no known package for this system)")

    if opts.verify_health:
        deadline = time.monotonic() + opts.health_timeout
        healthy, err = False, ""
        while time.monotonic() < deadline:
            healthy, err = _node_healthy(cfg, node)
            if healthy:
                break
            sleep(1.0)
        if not healthy:
            raise AdbSetupError(f"{node.id} paired but its worker does not answer ({err or 'timeout'}).",
                                fix=f"Run pc doctor; on the phone see ~/phonecluster/logs/worker-{node.id}.log")
        note(f"{node.id} answers over pinned TLS")
        if opts.docker:
            # It joined before it had Docker. The tier noted at that moment would keep Docker apps away for good.
            deadline = time.monotonic() + opts.docker_timeout
            while not (ready := _docker_answers(cfg, node)) and time.monotonic() < deadline:
                sleep(1.0)
            if ready:
                cfg = load_config(cfg_path)  # installing Docker took minutes, and others may have saved something
                node = cfg.get_node(node.id)
                node.tier, node.pool = 3, "docker"
                node.tags = [t for t in node.tags if not re.fullmatch(r"tier\d", t)] + ["tier3"]
                save_config(cfg, cfg_path)
                note(f"{node.id} runs Docker apps (Tier 3)")
            else:
                note(f"WARNING: Docker does not answer on {node.id} yet, so it gets no Docker apps. Restart the phone, then "
                     f"run it again: pc ssh-setup {target} --docker --force")
    return {"ok": True, "status": "ok", "node_id": node.id, "steps": steps, "os": info.family}
