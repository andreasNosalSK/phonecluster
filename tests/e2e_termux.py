#!/usr/bin/env python3
"""A phone in the real Termux, from the first command to the uninstall, joined to a Master on a second machine.

The unit tests replace `pkg`, `sshd` and the rest of Termux by small scripts. Here they are the real ones:

    python3 tests/e2e_termux.py                 every step (needs Podman and the internet; about 10 minutes)
    python3 tests/e2e_termux.py --list          the steps
    python3 tests/e2e_termux.py --until apps    stop after this step
    python3 tests/e2e_termux.py --keep          leave the two machines running
    python3 tests/e2e_termux.py --clean         remove machines that --keep left behind

What is real: Android's C library, Termux's package manager with today's packages, its shell, Python, tar and SSH
server, and the folder layout without /tmp and /usr/bin/env. PhoneCluster is installed with the commands of the guides
from a Git server, all files as they are in this checkout, also changes that are not committed.

What is not real, so only a phone can show it:
- There is no Android around Termux: no Termux:Boot and no Termux:API app (this test runs the boot script itself, and
  battery and temperature stay unknown), no wake lock, no battery optimisation, nothing that ends background apps.
- Android's access rules. The step `denied` makes the files unreadable that they are known to hide, not all of them.
- The processor is this computer's (x86_64), so apps made for ARM64 only are started from a changed copy.
- The phone sees this computer's memory, load and number of cores, and its Wi-Fi never sleeps.

Nothing runs privileged. It pulls termux/termux-docker and debian:trixie-slim.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

REPO = Path(__file__).resolve().parent.parent
PREFIX = "pc-e2e-termux"
MASTER, PHONE, NET = f"{PREFIX}-master", f"{PREFIX}-phone", f"{PREFIX}-net"
MASTER_IMAGE, PHONE_IMAGE = f"localhost/{PREFIX}-master", f"localhost/{PREFIX}-phone"
TERMUX = "docker.io/termux/termux-docker:x86_64"
OLD_COMMIT = "3e6a4d9"  # what the step `update` starts from
HOME = "/data/data/com.termux/files/home"
USR = "/data/data/com.termux/files/usr"
SOURCE = "http://master:8900"
HIDDEN = ("stat", "loadavg", "uptime", "version", "diskstats", "filesystems")  # in /proc, by Android's rules
MASTER_FILE = """FROM docker.io/library/debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 openssh-client openssl git tar curl \
    iproute2 procps ca-certificates >/dev/null && useradd -m -s /bin/bash pi
USER pi
WORKDIR /home/pi
CMD ["sleep", "infinity"]
"""


class Failed(Exception):
    """The next steps make no sense without this one."""


class Lab:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.failed: list[str] = []
        self.passed = 0
        self.address = ""
        self.commits: list[str] = []

    # -- results

    def check(self, label: str, ok: Any, detail: str = "", needed: bool = False) -> bool:
        self.passed += bool(ok)
        if not ok:
            self.failed.append(label)
        shown = " ".join(detail.split())[-300:]
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}{' -- ' + shown if shown else ''}", flush=True)
        if needed and not ok:
            raise Failed(label)
        return bool(ok)

    # -- machines

    def podman(self, *argv: str, timeout: float = 120, check: bool = True, data: bytes | None = None) -> str:
        source: dict[str, Any] = {"stdin": subprocess.DEVNULL} if data is None else {"input": data}
        try:
            res = subprocess.run(["podman", *argv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **source)
        except subprocess.TimeoutExpired as exc:
            return f"(no answer within {timeout:.0f} s) " + (exc.stdout or b"").decode("utf-8", "replace")
        out = res.stdout.decode("utf-8", "replace")
        if check and res.returncode != 0:
            raise Failed(f"podman {' '.join(argv)[:200]}: {out.strip()[-600:]}")
        return out

    def master(self, command: str, timeout: float = 120) -> str:
        return self.podman("exec", MASTER, "bash", "-lc", f'export PATH="$HOME/.local/bin:$PATH"; {command}', timeout=timeout, check=False)

    def phone(self, command: str, timeout: float = 120) -> str:
        """As typed into the Termux app: a login shell."""
        return self.podman("exec", PHONE, "/entrypoint.sh", "login", "-c", command, timeout=timeout, check=False)

    def new_phone(self, image: str, *more: str) -> None:
        self.podman("rm", "-f", "-t", "1", PHONE, check=False)
        self.podman("run", "-d", "--init", "--name", PHONE, "--hostname", "phone1", "--network", NET, "--ip", self.address,
                    # Not there for a Termux app, and otherwise the battery and the sensors of this computer.
                    "--security-opt", "mask=/sys/class/thermal:/sys/class/power_supply:/sys/class/hwmon",
                    *more, image, "sleep", "infinity")
        self.until("Termux to answer", lambda: "ready" in self.phone("echo ready"), 60)

    def boot_script(self) -> None:
        """What the Termux:Boot app does after a restart. It has no login shell, so LD_PRELOAD is not set."""
        env = [f"HOME={HOME}", f"PREFIX={USR}", f"PATH={USR}/bin", f"TMPDIR={USR}/tmp", "LANG=en_US.UTF-8",
               "TERMUX_VERSION=0.118.3", "ANDROID_DATA=/data", "ANDROID_ROOT=/system"]
        self.podman("exec", "-d", PHONE, "/entrypoint.sh", "env", "-i", *env, f"{HOME}/.termux/boot/00-start-cluster.sh")

    def until(self, what: str, ready: Callable[[], Any], limit: float) -> Any:
        end = time.monotonic() + limit
        while True:
            value = ready()
            if value or time.monotonic() > end:
                return value
            time.sleep(1)

    def health(self) -> dict[str, Any]:
        text = self.master("pc status --json")
        try:
            nodes = json.JSONDecoder().raw_decode(text[text.index("{"):])[0]["nodes"]
            node = next(n for n in nodes if n["id"] == "node1")
        except (ValueError, KeyError, StopIteration):
            return {}
        return dict(node.get("health") or {}) if (node.get("health") or {}).get("mem_total_mb") else {}

    # -- pairing

    def open_pairing(self) -> tuple[str, str]:
        self.master('pkill -INT -f "[p]honecluster_cli.py pair"; rm -f ~/pair.log')
        self.podman("exec", "-d", MASTER, "bash", "-lc", '"$HOME/.local/bin/pc" pair > ~/pair.log 2>&1')

        def shown() -> tuple[str, str] | None:
            text = self.master("cat ~/pair.log")
            code, pin = re.search(r"pc join ([0-9.]+:\d+/[0-9A-F-]+)", text), re.search(r">>>\s+([0-9-]+)\s+<<<", text)
            return (code[1], pin[1]) if code and pin else None

        found = self.until("the pairing code", shown, 30)
        if not found:
            raise Failed("`pc pair` showed no code: " + self.master("cat ~/pair.log")[-400:])
        return found

    def join(self, command: str, code: str, answers: list[tuple[str, Callable[[], str]]], limit: float) -> tuple[int, str]:
        """Runs `command` on the phone at a terminal and types the answers when their question appears."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execvp("podman", ["podman", "exec", "-it", PHONE, "/entrypoint.sh", "login", "-c", command.replace("CODE", code)])
        seen = every = ""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                break
            text = data.decode("utf-8", "replace")
            seen, every = seen + text, every + text
            if answers and answers[0][0] in seen:
                os.write(fd, answers.pop(0)[1]().encode() + b"\n")
                seen = ""
        else:
            os.kill(pid, 9)
        rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        os.close(fd)
        (self.folder / "join.log").write_text(every, encoding="utf-8")
        return rc, every

    # -- the program

    def serve(self) -> None:
        """A Git server on the Master with two versions: OLD_COMMIT and the files of this checkout."""
        tree = self.folder / "tree"
        tree.mkdir()

        def git(*argv: str, cwd: Path = tree) -> str:
            return subprocess.run(["git", *argv], cwd=cwd, check=True, stdout=subprocess.PIPE, text=True).stdout

        def commit(name: str) -> None:
            git("add", "-A")
            git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
                "commit", "-q", "-m", name)
            self.commits.append(git("rev-parse", "HEAD").strip())

        git("init", "-q", "-b", "main")
        old = subprocess.run(["git", "archive", OLD_COMMIT], cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if old.returncode == 0:
            with tarfile.open(fileobj=io.BytesIO(old.stdout)) as tar:
                tar.extractall(tree)
            commit("old")
            for entry in tree.iterdir():
                if entry.name != ".git":
                    shutil.rmtree(entry) if entry.is_dir() and not entry.is_symlink() else entry.unlink()
        for name in filter(None, git("ls-files", "-z", "-co", "--exclude-standard", cwd=REPO).split("\0")):
            source, target = REPO / name, tree / name
            if source.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
        commit("this checkout")
        served = self.folder / "srv"
        git("clone", "-q", "--bare", str(tree), str(served / "pc.git"))
        git("update-server-info", cwd=served / "pc.git")
        shutil.copy2(REPO / "install.sh", served / "install.sh")
        with tarfile.open(self.folder / "srv.tar", "w") as tar:
            tar.add(served, arcname="srv")
        self.podman("exec", "-i", MASTER, "tar", "-C", "/home/pi", "--no-same-owner", "-xf", "-",
                    data=(self.folder / "srv.tar").read_bytes())
        self.podman("exec", "-d", MASTER, "python3", "-m", "http.server", "8900", "-d", "/home/pi/srv")
        if not self.until("the Git server", lambda: "refs" in self.master("curl -fsS http://localhost:8900/pc.git/info/refs"), 30):
            raise Failed("the Git server does not answer")

    def clean(self) -> None:
        self.podman("rm", "-f", "-t", "1", PHONE, MASTER, check=False)
        self.podman("network", "rm", NET, check=False)
        self.podman("rmi", PHONE_IMAGE, MASTER_IMAGE, check=False)


# --------------------------------------------------------------------------- the steps


def machines(lab: Lab) -> None:
    """a Master (Debian) and a phone (Termux as it comes)"""
    (lab.folder / "Containerfile").write_text(MASTER_FILE, encoding="utf-8")
    lab.podman("build", "-q", "-t", MASTER_IMAGE, "-f", str(lab.folder / "Containerfile"), str(lab.folder), timeout=600)
    lab.podman("pull", "-q", TERMUX, timeout=600)
    lab.podman("network", "create", NET)
    subnet = json.loads(lab.podman("network", "inspect", NET))[0]["subnets"][0]["subnet"]
    lab.address = subnet.rsplit(".", 1)[0] + ".50"
    lab.podman("run", "-d", "--init", "--name", MASTER, "--hostname", "master", "--network", NET, "--network-alias", "master",
               MASTER_IMAGE)
    lab.serve()
    out = lab.master(f"export PHONECLUSTER_REPO_URL={SOURCE}/pc.git PHONECLUSTER_NO_BOOT_SETUP=1; "
                     f"curl -fsSL {SOURCE}/install.sh | bash -s -- --master --non-interactive", timeout=300)
    lab.check("the Master is installed", "Installed!" in out, "" if "Installed!" in out else out, needed=True)
    lab.new_phone(TERMUX)
    lab.check("the phone is a bare Termux", "none" in lab.phone("command -v python3 git sshd || echo none"))


INSTALL = f"export PHONECLUSTER_REPO_URL={SOURCE}/pc.git; curl -fsSL {SOURCE}/install.sh | bash -s -- --join CODE"


def interrupted(lab: Lab) -> None:
    """the phone goes off while Termux installs packages"""
    code, _pin = lab.open_pairing()
    install = subprocess.Popen(["podman", "exec", PHONE, "/entrypoint.sh", "login", "-c", INSTALL.replace("CODE", code)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # Not while Termux itself is updated: a cut while libcrypto.so.3 is replaced leaves no `sleep` for this container to
    # run. docs/PHONES.md says how to repair a phone in that state.
    cut = lab.phone("for i in $(seq 6000); do case $(dpkg-query -W -f='${db:Status-Status}' openssh 2>/dev/null) in "
                    "half*|unpacked) echo now; break;; esac; sleep 0.1; done", timeout=600)
    lab.podman("kill", PHONE)
    install.wait(timeout=60)
    lab.podman("start", PHONE)
    lab.until("Termux to answer", lambda: "ready" in lab.phone("echo ready"), 60)
    lab.check("power was cut in the middle of an installation", "now" in cut and lab.phone("dpkg --audit").strip(), needed=True)


def join(lab: Lab) -> None:
    """the same command again finishes the installation and joins, although its code is old by then"""
    old_code, _ = lab.open_pairing()
    lab.master('pkill -INT -f "[p]honecluster_cli.py pair"')
    fresh: dict[str, str] = {}

    def new_code() -> str:
        code, fresh["pin"] = lab.open_pairing()
        return code

    rc, out = lab.join(INSTALL, old_code, [("New join code", new_code), ("PIN shown on Master", lambda: fresh["pin"])], 900)
    lab.check("it asks for a new code and joins", rc == 0 and "pin" in fresh, "" if rc == 0 else out, needed=True)
    lab.check("no package is left half installed", not lab.phone("dpkg --audit").strip())
    lab.check("the phone is ready", lab.until("the worker", lab.health, 60).get("ready_for_jobs"), needed=True)
    lab.check("its address is shown", f"LAN IP   : {lab.address}" in out)
    lab.check("the SSH server runs and has host keys", "sshd" in lab.phone(f"pgrep -a sshd; ls {USR}/etc/ssh")
              and "ssh_host_ed25519_key" in lab.phone(f"ls {USR}/etc/ssh"))
    lab.check("`pc` starts without /usr/bin/env", lab.phone(f"head -1 {USR}/bin/pc").strip() == f"#!{USR}/bin/sh")


def readings(lab: Lab) -> None:
    """what the Master learns about the phone"""
    health = lab.health()
    lab.check("system", health.get("os_env") == "termux" and health.get("tier") == 1, str(health.get("os_env")))
    for key in ("uptime_sec", "cpu_cores", "mem_total_mb", "mem_available_mb", "disk_free_gb", "top_processes"):
        lab.check(key, health.get(key), "" if key == "top_processes" else str(health.get(key)))
    lab.check("open ports are found", health.get("services", {}).get("sshd_8022"))
    doctor = lab.master("pc doctor")
    lab.check("a phone without battery readings is reported", "Battery and Temperature Readings" in doctor)


def jobs(lab: Lab) -> None:
    """commands and scripts"""
    lab.check("a command", "42" in lab.master('pc run --node node1 "echo \\$((6*7))"'))
    lab.master("printf '#!/usr/bin/env sh\\necho shebang-ok\\n' > ~/s.sh; "
               "printf 'import tempfile, multiprocessing\\nmultiprocessing.Lock()\\nprint(tempfile.gettempdir())\\n' > ~/s.py")
    out = lab.master("pc run --node node1 --script ~/s.sh")
    lab.check("a shell script", "shebang-ok" in out, "" if "shebang-ok" in out else out)
    out = lab.master("pc run --node node1 --script ~/s.py")
    lab.check("a Python script, with Termux's folder for temporary files", f"{USR}/tmp" in out, "" if USR in out else out)


def sync(lab: Lab) -> None:
    """`pc sync` over Termux's SSH server"""
    lab.master(f"ssh -o StrictHostKeyChecking=accept-new -p 8022 system@{lab.address} true")
    before = lab.phone("pgrep -f '[p]honecluster_cli.py.* worker'").strip()
    lab.master("echo '# synced' >> ~/phonecluster/scripts/03_sync_cluster.sh")
    out = lab.master("pc sync --node node1 < /dev/null", timeout=300)
    ok = "# synced" in lab.phone("tail -1 ~/phonecluster/scripts/03_sync_cluster.sh")
    lab.check("the phone has the Master's files", ok, "" if ok else out)
    after = lab.until("the new worker", lambda: lab.phone("pgrep -f '[p]honecluster_cli.py.* worker'").strip(), 30)
    lab.check("its worker was restarted", after and after != before)
    lab.check("and answers again", lab.until("the worker", lab.health, 60))


def _copy_for_this_processor(lab: Lab, app: str) -> str:
    profile = json.loads((REPO / "apps" / f"{app}.json").read_text(encoding="utf-8"))
    name = f"e2e-{app}"
    profile.update(name=name, arch="any", arches=["arm64", "amd64"], preferred_tiers=[1],
                   adapters={"tier1_termux": profile["adapters"]["tier1_termux"]})
    lab.podman("exec", "-i", MASTER, "bash", "-c", f"cat > /home/pi/{name}.json", data=json.dumps(profile).encode())
    lab.master(f"pc apps import ~/{name}.json --yes")
    return name


def apps(lab: Lab) -> None:
    """apps that bring Python only, and apps that install Termux packages"""
    names = [("vibration-fft-analyzer", 8184), ("air-quality-ai-guardian", 8182),
             (_copy_for_this_processor(lab, "mosquitto"), 1883)]
    for name, port in names:
        out = lab.master(f"pc apps deploy {name} --node node1", timeout=400)
        ok = "Deployed" in out and lab.until("the port", lambda: "open" in lab.master(
            f"timeout 3 bash -c 'exec 3<>/dev/tcp/{lab.address}/{port}' && echo open"), 60)
        lab.check(f"{name} answers on port {port}", ok, "" if ok else out + lab.master(f"pc apps logs {name} --node node1 | tail -5"))
    out = lab.master(f"pc apps logs {names[-1][0]} --node node1")
    lab.check("its log is shown", "mosquitto version" in out, "" if "mosquitto version" in out else out)
    lab.master(f"pc apps deploy {_copy_for_this_processor(lab, 'llama-server')} --node node1", timeout=400)
    out = lab.phone("llama-server --version 2>&1")  # it needs a model to stay up
    lab.check("llama-server is installed ready built", "version" in out, "" if "version" in out else out)
    lab.master("pc apps remove e2e-llama-server")


def _apps_running(lab: Lab) -> bool:
    table = lab.master("pc apps ps").splitlines()
    rows = [line for line in table if "tier1_termux" in line]
    return bool(rows) and all("RUNNING" in row for row in rows)


def reboot(lab: Lab) -> None:
    """a restart, with Termux:Boot starting the worker"""
    lab.podman("restart", "-t", "2", PHONE)
    lab.boot_script()
    lab.check("the phone comes back", lab.until("the worker", lab.health, 90), needed=True)
    lab.check("so do its apps", lab.until("the apps", lambda: _apps_running(lab), 60))
    out = lab.master("pc run --node node1 --script ~/s.sh")
    lab.check("scripts with /usr/bin/env still work", "shebang-ok" in out, "" if "shebang-ok" in out else out)


def denied(lab: Lab) -> None:
    """a restart on an Android that hides files in /proc"""
    lab.podman("stop", "-t", "3", PHONE)
    lab.podman("commit", "-q", PHONE, PHONE_IMAGE, timeout=300)
    secret = lab.folder / "denied"
    secret.touch(mode=0o000)
    mounts = [arg for name in HIDDEN for arg in ("-v", f"{secret}:/proc/{name}:ro")]
    lab.new_phone(PHONE_IMAGE, "--security-opt", "label=disable", *mounts)
    lab.check("they are unreadable", "Permission denied" in lab.phone("cat /proc/stat"), needed=True)
    lab.boot_script()
    health = lab.until("the worker", lab.health, 90) or {}
    lab.check("the phone is ready", health.get("ready_for_jobs"))
    lab.check("uptime and load are still known", health.get("uptime_sec") and health.get("load_15m"),
              f"{health.get('uptime_sec')} s, {health.get('load_15m')}")
    lab.check("so are the processes", health.get("top_processes"))
    lab.check("its apps run", lab.until("the apps", lambda: _apps_running(lab), 60))


def second_setup(lab: Lab) -> None:
    """the installer once more on a finished phone, after its SSH host keys were lost"""
    lab.phone(f"cp ~/phonecluster/config/cluster.json ~/before.json; pkill -x sshd; rm -f {USR}/etc/ssh/ssh_host_*")
    out = lab.phone(f"export PHONECLUSTER_REPO_URL={SOURCE}/pc.git; curl -fsSL {SOURCE}/install.sh | bash -s -- --worker", timeout=600)
    lab.check("it finishes", "Installed!" in out, "" if "Installed!" in out else out)
    lab.check("the phone stays in its cluster", "same" in lab.phone("cmp ~/before.json ~/phonecluster/config/cluster.json && echo same"))
    lab.check("the SSH server runs again", lab.phone("pgrep -x sshd").strip())
    lab.check("the phone is ready", lab.until("the worker", lab.health, 60))


def uninstall(lab: Lab) -> None:
    """the steps of docs/UNINSTALL.md for a phone that keeps Termux"""
    guide = (REPO / "docs/UNINSTALL.md").read_text(encoding="utf-8")
    block = guide.split("run this inside Termux instead:", 1)[1].split("```bash\n", 1)[1].split("```", 1)[0]
    lab.podman("exec", "-i", PHONE, "/entrypoint.sh", "tee", f"{USR}/tmp/uninstall.sh", data=block.encode())
    lab.phone("rm -f ~/before.json; sh $PREFIX/tmp/uninstall.sh; rm -f $PREFIX/tmp/uninstall.sh")
    left = lab.until("the worker and its apps to end", lambda: not lab.phone("pgrep -af '[p]ython3|[m]osquitto'").strip(), 30)
    lab.check("worker and apps have ended", left, "" if left else lab.phone("pgrep -af '[p]ython3|[m]osquitto'"))
    files = lab.phone(f"find {HOME} {USR} -iname '*phonecluster*'; ls {HOME}/.termux/boot").strip()
    lab.check("no file of PhoneCluster is left", not files, files)


def update(lab: Lab) -> None:
    """Master and phone go from 3e6a4d9 to this checkout with `pc update` and `pc sync`"""
    if len(lab.commits) < 2:
        print(f"  [SKIP] this checkout does not have commit {OLD_COMMIT} (shallow clone?)")
        return
    old = lab.commits[0]
    lab.master("pc node remove node1; pkill -f '[p]honecluster_cli.py'")
    lab.master(f"cd ~/phonecluster && git checkout -q -f -B main {old}")
    code, pin = lab.open_pairing()
    rc, out = lab.join(f"export PHONECLUSTER_REPO_URL={SOURCE}/pc.git PHONECLUSTER_REF={old}; cd ~; git clone -q {SOURCE}/pc.git o; "
                       f"git -C o show {old}:install.sh > old-install.sh; rm -rf o; bash old-install.sh --join CODE", code,
                       [("PIN shown on Master", lambda: pin)], 400)
    lab.check("the old version joins", rc == 0 and lab.until("the worker", lab.health, 60), "" if rc == 0 else out, needed=True)
    lab.phone("pgrep -x sshd || sshd")  # the old version starts it at the next restart only
    lab.master(f"ssh-keygen -R '[{lab.address}]:8022'; ssh -o StrictHostKeyChecking=accept-new -p 8022 system@{lab.address} true")
    lab.master("pc apps deploy vibration-fft-analyzer --node node1", timeout=200)
    out = lab.master("pc update < /dev/null", timeout=300)
    head = lab.master("git -C ~/phonecluster rev-parse HEAD")
    lab.check("`pc update` updates the Master", lab.commits[1] in head, "" if lab.commits[1] in head else out, needed=True)
    out = lab.master("pc sync --node node1 < /dev/null", timeout=300)
    new = lab.phone("test -e ~/phonecluster/tests/e2e_termux.py -o -e ~/phonecluster/phonecluster/telemetry.py && "
                    "grep -c _kernel_load_average ~/phonecluster/phonecluster/telemetry.py").strip()
    lab.check("`pc sync` updates the phone", new not in ("", "0"), "" if new not in ("", "0") else out)
    lab.podman("restart", "-t", "2", PHONE)
    lab.boot_script()  # still the one that the old version wrote
    lab.check("it comes back after a restart, with its app",
              lab.until("the worker", lab.health, 90) and lab.until("the app", lambda: _apps_running(lab), 60))
    out = lab.master("pc run --node node1 --script ~/s.sh")
    lab.check("scripts with /usr/bin/env work without a new setup", "shebang-ok" in out, "" if "shebang-ok" in out else out)


STEPS: list[Callable[[Lab], None]] = [machines, interrupted, join, readings, jobs, sync, apps, reboot, denied, second_setup, uninstall, update]


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--list", action="store_true", help="show the steps")
    parser.add_argument("--until", choices=[s.__name__ for s in STEPS], help="stop after this step")
    parser.add_argument("--keep", action="store_true", help="leave the machines running")
    parser.add_argument("--clean", action="store_true", help="only remove what --keep left behind")
    args = parser.parse_args()
    if args.list:
        for step in STEPS:
            print(f"{step.__name__:14} {step.__doc__}")
        return 0
    if not shutil.which("podman"):
        print("This needs Podman.", file=sys.stderr)
        return 2
    folder = Path(tempfile.mkdtemp(prefix=f"{PREFIX}-"))
    lab = Lab(folder)
    lab.clean()
    if args.clean:
        shutil.rmtree(folder)
        return 0
    started = time.monotonic()
    try:
        for step in STEPS:
            print(f"\n== {step.__name__}: {step.__doc__}", flush=True)
            step(lab)
            if step.__name__ == args.until:
                break
    except Failed as exc:
        print(f"  Stopped: {exc}")
        if not lab.failed:
            lab.failed.append(str(exc)[:200])
    finally:
        if args.keep:
            print(f"\nStill running: {MASTER}, {PHONE}. Remove them with --clean.")
        else:
            lab.clean()
    if lab.failed:
        print(f"\nLogs: {folder}")
    else:
        shutil.rmtree(folder, ignore_errors=True)
    print(f"\n{lab.passed} passed, {len(lab.failed)} failed, {time.monotonic() - started:.0f} s")
    for label in lab.failed:
        print(f"  FAILED: {label}")
    return 1 if lab.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
