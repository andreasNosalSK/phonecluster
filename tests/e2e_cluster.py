#!/usr/bin/env python3
"""A whole cluster, from the first installation to the last phone removed, used the way its owner uses it.

The unit tests look at single pieces. This starts one Master and three workers as separate machines on a network of
their own and drives them only with the `pc` commands of the guides and with the dashboard's HTTP API:

    python3 tests/e2e_cluster.py                       every phase (needs Podman or Docker; about 10 minutes)
    python3 tests/e2e_cluster.py --list                the phases
    python3 tests/e2e_cluster.py failover              one phase, after the phases it needs
    python3 tests/e2e_cluster.py failover --keep       leave the machines running ...
    python3 tests/e2e_cluster.py partition --reuse     ... and go on with them
    python3 tests/e2e_cluster.py --clean               remove machines that --keep left behind

What is real: every machine boots systemd or OpenRC, has its own address, disk, SSH server and user accounts, and can lose
its power or its network. PhoneCluster is installed with the one-line command of the README from a Git server, all files as
they are in this checkout, also changes that are not committed. Two phones, one with Debian and one like postmarketOS, run a
Docker Engine of their own, which downloads images from a registry. The third one, like postmarketOS too, has none. Nothing
is mounted into the machines, and nothing in PhoneCluster is replaced.

What is not real:
- The machines are containers on one computer: one kernel, the same CPU type, no Android, Termux, Magisk or ADB.
- Battery and temperature are fixed files (55 % and charging, 28 °C), and all clocks are the same.
- The network never leaves this computer. The machine called `internet` is the Git server, the image registry and the
  laptop the owner sits at. It answers for nothing else, so whatever needs the real internet fails here.
- Failover waits 30 seconds instead of 5 minutes (`grace_sec`, `recovery_sec`), to keep the test short.
- Without root (Podman), "privileged" only means privileged inside this user's own namespace.

It pulls debian:13-slim, alpine:3.22 and three small app images (whoami, busybox, valkey) once. Logs of a failed run stay
in the folder it prints. They hold the passwords and tokens of the test cluster, which is gone by then.
"""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import json
import os
import pty
import random
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

REPO = Path(__file__).resolve().parent.parent
IMAGE_DIR = REPO / "tests" / "e2e_image"
OLD_COMMIT = "3e6a4d9"  # what the `update` phase starts from
USER, PASSWORD = "pi", "raspberry"
WHOAMI, BUSYBOX, VALKEY = "traefik/whoami:v1.12.0", "busybox", "valkey/valkey:9.2.2-alpine"
OLD_VERSION, NEW_VERSION, BROKEN_VERSION, LATE_VERSION = "1.36", "1.37", "1.38", "1.39"  # of the notes app; there is no real 1.38 or 1.39
APP_IMAGES = (WHOAMI, f"{BUSYBOX}:{OLD_VERSION}", f"{BUSYBOX}:{NEW_VERSION}", VALKEY)


class Failed(Exception):
    """A step did not do what the guides say; the rest of the phase makes no sense."""


# --------------------------------------------------------------------------- machines


@dataclass
class Machine:
    name: str
    address: int  # last number of its IPv4 address
    image: str = "debian"
    battery: str = ""


MACHINES = {m.name: m for m in (
    Machine("internet", 2, "debian-docker"),
    Machine("master", 10),
    Machine("node1", 11, "debian-docker", battery="55"),
    Machine("node2", 12, "openrc-docker", battery="55"),
    Machine("node3", 13, "openrc", battery="55"),
    Machine("oldmaster", 20),
    Machine("oldnode", 21, "debian-docker", battery="55"),
)}


@dataclass
class Result:
    command: str
    rc: int
    out: str
    seconds: float = 0.0

    def json(self) -> Any:
        start = min((i for i in (self.out.find("{"), self.out.find("[")) if i >= 0), default=-1)
        if start < 0:
            raise Failed(f"`{self.command}` printed no JSON: {self.out[-300:]}")
        return json.JSONDecoder().raw_decode(self.out[start:])[0]


class Lab:
    """The machines, their network, and everything that is done to them from outside."""

    def __init__(self, engine: str, prefix: str, logs: Path) -> None:
        self.engine, self.prefix, self.logs = engine, prefix, logs
        self.podman = "podman" in Path(engine).name
        self.subnet = ""
        self.running: set[str] = set()
        self.done: list[str] = []
        self.transcript = logs / "transcript.txt"

    # -- the container engine

    def sh(self, *argv: str, timeout: float = 120, check: bool = True, **kw: Any) -> str:
        proc = subprocess.run([self.engine, *argv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              errors="replace", timeout=timeout, **({"stdin": subprocess.DEVNULL} if "input" not in kw else {}), **kw)
        if check and proc.returncode != 0:
            raise RuntimeError(f"{Path(self.engine).name} {shlex.join(argv)[:300]}: {proc.stdout.strip()[-1500:]}")
        return proc.stdout

    def box(self, name: str) -> str:
        return f"{self.prefix}-{name}"

    def ip(self, name: str) -> str:
        return f"{self.subnet}.{MACHINES[name].address}"

    def prepare(self) -> None:
        """Images and network. The app images come from their registries once; the machines get them from `internet`."""
        for target in sorted({m.image for m in MACHINES.values()}):
            self.sh("build", "-q", "-f", str(IMAGE_DIR / "Containerfile"), "--target", target, "-t", f"localhost/{self.prefix}-{target}", str(IMAGE_DIR), timeout=900)
        have = self.sh("image", "ls", "--format", "{{.Repository}}:{{.Tag}}").split()
        for image in APP_IMAGES:
            if not {image, f"docker.io/{image}", f"docker.io/library/{image}"} & set(have):
                self.sh("pull", "-q", f"docker.io/{image if '/' in image else 'library/' + image}", timeout=300)
        for _ in range(20):
            self.subnet = f"10.213.{random.randrange(1, 255)}"
            try:
                self.sh("network", "create", "--internal", "--subnet", f"{self.subnet}.0/24", self.box("net"))
                return
            except RuntimeError as exc:
                error = exc
        raise error

    def boot(self, *names: str) -> None:
        for name in names:
            if name in self.running:
                continue
            m = MACHINES[name]
            args = ["run", "-d", "--name", self.box(name), "--hostname", name, "--privileged",
                    "--network", self.box("net"), "--ip", self.ip(name), "--network-alias", name]
            if self.podman and m.image.startswith("debian") and name != "internet":
                args += ["--systemd=always"]
            else:
                args += ["--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp", "-e", "container=docker"]
            if name != "internet":
                args += ["-e", f"E2E_GATEWAY={self.ip('internet')}"]
            if m.battery:
                args += ["-e", f"E2E_BATTERY={m.battery}"]
            if m.image.endswith("docker"):  # overlay on overlay does not work: the inner engine needs a real disk
                args += ["-v", f"{self.box(name)}:/var/lib/docker"]
            self.sh(*args, f"localhost/{self.prefix}-{m.image}")
            self.running.add(name)
        self.ready(*names)

    def ready(self, *names: str) -> None:
        for name in names:
            ask = ["nc -z 127.0.0.1 22" if MACHINES[name].image.startswith("openrc") else "ss -ltn | grep -q ':22 '"]
            if name == "internet":
                ask = ["curl -fsS http://127.0.0.1/ http://127.0.0.1:5000/v2/"]
            if MACHINES[name].image == "debian-docker":
                ask.append("docker info")
            script = f"({' && '.join(ask)}) > /dev/null 2>&1 && echo up"
            wait_for(lambda: "up" in self.root(name, script, check=False), 60, f"{name} to start")

    def root(self, name: str, script: str, *, check: bool = True, timeout: float = 120, **kw: Any) -> str:
        """Set the scene inside a machine. Never used for what an owner would do with PhoneCluster."""
        flags = ["-i"] if "input" in kw else []
        return self.sh("exec", *flags, self.box(name), "sh", "-c", script, check=check, timeout=timeout, **kw)

    def power_off(self, name: str) -> None:
        self.root("internet", f"ssh -O exit {USER}@{name}", check=False)
        self.sh("kill", "--signal", "KILL", self.box(name))

    def power_on(self, name: str) -> None:
        self.sh("start", self.box(name))

    def unplug(self, one: str, other: str) -> None:
        """Both machines keep running, and everybody else still reaches them."""
        self.root(one, f"iptables -I INPUT -s {self.ip(other)} -j DROP; iptables -I OUTPUT -d {self.ip(other)} -j DROP")

    def plug_in(self, one: str, other: str) -> None:
        self.root(one, f"iptables -D INPUT -s {self.ip(other)} -j DROP; iptables -D OUTPUT -d {self.ip(other)} -j DROP")

    def destroy(self) -> None:
        for name, m in MACHINES.items():
            self.sh("rm", "-f", "-v", *(["-t", "0"] if self.podman else []), self.box(name), check=False)
            if m.image.endswith("docker"):
                self.sh("volume", "rm", self.box(name), check=False)
        self.sh("network", "rm", self.box("net"), check=False)

    # -- the owner, who sits at `internet` and logs in over SSH

    def _ssh(self, name: str, command: str, tty: bool) -> list[str]:
        return [self.engine, "exec", "-it" if tty else "-i", self.box("internet"), "ssh", "-tt" if tty else "-T",
                f"{USER}@{name}", f"bash -lc {shlex.quote(command)}"]

    def note(self, res: Result, where: str) -> Result:
        with self.transcript.open("a", encoding="utf-8") as fh:
            fh.write(f"\n[{time.strftime('%H:%M:%S')}] {where}$ {res.command}\n{res.out.rstrip()}\n"
                     f"-- exit {res.rc}, {res.seconds:.1f} s\n")
        return res

    def on(self, name: str, command: str, *, timeout: float = 180, ok: int | tuple[int, ...] | None = 0,
           stdin: str | None = None) -> Result:
        """Run a command in the owner's login shell on a machine. `ok` lists the exit codes that are fine."""
        started = time.monotonic()
        try:
            proc = subprocess.run(self._ssh(name, command, False), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                  text=True, errors="replace", timeout=timeout, input=stdin or "")
            res = Result(command, proc.returncode, proc.stdout)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout or b""
            res = Result(command, 124, (out.decode("utf-8", "replace") if isinstance(out, bytes) else out) + "\n(no end)")
        res.seconds = time.monotonic() - started
        self.note(res, name)
        if ok is not None and res.rc not in ((ok,) if isinstance(ok, int) else ok):
            raise Failed(f"`{command}` on {name} ended with {res.rc} after {res.seconds:.0f} s:\n{res.out.strip()[-1800:]}")
        return res

    def pc(self, args: str, *, on: str = "master", **kw: Any) -> Result:
        return self.on(on, f"pc {args}", **kw)

    @contextlib.contextmanager
    def terminal(self, name: str, command: str, *, timeout: float = 180) -> Iterator["Terminal"]:
        term = Terminal(self._ssh(name, command, True), command, timeout)
        try:
            yield term
        finally:
            term.close()
            self.note(Result(command + "   (in a terminal)", term.rc if term.rc is not None else -1, term.text,
                             time.monotonic() - term.started), name)

    def http(self, url: str, *, body: Any = None, token: str = "", timeout: float = 5) -> tuple[int, str]:
        """One request from the owner's laptop: (status, body); status 0 when nothing answered."""
        argv = ["exec", "-i", self.box("internet"), "curl", "-sS", "-m", str(timeout), "-w", "\n%{http_code}"]
        if token:
            argv += ["-H", f"Authorization: Bearer {token}"]
        if body is not None:
            argv += ["-H", f"Content-Type: {'text/plain' if isinstance(body, str) else 'application/json'}", "--data-binary", "@-"]
        out = self.sh(*argv, url, check=False, timeout=timeout + 60, input=body if isinstance(body, str) else json.dumps(body) if body else "")
        text, _, code = out.rstrip().rpartition("\n")
        return (int(code) if code.isdigit() else 0), text

    # -- what to look at after a failure

    def collect(self) -> None:
        script = ("journalctl --no-pager -n 3000 2>&1 | grep -v 'audit' > /tmp/journal.txt; "
                  "cd /home/pi/phonecluster 2>/dev/null && cp -r logs config /tmp/pc 2>/dev/null; "
                  "command -v docker >/dev/null && { docker ps -a; for c in $(docker ps -aq); do echo; docker inspect "
                  "-f '== {{.Name}} {{.Config.Image}} {{.State.Status}}' $c; docker logs --tail 50 $c 2>&1; done; } > /tmp/docker.txt; "
                  "tar -C /tmp -c journal.txt $(cd /tmp; ls -d pc docker.txt 2>/dev/null)")
        for name in sorted(self.running):
            target = self.logs / name
            target.mkdir(exist_ok=True)
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                tar = subprocess.run([self.engine, "exec", self.box(name), "sh", "-c", "mkdir -p /tmp/pc; " + script],
                                     stdin=subprocess.DEVNULL, capture_output=True, timeout=60).stdout
                subprocess.run(["tar", "-C", str(target), "-x"], input=tar, capture_output=True, timeout=60)


class Terminal:
    """A command in a terminal: wait for what it prints, then type."""

    def __init__(self, argv: list[str], command: str, timeout: float) -> None:
        self.command, self.started = command, time.monotonic()
        self.deadline = self.started + timeout
        self.text, self.seen, self.rc = "", 0, None  # type: str, int, int | None
        self.fd, slave = pty.openpty()
        self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, close_fds=True, start_new_session=True)
        os.close(slave)

    def _read(self, wait: float) -> bool:
        if not select.select([self.fd], [], [], max(0.0, wait))[0]:
            return True
        try:
            data = os.read(self.fd, 65536)
        except OSError:
            data = b""
        self.text += data.decode("utf-8", "replace").replace("\r\n", "\n")
        return bool(data)

    def expect(self, pattern: str) -> re.Match[str]:
        """Wait until the text after the previous match has `pattern`."""
        while True:
            found = re.compile(pattern).search(self.text, self.seen)
            if found:
                self.seen = found.end()
                return found
            if time.monotonic() > self.deadline or not self._read(min(1.0, self.deadline - time.monotonic())):
                raise Failed(f"`{self.command}` never showed /{pattern}/. It printed:\n{self.text.strip()[-1800:]}")

    def type(self, text: str) -> None:
        os.write(self.fd, (text + "\n").encode())

    def end(self, ok: int = 0) -> str:
        while time.monotonic() < self.deadline and self._read(1.0):
            if self.proc.poll() is not None and not select.select([self.fd], [], [], 0.2)[0]:
                break
        self.close()
        if self.rc != ok:
            raise Failed(f"`{self.command}` ended with {self.rc}:\n{self.text.strip()[-1800:]}")
        return self.text

    def close(self) -> None:
        if self.rc is None:
            if self.proc.poll() is None:
                with contextlib.suppress(OSError):
                    os.write(self.fd, b"\x03")  # Ctrl+C, as the owner would
                with contextlib.suppress(subprocess.TimeoutExpired):
                    self.proc.wait(5)
            if self.proc.poll() is None:
                self.proc.kill()
            self.rc = self.proc.wait()
            os.close(self.fd)


WATCHER = """
import sys, threading, time, urllib.request
def watch(name, url):
    before = None
    while True:
        started = time.time()
        try:
            up = urllib.request.urlopen(url, timeout=1).status == 200
        except Exception:
            up = False
        if up != before:
            sys.stdout.write(f"{(started if not up else time.time()):.2f} {name} {int(up)}\\n")  # in one piece
            before = up
        time.sleep(0.2)
for pair in sys.argv[1:]:
    threading.Thread(target=watch, args=pair.split("=", 1)).start()
"""


class Watch:
    """Asks several addresses five times a second, and remembers when each of them answered."""

    def __init__(self, lab: Lab, **urls: str) -> None:
        self.rows: list[tuple[float, str, bool]] = []
        self.proc = subprocess.Popen(
            [lab.engine, "exec", "-i", lab.box("internet"), "python3", "-u", "-c", WATCHER, *(f"{k}={v}" for k, v in urls.items())],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.box = lab.root
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            at, name, up = line.split()
            self.rows.append((float(at), name, up == "1"))

    def up(self, name: str) -> bool:
        return next((row[2] for row in reversed(self.rows) if row[1] == name), False)

    def since(self, name: str) -> float:
        """When `name` last changed."""
        return next((row[0] for row in reversed(self.rows) if row[1] == name), 0.0)

    def both(self, one: str, other: str) -> float:
        """For how many seconds in all both of them answered."""
        now, total, start = {one: False, other: False}, 0.0, 0.0
        for at, name, up in [*sorted(self.rows), (time.time(), "", False)]:
            if all(now.values()):
                total += at - start
            if name in now:
                now[name] = up
            start = at
        return total

    def __enter__(self) -> "Watch":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.proc.kill()  # the exec client; the watcher itself ends when it cannot print any more
        self.proc.wait()
        self.box("internet", "pkill -f '[d]ef watch'", check=False)


def wait_for(fn: Callable[[], Any], timeout: float, what: str, *, every: float = 0.5) -> Any:
    """The first true answer of `fn`. Failed when there is none in time."""
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() > deadline:
            raise Failed(f"waited {timeout:g} s for {what}")
        time.sleep(every)


# --------------------------------------------------------------------------- the report


@dataclass
class Report:
    rows: list[tuple[str, str, str, float]] = field(default_factory=list)  # phase, PASS or FAIL, what, seconds
    phase: str = ""

    def add(self, ok: bool, what: str, detail: str = "", seconds: float = 0.0) -> bool:
        self.rows.append((self.phase, "PASS" if ok else "FAIL", what, seconds))
        print(f"  {'PASS' if ok else 'FAIL'}  {what}" + (f"  ({seconds:.0f} s)" if seconds >= 1 else ""), flush=True)
        if not ok and detail:
            print("        " + detail.strip().replace("\n", "\n        "), flush=True)
        return ok

    @contextlib.contextmanager
    def step(self, what: str) -> Iterator[None]:
        """A step the rest of the phase needs."""
        started = time.monotonic()
        try:
            yield
        except Exception as exc:
            self.add(False, what, str(exc) or repr(exc), time.monotonic() - started)
            raise Failed(what) from exc
        self.add(True, what, seconds=time.monotonic() - started)

    @property
    def failed(self) -> int:
        return sum(row[1] == "FAIL" for row in self.rows)


# --------------------------------------------------------------------------- the owner's own apps

# A page that keeps notes in a file. It tells its version and which copy answers, and every start leaves a line in the
# data, so two copies cannot run unnoticed.
NOTES_CGI = r"""#!/bin/sh
echo "Content-Type: text/plain"
echo
if [ "$REQUEST_METHOD" = POST ]; then head -c "$CONTENT_LENGTH" >> /data/notes.txt; echo >> /data/notes.txt; fi
echo "version $(busybox | head -n 1 | cut -d ' ' -f 2)"
echo "copy $(hostname)"
sed "s/^/note /" /data/notes.txt
"""
# Counts visits in Valkey, which runs on whatever phone the Master chose for it.
COUNTER_CGI = r"""#!/bin/sh
echo "Content-Type: text/plain"
echo
printf 'AUTH %s\r\nINCR visits\r\nQUIT\r\n' "$DB_PASSWORD" | nc -w 3 "${DB%:*}" "${DB##*:}" | tr -d '\r'
"""


def web_app(name: str, port: int, cgi: str, *, version: str = NEW_VERSION, data: bool = False, env: dict[str, str] | None = None) -> dict[str, Any]:
    script = (f"mkdir -p /tmp/www/cgi-bin && printf '%s' \"$PAGE\" > /tmp/www/cgi-bin/{name} && chmod 755 /tmp/www/cgi-bin/{name}"
              + (" && touch /data/notes.txt && echo \"$(hostname)\" >> /data/starts.txt" if data else "")
              + " && exec httpd -f -p 8080 -h /tmp/www")
    return {
        "name": name, "type": "app", "mode": "service", "category": "dev", "tags": ["test"],
        "description": f"Test page {name}", "hardware_notes": "", "arch": "any", "arches": ["arm64", "amd64"],
        "min_ram_mb": 8, "max_ram_mb": 64, "max_cpus": 0.5, "thermal_pausable": False, "preferred_tiers": [3],
        "persistent_dir": name, "ports": [{"proto": "tcp", "internal": 8080, "expose": port}],
        "healthcheck": {"tcp": 8080, "interval_sec": 30}, "env_defaults": {"PAGE": cgi, **(env or {})},
        "adapters": {"tier3_docker": {
            "image": f"{BUSYBOX}:{version}", "network_mode": "bridge",
            "mounts": [{"subpath": "data", "container": "/data"}] if data else [],
            "env": {}, "no_new_privileges": True, "pids_limit": 64, "cap_drop": ["ALL"], "run_as_worker_user": True,
            "command": ["sh", "-c", script],
        }},
    }


NOTES, NOTES_PORT = "notes", 18080
COUNTER, COUNTER_PORT = "visits", 18081
WHOAMI_PORT = 8109  # apps/whoami.json
STACK = {
    "name": "visits-stack", "type": "stack", "category": "dev", "tags": ["test"], "description": "A page and its database",
    "hardware_notes": "", "services": [
        {"app": "valkey", "env": {}, "node": None, "tier": None},
        {"app": COUNTER, "env": {"DB": "{{service:valkey}}", "DB_PASSWORD": "{{secret:valkey}}"}, "node": None, "tier": None}],
}


# --------------------------------------------------------------------------- the phases


class Life:
    """What happens to the cluster, in order. Every phase only uses what an owner has."""

    def __init__(self, lab: Lab, report: Report) -> None:
        self.lab, self.report = lab, report
        self.tokens: dict[str, str] = {}
        self.step, self.check, self.pc, self.on = report.step, report.add, lab.pc, lab.on

    # -- small helpers

    def publish(self, folder: str, commit: str) -> None:
        """Put a Git repository whose `main` is `commit`, and its install.sh, on the `internet` machine."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "phonecluster.git"
            git("init", "-q", "--bare", "-b", "main", str(repo))
            git("push", "-q", str(repo), f"{commit}:refs/heads/main")
            git("update-server-info", cwd=repo)  # a plain web server is enough for `git clone` then
            (Path(tmp) / "install.sh").write_text(git("show", f"{commit}:install.sh"), encoding="utf-8")
            box = self.lab.box("internet")
            self.lab.root("internet", f"mkdir -p /srv/www/{folder} && rm -rf /srv/www/{folder}/phonecluster.git")
            for name in ("phonecluster.git", "install.sh"):
                self.lab.sh("cp", str(Path(tmp) / name), f"{box}:/srv/www/{folder}/")
            self.lab.root("internet", f"chmod -R a+rX /srv/www/{folder}")

    def installer(self, folder: str, args: str) -> str:
        """The one-line command of the README, with this computer's Git server instead of GitHub."""
        return (f"curl -fsSL http://internet/{folder}/install.sh | "
                f"PHONECLUSTER_REPO_URL=http://internet/{folder}/phonecluster.git bash -s -- {args}")

    def status(self, master: str = "master") -> dict[str, dict[str, Any]]:
        return {n["id"]: n for n in self.pc("status --json", on=master).json()["nodes"]}

    def online(self, *names: str, master: str = "master", timeout: float = 60) -> None:
        def all_up() -> bool:
            nodes = self.status(master)
            return all(nodes.get(n, {}).get("online") for n in names)
        wait_for(all_up, timeout, f"{', '.join(names)} online in `pc status`")

    def through_master(self, port: int, path: str = "", *, body: str | None = None, master: str = "master") -> str:
        """What a browser at home gets from the Master's address: the page, or "" when there is none."""
        code, text = self.lab.http(f"http://{self.lab.ip(master)}:{port}/{path}", body=body)
        return text if code == 200 else ""

    def notes(self, *, write: str | None = None) -> dict[str, Any]:
        """The notes page through the Master: {"version", "copy", "notes"}; empty when it does not answer."""
        text = self.through_master(NOTES_PORT, f"cgi-bin/{NOTES}", body=write)
        fields = [line.partition(" ")[::2] for line in text.splitlines()]
        if not any(k == "version" for k, _ in fields):
            return {}
        return {**{k: v for k, v in fields if k != "note"}, "notes": [v for k, v in fields if k == "note" and v]}

    def notes_are(self, version: str, *wanted: str) -> bool:
        page = self.notes()
        return page.get("version", "").startswith(f"v{version}.") and all(any(w in n for n in page["notes"]) for w in wanted)

    def where(self, *, master: str = "master") -> dict[str, list[str]]:
        """App -> phones it runs on, as `pc apps ps` shows it."""
        out: dict[str, list[str]] = {}
        for row in self.pc("apps ps --json", on=master).json()["services"]:
            if row["status"] == "running":
                out.setdefault(row["name"], []).append(row["node_id"])
        return out

    def has_note(self, text: str) -> bool:
        return any(text in n for n in self.notes().get("notes", []))

    def import_app(self, profile: dict[str, Any], *, on: str = "master") -> None:
        self.on(on, f"cat > {profile['name']}.json && pc apps import {profile['name']}.json --yes --overwrite", stdin=json.dumps(profile))

    def settings(self, changes: dict[str, Any], *, on: str = "master") -> None:
        """Edit config/cluster.json, as the guides tell the owner to."""
        self.on(on, "cd ~/phonecluster/config && python3 -c 'import json, sys; d = json.load(open(\"cluster.json\")); "
                    "d.update(json.load(sys.stdin)); json.dump(d, open(\"cluster.json\", \"w\"), indent=2)'", stdin=json.dumps(changes))

    def failover_on(self) -> None:
        self.settings({"failover": {"enabled": True, "grace_sec": 30, "min_failed_polls": 3, "recovery_sec": 30}})
        wait_for(lambda: self.api("reliability")["failover"]["enabled"], 40, "the running dashboard to read the changed settings")

    def api(self, path: str, body: Any = None, *, master: str = "master") -> Any:
        """The dashboard's HTTP API with the token of `pc token`."""
        if master not in self.tokens:
            self.tokens[master] = self.pc("token", on=master).out.split()[0]
        code, text = self.lab.http(f"http://{self.lab.ip(master)}:8080/api/{path}", token=self.tokens[master], body=body, timeout=30)
        if code not in (200, 202):
            raise Failed(f"/api/{path} answered {code}: {text[-500:]}")
        return json.loads(text)

    def follow_move(self, out: str, source: str) -> None:
        """Beside a running dashboard, `pc` leaves the last step of a move to the owner, and says which one."""
        if f"pc apps remove whoami --node {source}" in out:
            wait_for(lambda: "Hostname:" in self.through_master(WHOAMI_PORT), 30, "whoami on the Master's port")
            self.pc(f"apps remove whoami --node {source}")
        elif len(self.where().get("whoami", [])) != 1:
            raise Failed(out)

    def two_phones(self) -> tuple[str, str]:
        """The phone with the notes, on which whoami runs too, and the other phone that can run Docker apps."""
        where = self.where()
        home = where[NOTES][0]
        if where["whoami"] != [home]:
            self.follow_move(self.pc(f"apps move whoami --to {home}", ok=(0, 1)).out, where["whoami"][0])
        return home, next(n for n in ("node1", "node2") if n != home)

    # -- the phases

    def setup(self) -> None:
        """machines, network, Git server and image registry (not PhoneCluster)"""
        lab = self.lab
        with self.step("the machines start, and `internet` has the code and the app images"):
            lab.prepare()
            lab.boot("internet", "master", "node1", "node2", "node3")
            self.publish("new", snapshot())
            images = lab.logs / "images.tar"
            lab.sh("save", *(["-m"] if lab.podman else []), "-o", str(images), *(f"docker.io/{'' if '/' in i else 'library/'}{i}" for i in APP_IMAGES))
            lab.sh("cp", str(images), f"{lab.box('internet')}:/srv/images.tar")
            images.unlink()
            push = "docker load -q -i /srv/images.tar && rm /srv/images.tar"
            for image in APP_IMAGES:
                target = f"127.0.0.1:5000/{'' if '/' in image else 'library/'}{image}"
                push += f" && docker tag {image} {target} && docker push -q {target}"
            # A new version of the notes app that cannot work: it starts, but another program is in it.
            broken = f"127.0.0.1:5000/library/{BUSYBOX}:{BROKEN_VERSION}"
            late = f"127.0.0.1:5000/library/{BUSYBOX}:{LATE_VERSION}"  # a version that no phone has yet
            lab.root("internet", f"{push} && docker tag {WHOAMI} {broken} && docker push -q {broken} && "
                                 f"docker tag {BUSYBOX}:{NEW_VERSION} {late} && docker push -q {late}")
            self.owner_logs_in("master", "node1", "node2", "node3")

    def owner_logs_in(self, *names: str) -> None:
        """The owner's laptop gets an SSH key for every machine. PhoneCluster knows nothing of it."""
        lab = self.lab
        key = lab.root("internet", "mkdir -p -m 700 ~/.ssh && cd ~/.ssh && { [ -f id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f id_ed25519; } && "
                       "printf 'StrictHostKeyChecking no\\nUserKnownHostsFile /dev/null\\nLogLevel ERROR\\nControlMaster auto\\n"
                       "ControlPath /run/e2e/%%h\\nControlPersist 600\\nConnectTimeout 5\\n' > config && cat id_ed25519.pub").strip()
        for name in names:
            lab.root(name, f"install -d -m 700 -o {USER} -g {USER} /home/{USER}/.ssh && cat >> /home/{USER}/.ssh/authorized_keys && "
                           f"chown {USER}:{USER} /home/{USER}/.ssh/authorized_keys && chmod 600 /home/{USER}/.ssh/authorized_keys", input=key + "\n")
            wait_for(lambda name=name: self.on(name, "echo in", ok=None).out.strip() == "in", 20, f"SSH to {name}")

    def install(self) -> None:
        """the Master: the README's one-line installer with --service"""
        lab = self.lab
        lab.root("master", f"echo '{USER} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/pi")  # as on Raspberry Pi OS
        with self.step("the one-line installer sets up the Master and its dashboard service"):
            out = self.on("master", self.installer("new", "--master --non-interactive --service"), timeout=240).out
            for text in ("PhoneCluster Installed!", f"http://{lab.ip('master')}:8080", "pc sync --node node0"):
                if text not in out:
                    raise Failed(f"the installer did not say {text!r}:\n{out[-1500:]}")
        with self.step("the dashboard answers at the address the installer showed"):
            wait_for(lambda: "PhoneCluster" in lab.http(f"http://{lab.ip('master')}:8080/")[1], 20, "the dashboard")
        with self.step("the installer's next step gives the Master a worker of its own"):
            out = self.pc("sync --node node0").out
            if "It starts again after a reboot" not in out:
                raise Failed(out[-1500:])
            self.online("node0")

    def pair(self) -> None:
        """three phones, three ways: `install.sh --join`, `pc ssh-setup --docker`, and `pc join` with the OpenRC script"""
        lab = self.lab
        lab.root("node1", f"echo '{USER} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/pi")
        with self.step("node1 joins with the one-line installer; a wrong PIN is refused, the right one works"):
            with lab.terminal("master", "pc pair") as pair:
                pin = pair.expect(r"PIN : >>>\s+([\d-]+)").group(1)
                code = pair.expect(r"pc join (\S+/[0-9A-F]{4}-[0-9A-F]{4})").group(1)
                wrong = f"{(int(pin.replace('-', '')) + 1) % 1000000:06d}"
                with lab.terminal("node1", self.installer("new", f"--join {code}")) as join:
                    join.expect("Enter the 6-digit Pairing PIN")
                    join.type(wrong)
                    join.expect("(?i)pairing failed.*PIN")
                    join.end(ok=1)
                with lab.terminal("node1", f"pc join {code} --trust-ssh") as join:
                    join.expect("Enter the 6-digit Pairing PIN")
                    join.type(pin)
                    join.expect("Assigned Node ID : node1")
                    join.expect("starts again at boot")
                    join.end()
                pair.expect("Securely paired 'node1'")
                pair.end()
        with self.step("node2, a postmarketOS phone, is set up from the Master with `pc ssh-setup --docker` and its password"):
            with lab.terminal("master", f"pc ssh-setup {USER}@{lab.ip('node2')} --docker") as add:
                while add.expect(r"(?i)password[^\n]*:|answers over pinned TLS").group(0).lower().startswith("password"):
                    add.type(PASSWORD)
                add.end()
        with self.step("node3, also postmarketOS, joins from its own keyboard as docs/PHONES.md says"):
            self.on("node3", self.installer("new", "--worker --non-interactive"))
            with lab.terminal("master", "pc pair") as pair:
                pin = pair.expect(r"PIN : >>>\s+([\d-]+)").group(1)
                code = pair.expect(r"pc join (\S+/[0-9A-F]{4}-[0-9A-F]{4})").group(1)
                with lab.terminal("node3", f"pc join {code}") as join:
                    join.expect("Enter the 6-digit Pairing PIN")
                    join.type(pin)
                    join.expect(r"Trust Master's SSH public key.*\[Y/n\]")
                    join.type("")
                    join.expect("Assigned Node ID : node3")
                    boot = join.expect(r"(doas sh \S+/09_postmarketos_node_setup.sh .*)").group(1).strip()
                    join.end()
                pair.end()
            with lab.terminal("node3", boot) as setup:
                setup.expect("(?i)password")
                setup.type(PASSWORD)
                setup.end()
        with self.step("`pc status` shows the Master and all three phones online, two of them for Docker apps"):
            self.online("node0", "node1", "node2", "node3")
            wait_for(lambda: [n for n, row in self.status().items() if row["tier"] == 3] == ["node1", "node2"], 20, "Tier 3 for node1 and node2")

    def doctor(self) -> None:
        """`pc doctor` and `pc selftest`"""
        with self.step("`pc doctor` finds nothing that failed"):
            out = self.pc("doctor").out
            if ", 0 failed" not in out or "All 4/4 nodes online" not in out:
                raise Failed(out[-2500:])
        with self.step("`pc selftest`: an app and a job on every phone, reached through the Master"):
            self.pc("selftest")

    def deploy(self) -> None:
        """an app from the catalog, an app of the owner that keeps data, and a stack of two apps"""
        lab = self.lab
        with self.step("`pc apps deploy whoami`: it answers on the Master's address"):
            self.pc("apps deploy whoami --node node1")
            wait_for(lambda: "Hostname:" in self.through_master(WHOAMI_PORT), 30, "whoami on the Master's port")
        with self.step("`pc apps import` and `pc apps deploy` for an app of the owner's own, which keeps data"):
            self.import_app(web_app(NOTES, NOTES_PORT, NOTES_CGI, version=OLD_VERSION, data=True))
            self.pc(f"apps deploy {NOTES} --node node1")
            wait_for(self.notes, 30, "the notes page on the Master's port")
            self.notes(write="buy milk")
            wait_for(lambda: self.notes_are(OLD_VERSION, "buy milk"), 5, "the note")
        with self.step("a stack: the page finds its database on whatever phone the Master chose"):
            self.import_app(web_app(COUNTER, COUNTER_PORT, COUNTER_CGI, env={"DB": "", "DB_PASSWORD": ""}))
            self.import_app(STACK)
            self.pc("apps deploy visits-stack")
            first = wait_for(lambda: re.search(r"^:(\d+)$", self.through_master(COUNTER_PORT, f"cgi-bin/{COUNTER}"), re.M), 40, "a count")
            again = re.search(r"^:(\d+)$", self.through_master(COUNTER_PORT, f"cgi-bin/{COUNTER}"), re.M)
            if not again or int(again.group(1)) != int(first.group(1)) + 1:
                raise Failed("the second visit was not counted")
        with self.step("`pc apps ps` and the dashboard show the four apps, one copy each"):
            where = self.where()
            if sorted(where) != sorted(["whoami", NOTES, "valkey", COUNTER]) or any(len(v) != 1 for v in where.values()):
                raise Failed(f"`pc apps ps` shows {where}")
            shown = {a["name"]: a["node_id"] for a in self.api("apps/deployed")["services"]}
            if shown != {name: nodes[0] for name, nodes in where.items()}:
                raise Failed(f"the dashboard shows {shown}, `pc apps ps` shows {where}")

    def backup(self) -> None:
        """`pc backup run`, `verify` and `status`"""
        with self.step("`pc backup run` backs up both apps that keep data, and checks each copy"):
            self.pc("backup run")
            self.pc("backup verify")
        with self.step("`pc backup status` shows both as good and checked"):
            rows = {r["app"]: r for r in self.pc("backup status --json").json()["apps"]}
            for app in (NOTES, "valkey"):
                if not rows.get(app, {}).get("last_success_at") or not rows[app].get("usable_verified_at"):
                    raise Failed(f"{app}: {rows.get(app)}")

    def upgrade(self) -> None:
        """an upgrade, the way back, and an upgrade that does not work"""
        def new_version(version: str) -> None:
            self.import_app(web_app(NOTES, NOTES_PORT, NOTES_CGI, version=version, data=True))

        with self.step(f"`pc apps upgrade`: {OLD_VERSION} to {NEW_VERSION}, and the data is still there"):
            new_version(NEW_VERSION)
            if NOTES not in self.pc("apps upgrade").out:
                raise Failed("`pc apps upgrade` does not list the outdated app")
            self.pc(f"apps upgrade {NOTES}", timeout=400)
            wait_for(lambda: self.notes_are(NEW_VERSION, "buy milk"), 20, "the new version with the old note")
        with self.step(f"`pc apps rollback`: back to {OLD_VERSION}, with what was written since"):
            self.notes(write="call mum")
            self.pc(f"apps rollback {NOTES}", timeout=400)
            wait_for(lambda: self.notes_are(OLD_VERSION, "buy milk", "call mum"), 20, "the old version with both notes")
        with self.step("an upgrade that cannot work ends with code 3, and the old version runs again by itself"):
            new_version(BROKEN_VERSION)
            self.pc(f"apps upgrade {NOTES} --wait 30", timeout=400, ok=3)
            wait_for(lambda: self.notes_are(OLD_VERSION, "buy milk", "call mum"), 20, "the old version with both notes")
            if self.where().get(NOTES) != ["node1"]:
                raise Failed(f"`pc apps ps` shows {self.where()}")
        with self.step("the next good version still installs"):
            new_version(NEW_VERSION)
            self.pc(f"apps upgrade {NOTES}", timeout=400)
            wait_for(lambda: self.notes_are(NEW_VERSION, "buy milk", "call mum"), 20, "the new version with both notes")

    def failover(self) -> None:
        """a phone loses its power: apps without data move, an app with data waits for the owner; then the phone returns"""
        lab = self.lab
        with self.step("`failover` in cluster.json: the running dashboard follows it without a restart"):
            home, other = self.two_phones()
            self.failover_on()
            # A restore refuses a phone that still has data of the app, from an earlier run with --reuse for example.
            self.on(other, f"cd ~/phonecluster/docker-data && {{ [ ! -d {NOTES} ] || mv {NOTES} {NOTES}-$(date +%s); }}")
            self.pc("backup run")
            self.pc("backup verify")
            newest = f"written at {time.time():.0f}"
            self.notes(write=newest)
        port = {"whoami": WHOAMI_PORT, NOTES: f"{NOTES_PORT}/cgi-bin/{NOTES}"}
        urls = {f"{app}_{node}": f"http://{lab.ip(node)}:{port[app]}" for app in port for node in (home, other)}
        with Watch(lab, **urls, whoami=f"http://{lab.ip('master')}:{WHOAMI_PORT}") as watch:
            wait_for(lambda: watch.up("whoami") and watch.up(f"{NOTES}_{home}"), 20, "the watch to begin")
            with self.step(f"{home} loses its power: after the waiting time whoami runs on {other} and answers at the same address"):
                gone = time.time()
                lab.power_off(home)
                wait_for(lambda: watch.up(f"whoami_{other}"), 120, f"whoami on {other}")
                if watch.since(f"whoami_{other}") - gone < 30:
                    raise Failed(f"it moved after {watch.since(f'whoami_{other}') - gone:.0f} s, before the 30 seconds of grace_sec")
                wait_for(lambda: watch.up("whoami"), 20, "whoami on the Master's port")
            with self.step("the notes, which keep data, did not move; `pc failover status` says what the owner can do"):
                out = wait_for(lambda: (lambda o: o if "WAITING: 'notes'" in o else "")(self.pc("failover status").out), 30, "WAITING in `pc failover status`")
                for text in (f"{home}  UNREACHABLE", "Newest verified backup: snap-", f"pc failover restore {NOTES} --to {other}"):
                    if text not in out:
                        raise Failed(f"`pc failover status` does not say {text!r}:\n{out}")
                if watch.up(f"{NOTES}_{other}"):
                    raise Failed(f"an empty copy of the notes runs on {other}")
            with self.step("that command warns about newer data, asks, and brings the notes back from the backup"):
                with lab.terminal("master", f"pc failover restore {NOTES} --to {other}") as restore:
                    restore.expect(f"WARNING: anything '{NOTES}' saved after .* will NOT be in the restored copy")
                    restore.expect("Type 'yes' to restore")
                    restore.type("yes")
                    restore.expect(f"Done: '{NOTES}' now runs on {other}")
                    restore.end()
                page = wait_for(self.notes, 30, "the notes on the Master's port")
                if not any("buy milk" in n for n in page["notes"]) or newest in page["notes"]:
                    raise Failed(f"the restored notes are {page['notes']}")
            with self.step(f"{home} returns: its old copies are stopped"):
                lab.power_on(home)
                lab.ready(home)
                self.online(home)
                wait_for(lambda: all(self.where().get(app) == [other] for app in port), 60, f"one copy of each app, on {other}")
                wait_for(lambda: not any(watch.up(f"{app}_{home}") for app in port), 10, f"nothing to answer on {home} any more")
            for app in port:
                # The phone starts its old copies at boot, before the Master can see it. docs/SETUP_GUIDE.md says so.
                twice = watch.both(f"{app}_{home}", f"{app}_{other}")
                self.check(twice <= 30, f"the old copy of {app} ran beside the new one for {twice:.0f} s, and 30 s are the limit")
        with self.step("what was written after the backup is still on the phone that returned"):
            if newest not in self.on(home, f"cat ~/phonecluster/docker-data/{NOTES}/data/notes.txt").out:
                raise Failed("the note is gone")
        with self.step("`pc failover status` has nothing left to do"):
            wait_for(lambda: "Nothing waiting." in self.pc("failover status").out, 60, "'Nothing waiting.'")

    def partition(self) -> None:
        """the network between the Master and one phone fails, first briefly, then for longer; both keep running"""
        lab = self.lab
        with self.step("start with whoami and the notes on the same phone"):
            home, other = self.two_phones()
            self.failover_on()
            wait_for(self.notes, 30, "the notes page on the Master's port")
            moves = self.pc("failover events").out.count("was moved")
        with self.step("a cut of 15 seconds, shorter than grace_sec, moves nothing"):
            lab.unplug(home, "master")
            time.sleep(15)
            lab.plug_in(home, "master")
            self.online(home)
            wait_for(self.notes, 30, "the notes page on the Master's port")
            where, now = self.where(), self.pc("failover events").out
            if where["whoami"] != [home] or where[NOTES] != [home] or now.count("was moved") != moves:
                raise Failed(f"`pc apps ps` shows {where}\n{now}")
        port = {"whoami": WHOAMI_PORT, NOTES: f"{NOTES_PORT}/cgi-bin/{NOTES}"}
        urls = {f"{app}_{node}": f"http://{lab.ip(node)}:{port[app]}" for app in port for node in (home, other)}
        with Watch(lab, **urls) as watch:
            wait_for(lambda: watch.up(f"whoami_{home}") and watch.up(f"{NOTES}_{home}"), 20, "the watch to begin")
            with self.step(f"a longer cut: whoami answers from {other}, and the notes wait although their phone still runs them"):
                lab.unplug(home, "master")
                wait_for(lambda: watch.up(f"whoami_{other}"), 120, f"whoami on {other}")
                wait_for(lambda: "Hostname:" in self.through_master(WHOAMI_PORT), 20, "whoami on the Master's port")
                wait_for(lambda: "WAITING: 'notes'" in self.pc("failover status").out, 30, "WAITING in `pc failover status`")
                if not watch.up(f"{NOTES}_{home}"):
                    raise Failed("the notes stopped on their own phone")
            with self.step(f"the network is back: {home} stops its old whoami, and the notes answer at the Master again"):
                lab.plug_in(home, "master")
                healed = time.time()
                wait_for(lambda: not watch.up(f"whoami_{home}"), 60, f"the old whoami on {home} to stop")
                wait_for(lambda: self.has_note("buy milk"), 60, "the notes on the Master's port")
                wait_for(lambda: [self.where().get(a) for a in port] == [[other], [home]], 30, "one copy of each app")
            self.check(watch.since(f"whoami_{home}") - healed < 30, "the old copy was gone within 30 seconds after that")
            self.check(watch.both(f"{NOTES}_{home}", f"{NOTES}_{other}") == 0, "there were never two running copies of the notes")
        with self.step("`pc failover status` has nothing left to do"):
            wait_for(lambda: "Nothing waiting." in self.pc("failover status").out, 60, "'Nothing waiting.'")

    def restart(self) -> None:
        """the Master loses its power in the middle of a deploy"""
        lab = self.lab
        late = web_app("late", 18082, NOTES_CGI.replace("/data/notes.txt", "/dev/null"), version=LATE_VERSION)
        before = self.where()
        node = before[NOTES][0]
        with self.step(f"the Master's power goes while {node} still downloads the new app"):
            self.import_app(late)
            lab.root("internet", "pkill -STOP docker-registry")  # a very slow download
            try:
                with lab.terminal("master", f"pc apps deploy late --node {node}"):
                    wait_for(lambda: lab.root(node, "pgrep -f 'docker (pull|run).*busybox' || true").strip(), 30, f"the download on {node}")
                    lab.power_off("master")
            finally:
                lab.root("internet", "pkill -CONT docker-registry")
        with self.step("the Master starts again by itself, with its worker, all phones and every app"):
            lab.power_on("master")
            lab.ready("master")
            wait_for(lambda: self.through_master(8080), 60, "the dashboard")
            self.online("node0", "node1", "node2", "node3")
            wait_for(lambda: {a: n for a, n in self.where().items() if a != "late"} == before, 60, "the same apps on the same phones")
            wait_for(lambda: self.notes() and self.through_master(WHOAMI_PORT) and self.through_master(COUNTER_PORT, f"cgi-bin/{COUNTER}"),
                     30, "the apps on the Master's ports")
        with self.step("the same deploy again gives one running copy, which answers at the Master"):
            self.pc(f"apps deploy late --node {node}")
            wait_for(lambda: "copy" in self.through_master(18082, "cgi-bin/late"), 30, "the late app on the Master's port")
            copies = lab.root(node, "docker ps -a --format '{{.Names}}' | grep -c late").strip()
            if self.where()["late"] != [node] or copies != "1":
                raise Failed(f"`pc apps ps` shows {self.where()}, Docker on {node} has {copies} containers")
            self.pc("apps remove late --purge-data")

    def remove(self) -> None:
        """`pc node drain` and `pc node remove`, as docs/UNINSTALL.md says"""
        with self.step("`pc node drain` moves whoami away, and says which app needs the owner because it keeps data"):
            home, other = self.two_phones()
            out = self.pc(f"node drain {home}", ok=(0, 1)).out
            self.follow_move(out, home)
            if self.where()["whoami"] != [other] or NOTES not in out or not self.notes():
                raise Failed(out)
        with self.step("the notes move by hand: prepare, copy the data, finish"):
            self.pc(f"apps move {NOTES} --to {other} --prepare")
            self.pc(f"apps stop {NOTES} --node {home}")
            data = f"phonecluster/docker-data/{NOTES}"
            tar = self.on(home, f"tar -C {data} -cz . | base64").out
            self.on(other, f"mkdir -p {data} && base64 -d | tar -C {data} -xz", stdin=tar)
            out = self.pc(f"apps move {NOTES} --finish", ok=(0, 1)).out
            wait_for(lambda: self.has_note("buy milk"), 60, "the notes on the Master's port")
            if f"pc apps remove {NOTES} --node {home}" in out:
                self.pc(f"apps remove {NOTES} --node {home}")
            if self.where()[NOTES] != [other]:
                raise Failed(out)
        with self.step(f"`pc node remove {home}`: the phone is gone from `pc status` and the apps still answer"):
            for app, nodes in self.where().items():
                if home in nodes:  # part of the stack; its data goes with the phone
                    self.pc(f"apps remove {app} --node {home}")
            self.pc(f"node remove {home} --purge-udev")
            if home in self.status() or not self.notes() or not self.through_master(WHOAMI_PORT):
                raise Failed(f"`pc status` still shows {home}, or an app does not answer")
            self.online("node0", other, "node3")
            wait_for(lambda: home not in [n["id"] for n in self.api("status")["nodes"]], 40, f"the dashboard to forget {home}")

    def update(self) -> None:
        """a cluster of its own, installed from an older commit, is updated with `pc update --sync` while its apps run"""
        lab = self.lab
        boss, phone = "oldmaster", "oldnode"
        pc = lambda args, **kw: self.pc(args, on=boss, **kw)  # noqa: E731
        ids = "docker ps --no-trunc --format '{{.Names}} {{.ID}} {{.RunningFor}}' | cut -d ' ' -f 1,2 | sort"
        with self.step(f"a Master and a phone are installed at commit {OLD_COMMIT} and paired"):
            for name in lab.running - {"internet", boss, phone}:  # the first cluster is not needed any more
                lab.sh("rm", "-f", "-v", *(["-t", "0"] if lab.podman else []), lab.box(name), check=False)
                lab.running.discard(name)
            lab.boot(boss, phone)
            self.publish("old", OLD_COMMIT)
            self.owner_logs_in(boss, phone)
            for name in (boss, phone):
                lab.root(name, f"echo '{USER} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/pi")
            self.on(boss, self.installer("old", "--master --non-interactive --service"), timeout=240)
            pc("sync --node node0")
            with lab.terminal(boss, "pc pair") as pair:
                pin = pair.expect(r"PIN : >>>\s+([\d-]+)").group(1)
                code = pair.expect(r"pc join (\S+/[0-9A-F]{4}-[0-9A-F]{4})").group(1)
                self.on(phone, self.installer("old", "--worker --non-interactive"), timeout=240)
                with lab.terminal(phone, f"pc join {code} --trust-ssh") as join:
                    join.expect("Enter the 6-digit Pairing PIN")
                    join.type(pin)
                    join.expect("Assigned Node ID : node1")
                    join.end()
                pair.end()
            with lab.terminal(boss, "pc sync --node-id node1 --setup-keys") as sync:  # once, says docs/SETUP_GUIDE.md
                while not (asked := sync.expect(r"\(yes/no|password: ?$|Sync complete").group(0)).startswith("Sync"):
                    sync.type("yes" if "yes" in asked else PASSWORD)
                sync.end()
            self.online("node0", "node1", master=boss)
        with self.step("whoami and the notes run on it"):
            self.import_app(web_app(NOTES, NOTES_PORT, NOTES_CGI, data=True), on=boss)
            pc("apps deploy whoami")
            pc(f"apps deploy {NOTES}")
            wait_for(lambda: self.through_master(NOTES_PORT, f"cgi-bin/{NOTES}", master=boss), 30, "the notes page")
            self.through_master(NOTES_PORT, f"cgi-bin/{NOTES}", body="from the old version", master=boss)
            wait_for(lambda: "Hostname:" in self.through_master(WHOAMI_PORT, master=boss), 30, "whoami")
            page = self.through_master(8080, master=boss)
        with self.step("`pc update --sync` brings both to the new code"):
            new = snapshot()
            self.publish("old", new)
            told = pc("update --sync", timeout=300).out
            if self.on(boss, "git -C ~/phonecluster rev-parse HEAD").out.strip() != new:
                raise Failed("the Master's folder is not at the new commit")
            sums = "cd ~/phonecluster && cat phonecluster/*.py phonecluster_cli.py | sha256sum"
            if self.on(phone, sums).out != self.on(boss, sums).out:
                raise Failed("the phone has other code than the Master")
            self.online("node0", "node1", master=boss)
        def answer() -> None:
            wait_for(lambda: "from the old version" in self.through_master(NOTES_PORT, f"cgi-bin/{NOTES}", master=boss), 40, "the note")
            wait_for(lambda: "Hostname:" in self.through_master(WHOAMI_PORT, master=boss), 40, "whoami")

        with self.step("both apps answer with their data at the same address"):
            answer()
        with self.step("the next `pc sync` restarts the worker but no app"):  # the first one may, once
            before = lab.root(phone, ids)
            pc("sync")
            self.online("node0", "node1", master=boss)
            answer()
            after = lab.root(phone, ids)
            if after != before:
                raise Failed(f"containers before:\n{before}\nafter:\n{after}")
        with self.step("the dashboard runs the new code too, after the restart that the update asks for"):
            restart = "sudo systemctl restart phonecluster-dashboard"
            if restart not in told:
                raise Failed("`pc update --sync` does not say that the dashboard must be restarted")
            self.on(boss, restart)
            wait_for(lambda: self.through_master(8080, master=boss) not in ("", page), 30, "another page than before")
        with self.step("`pc doctor` and `pc selftest` find nothing wrong"):
            out = pc("doctor").out
            if ", 0 failed" not in out:
                raise Failed(out[-2500:])
            pc("selftest")
        with self.step("the updated cluster can back up and redeploy its old apps"):
            pc(f"backup run {NOTES}")
            pc(f"backup verify {NOTES}")
            pc(f"apps deploy {NOTES}")
            wait_for(lambda: "from the old version" in self.through_master(NOTES_PORT, f"cgi-bin/{NOTES}", master=boss), 30, "the note")


# Phase -> the phases it needs, in the order they run. `setup` is always done.
PHASES: dict[str, tuple[str, ...]] = {
    "setup": (), "install": ("setup",), "pair": ("install",), "doctor": ("pair",), "deploy": ("pair",),
    "backup": ("deploy",), "upgrade": ("deploy",), "failover": ("deploy",), "partition": ("deploy",),
    "restart": ("deploy",), "remove": ("deploy",), "update": ("setup",),
}


def git(*args: str, cwd: Path = REPO, env: dict[str, str] | None = None) -> str:
    who = {"GIT_AUTHOR_NAME": "e2e", "GIT_AUTHOR_EMAIL": "e2e@example.invalid",
           "GIT_COMMITTER_NAME": "e2e", "GIT_COMMITTER_EMAIL": "e2e@example.invalid"}
    return subprocess.run(["git", *args], cwd=cwd, env={**os.environ, **who, **(env or {})}, check=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True).stdout


def snapshot() -> str:
    """The commit to test: HEAD, or HEAD plus everything that is not committed yet (without touching the index)."""
    head = git("rev-parse", "HEAD").strip()
    if not git("status", "--porcelain").strip():
        return head
    with tempfile.TemporaryDirectory() as tmp:
        env = {"GIT_INDEX_FILE": str(Path(tmp) / "index")}
        git("read-tree", "HEAD", env=env)
        git("add", "-A", env=env)
        return git("commit-tree", git("write-tree", env=env).strip(), "-p", head, "-m", "changes that are not committed").strip()


def free_watchers() -> int:
    """How many more programs of this user may watch files (fs.inotify.max_user_instances). systemd needs a few each."""
    libc, fds = ctypes.CDLL(None), []  # type: ctypes.CDLL, list[int]
    while len(fds) < 200 and (fd := libc.inotify_init1(os.O_CLOEXEC)) >= 0:
        fds.append(fd)
    for fd in fds:
        os.close(fd)
    return len(fds)


def selection(names: list[str], done: list[str]) -> list[str]:
    """The phases to run: the named ones (none = all) and what they need, without what is done already."""
    wanted: set[str] = set()

    def need(name: str) -> None:
        if name not in wanted and (name in names or name not in done):
            wanted.add(name)
            for before in PHASES[name]:
                need(before)
    for name in names or list(PHASES):
        need(name)
    return [name for name in PHASES if name in wanted]


def main() -> int:
    ap = argparse.ArgumentParser(description="A real cluster in containers, from installation to removal (see the top of this file).")
    ap.add_argument("phases", nargs="*", help="only these phases, after the ones they need (default: all)")
    ap.add_argument("--list", action="store_true", help="show the phases")
    ap.add_argument("--keep", action="store_true", help="leave the machines running at the end")
    ap.add_argument("--reuse", action="store_true", help="go on with the machines that --keep left; the phases must be named")
    ap.add_argument("--clean", action="store_true", help="remove the machines, their network and their images, and end")
    ap.add_argument("--engine", default="", help="podman or docker (default: the first one found)")
    ap.add_argument("--prefix", default="pc-e2e", help="start of all container, network and image names")
    ap.add_argument("--logs", type=Path, default=Path(tempfile.gettempdir()) / f"pc-e2e-{os.getuid()}", help="folder for logs")
    args = ap.parse_args()
    if args.list:
        for name, needs in PHASES.items():
            print(f"{name:<10} {(getattr(Life, name).__doc__ or '').strip()}" + (f"  (needs {needs[0]})" if needs else ""))
        return 0
    if unknown := set(args.phases) - set(PHASES):
        ap.error(f"no such phase: {', '.join(sorted(unknown))} (see --list)")
    if args.reuse and not args.phases:
        ap.error("--reuse needs the names of the phases to run")
    engine = shutil.which(args.engine) if args.engine else shutil.which("podman") or shutil.which("docker")
    if not engine:
        ap.error("this test needs Podman or Docker")
    args.logs.mkdir(mode=0o700, parents=True, exist_ok=True)
    lab, state = Lab(engine, args.prefix, args.logs), args.logs / "state.json"
    if args.clean:
        lab.destroy()
        for target in sorted({m.image for m in MACHINES.values()}):
            lab.sh("image", "rm", f"localhost/{args.prefix}-{target}", check=False)
        state.unlink(missing_ok=True)
        return 0
    if args.reuse:
        if not state.is_file():
            ap.error(f"no machines to go on with: {state} is missing (start with --keep)")
        old = json.loads(state.read_text(encoding="utf-8"))
        lab.subnet, lab.running, lab.done = old["subnet"], set(old["running"]), old["done"]
    else:
        lab.destroy()
        for old_log in args.logs.iterdir():
            shutil.rmtree(old_log) if old_log.is_dir() else old_log.unlink()
        if lab.podman and os.getuid() and (free := free_watchers()) < 30:
            print(f"Only {free} more programs of this user may watch files, and the machines need about 30. Raise the limit until\n"
                  "the next restart:  sudo sysctl fs.inotify.max_user_instances=512", file=sys.stderr)
            return 2

    report, started = Report(), time.monotonic()
    life, todo = Life(lab, report), selection(args.phases, lab.done)
    try:
        while todo:
            phase = report.phase = todo.pop(0)
            began = time.monotonic()
            print(f"\n{phase}: {(getattr(Life, phase).__doc__ or '').strip()}", flush=True)
            try:
                getattr(life, phase)()
            except Exception as exc:
                if not isinstance(exc, Failed) or not report.failed:  # steps have told theirs already
                    report.add(False, f"phase {phase}", str(exc) or repr(exc))
                args.logs.joinpath("traceback.txt").write_text(traceback.format_exc(), encoding="utf-8")
                break
            lab.done = [*lab.done, phase] if phase not in lab.done else lab.done
            print(f"  -- {time.monotonic() - began:.0f} s", flush=True)
        if report.failed:
            lab.collect()
    finally:
        if args.keep:
            state.write_text(json.dumps({"subnet": lab.subnet, "running": sorted(lab.running), "done": lab.done}), encoding="utf-8")
        else:
            lab.destroy()
    print(f"\n{'FAILED' if report.failed else 'PASSED'}: {len(report.rows) - report.failed} of {len(report.rows)} steps in "
          f"{(time.monotonic() - started) / 60:.1f} minutes")
    for phase, result, what, _seconds in report.rows:
        if result == "FAIL":
            print(f"  FAIL  {phase}: {what}")
    if report.failed:
        print(f"Not run: {', '.join(todo) or 'nothing'}\nLogs: {args.logs} (transcript.txt has every command and its output)")
    return 1 if report.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
