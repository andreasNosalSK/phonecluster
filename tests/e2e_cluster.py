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

What is real: every machine boots systemd, has its own address, disk, SSH server and user accounts, and can lose its
power or its network. PhoneCluster is installed with the one-line command of the README from a Git server, all files
as they are in this checkout, also changes that are not committed. Two workers run a Docker Engine of their own, which
downloads images from a registry. Nothing is mounted into the machines, and nothing in PhoneCluster is replaced.

What is not real:
- The machines are containers on one computer: one kernel, the same CPU type, no Android, Termux, Magisk or ADB.
- Battery and temperature are fixed files (55 % and charging, 28 °C), and all clocks are the same.
- The network never leaves this computer. The machine called `internet` is the Git server, the image registry and the
  laptop the owner sits at. It answers for nothing else, so whatever needs the real internet fails here.
- Failover waits 30 seconds instead of 5 minutes (`grace_sec`, `recovery_sec`), to keep the test short.
- Without root (Podman), "privileged" only means privileged inside this user's own namespace.

It pulls debian:13-slim and three small app images once. Logs of a failed run stay in the folder it prints. They hold
the passwords and tokens of the test cluster, which is gone by then.
"""

from __future__ import annotations

import argparse
import contextlib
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
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

REPO = Path(__file__).resolve().parent.parent
IMAGE_DIR = REPO / "tests" / "e2e_image"
OLD_COMMIT = "3e6a4d9"  # what the `update` phase starts from
USER, PASSWORD = "pi", "raspberry"
WHOAMI, BUSYBOX, VALKEY = "traefik/whoami:v1.12.0", "busybox", "valkey/valkey:9.2.2-alpine"
OLD_VERSION, NEW_VERSION, BROKEN_VERSION = "1.36", "1.37", "1.38"  # of the notes app; there is no real busybox:1.38
APP_IMAGES = (WHOAMI, f"{BUSYBOX}:{OLD_VERSION}", f"{BUSYBOX}:{NEW_VERSION}", VALKEY)


class Failed(Exception):
    """A step did not do what the guides say; the rest of the phase makes no sense."""


# --------------------------------------------------------------------------- machines


@dataclass
class Machine:
    name: str
    address: int  # last number of its IPv4 address
    image: str = "plain"
    battery: str = ""


MACHINES = {m.name: m for m in (
    Machine("internet", 2, "docker"),
    Machine("master", 10),
    Machine("node1", 11, "docker", battery="55"),
    Machine("node2", 12, "docker", battery="55"),
    Machine("node3", 13, "openrc", battery="55"),
    Machine("oldmaster", 20),
    Machine("oldnode", 21, "docker", battery="55"),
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
        for target in ("plain", "docker", "openrc"):
            self.sh("build", "-q", "--target", target, "-t", f"localhost/{self.prefix}-{target}", str(IMAGE_DIR), timeout=900)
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
            if self.podman and m.image != "openrc" and name != "internet":
                args += ["--systemd=always"]
            else:
                args += ["--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp", "-e", "container=docker"]
            if name != "internet":
                args += ["-e", f"E2E_GATEWAY={self.ip('internet')}"]
            if m.battery:
                args += ["-e", f"E2E_BATTERY={m.battery}"]
            if m.image == "docker":  # overlay on overlay does not work: the inner engine needs a real disk
                args += ["-v", f"{self.box(name)}:/var/lib/docker"]
            self.sh(*args, f"localhost/{self.prefix}-{m.image}")
            self.running.add(name)
        self.ready(*names)

    def ready(self, *names: str) -> None:
        for name in names:
            ask = ["nc -z 127.0.0.1 22" if MACHINES[name].image == "openrc" else "ss -ltn | grep -q ':22 '"]
            if name == "internet":
                ask = ["curl -fsS http://127.0.0.1/ http://127.0.0.1:5000/v2/"]
            if MACHINES[name].image == "docker":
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
            self.sh("rm", "-f", "-v", self.box(name), check=False)
            if m.image == "docker":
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
            argv += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
        out = self.sh(*argv, url, check=False, timeout=timeout + 20, input="" if body is None else json.dumps(body))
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
