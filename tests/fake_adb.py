#!/usr/bin/env python3
"""A fake `adb` for tests: simulated Android (Termux) and Ubuntu Touch phones on this machine.

State lives in $FAKE_ADB_DIR/devices.json:
  {"<serial>": {"kind": "android"|"ut", "state": "device", "model": "...", "sdk": 33,
                "wifi": "127.0.0.1", "hwserial": "...", "packages": ["com.termux", ...],
                "locked": false, "root": "/abs/phone/root", "pair_code": "123456"}}

Every call is appended to $FAKE_ADB_DIR/calls.jsonl as {"argv": [...], "stdin": "..."} so tests
can check that secrets only ever travel on stdin.

Android phones get a fake Termux: `am start com.termux/...` launches a real bash reading from a
FIFO (the "terminal"), `input text` + `input keyevent 66` type a line into it. Ubuntu Touch
phones run `adb shell <cmd>` with bash in a sandboxed HOME, with /tmp/pc-setup mapped into the
phone's root folder.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

def state_dir() -> Path:
    return Path(os.environ["FAKE_ADB_DIR"])


def load() -> dict:
    path = state_dir() / "devices.json"
    return json.loads(path.read_text()) if path.exists() else {}


def save(devs: dict) -> None:
    tmp = state_dir() / "devices.tmp"
    tmp.write_text(json.dumps(devs, indent=1))
    tmp.replace(state_dir() / "devices.json")


def log_call(argv: list[str], stdin: str = "") -> None:
    with (state_dir() / "calls.jsonl").open("a") as fh:
        fh.write(json.dumps({"argv": argv, "stdin": stdin}) + "\n")


def clean_env(root: Path, termux: bool) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PHONECLUSTER", "PYTHON", "FAKE_ADB"))}
    env["HOME"] = str(root / "home")
    env["PHONECLUSTER_NO_BOOT_SETUP"] = "1"  # never install services for the real user from a test
    env["FAKE_PHONE_LOG"] = str(root / "phone.log")
    if termux:
        prefix = root / "data/data/com.termux/files/usr"
        env["PREFIX"] = str(prefix)
        env["PATH"] = f"{prefix}/bin:{os.environ.get('PATH', '/usr/bin:/bin')}"
    else:
        env.pop("PREFIX", None)
    return env


# ---------------------------------------------------------------- fake Termux terminal


def terminal_main(root: Path) -> None:
    fifo = root / "tty"
    if not fifo.exists():
        os.mkfifo(fifo, 0o600)
    fd = os.open(fifo, os.O_RDWR)  # O_RDWR: never sees EOF when a writer goes away
    os.dup2(fd, 0)
    out = os.open(root / "terminal.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.dup2(out, 1)
    os.dup2(out, 2)
    (root / "term.pid").write_text(str(os.getpid()))
    env = clean_env(root, termux=True)
    os.chdir(env["HOME"])
    os.execvpe("bash", ["bash", "--norc", "--noprofile"], env)


def terminal_alive(root: Path) -> bool:
    try:
        pid = int((root / "term.pid").read_text())
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def start_terminal(root: Path) -> None:
    if terminal_alive(root):
        return
    (root / "term.pid").unlink(missing_ok=True)
    subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "--terminal", str(root)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        env={**os.environ},
    )
    for _ in range(100):
        if terminal_alive(root) and (root / "tty").exists():
            return
        time.sleep(0.05)


def press_enter(root: Path) -> None:
    buf = root / "typed"
    text = buf.read_text() if buf.exists() else ""
    buf.write_text("")
    if not terminal_alive(root):
        return  # keystrokes with no Termux window are lost
    fd = os.open(root / "tty", os.O_WRONLY | os.O_NONBLOCK)
    try:
        os.write(fd, (text + "\n").encode())
    finally:
        os.close(fd)


# ---------------------------------------------------------------- shell commands


def probe_output(dev: dict) -> str:
    if dev["kind"] == "ut":
        lines = [
            "sdk=", "release=", "model=", "abi=", f"hwserial={dev.get('hwserial', '')}", "uid=32011", "ut=1",
            "os_id=ubuntu", "os_name=Ubuntu_Touch_20.04", "python3=1", f"wifi={dev.get('wifi', '')}",
        ]
    else:
        lines = [
            f"sdk={dev.get('sdk', 33)}", f"release={dev.get('release', '13')}", f"model={dev.get('model', '')}",
            "abi=arm64-v8a", f"hwserial={dev.get('hwserial', '')}", "uid=2000", f"wifi={dev.get('wifi', '')}",
        ]
        for pkg in ("com.termux", "com.termux.boot", "com.termux.api"):
            lines.append(f"pkg_{pkg}=" + (f"package:/data/app/{pkg}/base.apk" if pkg in dev.get("packages", []) else ""))
    return "\n".join(lines) + "\n"


def android_shell(serial: str, dev: dict, cmd: str) -> int:
    root = Path(dev["root"])
    if "getprop ro.build.version.sdk" in cmd:
        sys.stdout.write(probe_output(dev))
        return 0
    steps = re.findall(r"(?:^|; )(.*?) </dev/null 2>&1; echo \"@@pc-rc (\d+) \$\?\"", cmd)
    if steps:
        for part, idx in steps:
            rc = 1 if any(bad in part for bad in dev.get("refuses", [])) else android_shell(serial, dev, part)
            print(f"@@pc-rc {idx} {rc}")
        return 0
    if cmd.startswith("input ") and "; " in cmd:
        return [android_shell(serial, dev, part) for part in cmd.split("; ")][-1]
    if cmd.split(" | ")[0] == "dumpsys window":
        print("  mDreamingLockscreen=true" if dev.get("locked") else "  mDreamingLockscreen=false")
        return 0
    if cmd.startswith("input keyevent 66"):
        press_enter(root)
        return 0
    if cmd.startswith("input keyevent"):
        return 0
    if cmd.startswith("input text "):
        parts = shlex.split(cmd)
        text = parts[2].replace("%s", " ").replace("\\%", "%")
        with (root / "typed").open("a") as fh:
            fh.write(text)
        return 0
    if cmd.startswith("am start -n com.termux/.app.TermuxActivity"):
        if "com.termux" in dev.get("packages", []):
            start_terminal(root)
            print("Starting: Intent { cmp=com.termux/.app.TermuxActivity }")
            return 0
        print("Error: Activity class {com.termux/com.termux.app.TermuxActivity} does not exist.")
        return 1
    if cmd.startswith("am start -n com.termux.boot"):
        if "com.termux.boot" in dev.get("packages", []):
            print("Starting: Intent { cmp=com.termux.boot/.BootActivity }")
            return 0
        print("Error: Activity class does not exist.")
        return 1
    if cmd.startswith("su "):
        print("/system/bin/sh: su: not found", file=sys.stderr)
        return 127
    return 0  # device_config / settings / dumpsys deviceidle: accepted


def ut_shell(dev: dict, cmd: str) -> int:
    root = Path(dev["root"])
    if "getprop ro.build.version.sdk" in cmd:
        sys.stdout.write(probe_output(dev))
        return 0
    mapped = cmd.replace("/tmp/pc-setup", str(root / "tmp/pc-setup"))
    env = clean_env(root, termux=False)
    sys.stdout.flush()
    os.chdir(env["HOME"])
    os.execvpe("bash", ["bash", "-c", mapped], env)
    return 0  # not reached


def main(argv: list[str]) -> int:
    if argv[:1] == ["--terminal"]:
        terminal_main(Path(argv[1]))
        return 0
    devs = load()
    serial = ""
    if argv[:1] == ["-s"]:
        serial, argv = argv[1], argv[2:]
    stdin_text = ""
    reads_stdin = (argv[:1] == ["shell"] and len(argv) == 1) or argv[:1] == ["pair"]
    if reads_stdin:
        stdin_text = sys.stdin.read()
    log_call(([("-s"), serial] if serial else []) + argv, stdin_text)

    if argv[:1] == ["devices"]:
        print("List of devices attached")
        for s, d in devs.items():
            print(f"{s}\t{d.get('state', 'device')} product:fake model:{d.get('model', 'Fake')} device:fake transport_id:1")
        return 0
    if argv[:1] == ["pair"]:
        target = argv[1]
        for d in devs.values():
            if d.get("pair_code") and stdin_text.strip() == d["pair_code"]:
                print(f"Successfully paired to {target} [guid=adb-FAKE]")
                return 0
        print("Failed: Wrong password or connection was dropped.")
        return 1
    if argv[:1] == ["connect"]:
        target = argv[1]
        if target in devs:
            print(f"already connected to {target}")
            return 0
        pending = devs.get("_wireless", {}).get(target)
        if pending:
            devs[target] = pending
            save(devs)
            print(f"connected to {target}")
            return 0
        print(f"failed to connect to {target}")
        return 1

    dev = devs.get(serial)
    if dev is None:
        print(f"adb: device '{serial}' not found", file=sys.stderr)
        return 1
    root = Path(dev["root"])
    if argv[:1] == ["reverse"]:
        return 0
    if argv[:1] == ["push"]:
        for src in argv[1:-1]:
            dest = Path(str(root) + argv[-1])
            if argv[-1].endswith("/"):
                dest = dest / Path(src).name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            if dev["kind"] == "ut" and dest.suffix == ".sh":
                # The phone's /tmp/pc-setup lives inside its fake root folder.
                dest.write_text(dest.read_text().replace("/tmp/pc-setup", str(root / "tmp/pc-setup")))
            print(f"{src}: 1 file pushed")
        return 0
    if argv[:1] == ["install"]:
        name = Path(argv[-1]).name
        pkg = {"termux.apk": "com.termux", "boot.apk": "com.termux.boot", "api.apk": "com.termux.api"}.get(name)
        if pkg:
            dev.setdefault("packages", []).append(pkg)
            save(devs)
        print("Success")
        return 0
    if argv[:1] == ["shell"]:
        if len(argv) == 1:
            rc = 0
            for line in stdin_text.splitlines():
                line = line.strip()
                if not line or line == "exit":
                    continue
                rc = android_shell(serial, dev, line) if dev["kind"] == "android" else 0
            return rc
        cmd = " ".join(argv[1:])
        if dev["kind"] == "android":
            return android_shell(serial, dev, cmd)
        return ut_shell(dev, cmd)
    print(f"fake adb: unsupported {argv}", file=sys.stderr)
    return 1


def install_fake_termux_prefix(root: Path) -> None:
    """Called by tests: a Termux prefix whose `pkg` creates stub binaries."""
    bin_dir = root / "data/data/com.termux/files/usr/bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    pkg = bin_dir / "pkg"
    pkg.write_text(
        "#!/bin/sh\n"
        'echo "pkg $*" >> "$FAKE_PHONE_LOG"\n'
        'if [ "$1" = install ]; then\n'
        '  for b in sshd termux-wake-lock; do printf "#!/bin/sh\\nexit 0\\n" > "$PREFIX/bin/$b"; chmod 755 "$PREFIX/bin/$b"; done\n'
        "fi\n"
    )
    pkg.chmod(pkg.stat().st_mode | stat.S_IXUSR)
    (root / "home").mkdir(parents=True, exist_ok=True)


def stop_phone(root: Path) -> bool:
    """Called by tests: kill the fake terminal and any worker the phone started. False when nothing ever ran."""
    pids: list[int] = []
    for pid_file in list(root.rglob("worker-*.pid")) + [root / "term.pid"]:
        try:
            pids.append(int(pid_file.read_text().strip()))
        except (OSError, ValueError):
            pass
    for pid in pids:
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
    for pid in pids:  # their folders may be deleted next, so wait until they are gone
        end = time.monotonic() + 30
        while _runs(pid) and time.monotonic() < end:
            time.sleep(0.01)
    return bool(pids)


def _runs(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0] != "Z"
    except (OSError, IndexError):
        return False


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
