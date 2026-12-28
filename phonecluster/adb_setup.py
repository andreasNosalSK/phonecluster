"""`pc adb setup`: turn every phone attached over USB or wireless ADB into a working worker.

Stdlib only. For each phone the Master:

1. identifies its OS (Android, Ubuntu Touch or plain Linux) over `adb shell`;
2. on Android, checks or installs Termux + Termux:Boot + Termux:API, applies the ADB
   hardening (Phantom Process Killer, Doze whitelist) and registers Termux:Boot;
3. ships the Master's own PhoneCluster code to the phone (through `adb reverse` for Termux,
   `adb push` otherwise) together with a small setup script, and runs it;
4. pairs the phone over Wi-Fi with the existing PIN + Diffie-Hellman protocol
   (`phonecluster.pairing`). The phone pins the Master's pairing key fingerprint, the Master
   pins the phone's TLS certificate and mints a per-node token;
5. starts the worker, makes it survive reboots (Termux:Boot, systemd --user or a Magisk hook
   for a Debian chroot) and checks it answers over pinned TLS.

Security properties:

* The PIN is new for every phone, single-use and expires. It never appears in a URL or in a
  command line on the Master: it is written to the stdin of `adb shell`, which types it into
  Termux's hidden prompt (`input text`) or feeds it to the setup script's stdin.
* What travels over `adb reverse` or `adb push` (setup script, code bundle, fingerprint,
  progress beacons) is not secret. The phone checks the bundle's SHA-256 before installing it.
* Every phone fails closed: a wrong fingerprint, a failed proof or an unhealthy worker is
  reported as a failure, and nothing is half-registered without a TLS pin.

Several phones are set up at the same time (`PHONES_AT_ONCE`), but they pair one after the other, so
there is never more than one PIN and one open pairing window. A phone that fails does not stop the rest.

Running it again is safe. Phones whose node answers are skipped, others are repaired in place
(their node keeps its ID because pairing matches it by address).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import tarfile
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional

from . import __version__
from .android_helpers import adb_steps_script, parse_adb_steps
from .config import (
    ClusterConfig,
    NodeConfig,
    load_config,
    normalize_host,
    resolve_config_path,
    save_config,
    validate_host,
)

DEFAULT_WORKER_PORT_ON_PHONE = 8765
DEFAULT_CHROOT_CANDIDATES = ("/data/local/debian", "/data/local/linux/debian13")
DEFAULT_MAGISK_HOOK_PATH = "/data/adb/service.d/99-phonecluster-worker.sh"
TERMUX_APPS = {
    "termux": "com.termux",
    "termux-boot": "com.termux.boot",
    "termux-api": "com.termux.api",
}
HW_TAG_PREFIX = "hw-serial:"
PHONES_AT_ONCE = 4  # like `pc sync`: enough to hide the slow downloads, light enough for a small Master

# adb serials: USB serials, `host:port` for wireless debugging, mDNS names like
# `adb-XXXX-yyyy._adb-tls-connect._tcp`. Never let one start with '-' (argv injection).
_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\-\[\]]{0,127}$")
_HOSTPORT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}:[0-9]{1,5}$|^\[[0-9A-Fa-f:.]+\]:[0-9]{1,5}$")
_HW_SERIAL_RE = re.compile(r"[^A-Za-z0-9._-]")
_STEP_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
_KEY_RE = re.compile(r"^[0-9a-f]{16}$")
_ANDROID_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]{1,200}$")

# Human labels for the progress beacons the phone script sends.
STEP_LABELS = {
    "started": "setup script running on the phone",
    "packages": "packages ready (python, openssl, openssh)",
    "bundle": "PhoneCluster code downloaded and verified",
    "installed": "PhoneCluster installed",
    "pin": "waiting for the pairing PIN",
    "joined": "paired with the Master (TLS pinned, own token)",
    "done": "worker started, auto-start on boot configured",
}

ProgressFn = Callable[..., None]


class AdbSetupError(RuntimeError):
    """A problem that stops one phone (or the whole run) with a message the user can act on."""

    def __init__(self, message: str, fix: str = "") -> None:
        super().__init__(message)
        self.fix = fix


def validate_adb_serial(serial: str) -> str:
    clean = str(serial or "").strip()
    if not _SERIAL_RE.fullmatch(clean):
        raise ValueError(f"Invalid ADB serial {serial!r}")
    return clean


def validate_host_port(value: str) -> str:
    clean = str(value or "").strip()
    if not _HOSTPORT_RE.fullmatch(clean):
        raise ValueError(f"Expected host:port (for example 192.168.1.50:37123), got {value!r}")
    port = int(clean.rsplit(":", 1)[1])
    if not 1 <= port <= 65535:
        raise ValueError(f"Port out of range in {value!r}")
    return clean


def _validate_android_path(path: str) -> str:
    clean = str(path or "").strip()
    if not _ANDROID_PATH_RE.fullmatch(clean) or ".." in clean or clean == "/":
        raise ValueError(f"Unsafe path {path!r}")
    return clean.rstrip("/")


# ---------------------------------------------------------------------------
# Thin adb wrapper (argv lists only, never a host shell; secrets only on stdin)
# ---------------------------------------------------------------------------


def resolve_adb_binary(explicit: str = "") -> str:
    """The adb to run: --adb, $PHONECLUSTER_ADB, then `adb` on PATH."""
    for cand in (explicit, os.environ.get("PHONECLUSTER_ADB", "")):
        if cand:
            found = shutil.which(cand) if os.sep not in cand else (cand if os.access(cand, os.X_OK) else None)
            if found:
                return found
            raise AdbSetupError(f"adb binary {cand!r} not found or not executable.")
    found = shutil.which("adb")
    if not found:
        raise AdbSetupError(
            "'adb' is not installed on this Master.",
            fix="Install it: sudo apt install adb  |  sudo dnf install android-tools  |  pkg install android-tools (Termux)",
        )
    return found


class AdbClient:
    def __init__(self, binary: str = "", timeout: float = 60.0) -> None:
        self.binary = resolve_adb_binary(binary)
        self.timeout = timeout

    def run(
        self,
        args: list[str],
        *,
        serial: str = "",
        stdin_text: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> subprocess.CompletedProcess:
        argv = [self.binary]
        if serial:
            argv += ["-s", validate_adb_serial(serial)]
        argv += list(args)
        try:
            return subprocess.run(
                argv,
                input=stdin_text,
                stdin=None if stdin_text is not None else subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",  # what a phone answers need not be valid text
                timeout=timeout or self.timeout,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(argv, 124, "", f"adb {' '.join(args[:2])} timed out")
        except OSError as exc:
            return subprocess.CompletedProcess(argv, 127, "", str(exc))

    def shell(self, serial: str, command: str, *, stdin_text: Optional[str] = None, timeout: Optional[float] = None) -> subprocess.CompletedProcess:
        return self.run(["shell", command], serial=serial, stdin_text=stdin_text, timeout=timeout)

    def popen_shell(self, serial: str, command: str) -> subprocess.Popen:
        return subprocess.Popen(
            [self.binary, "-s", validate_adb_serial(serial), "shell", command],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            bufsize=1,
        )

    def command_runner(self) -> Callable[..., subprocess.CompletedProcess]:
        """A `cmd_runner` for older helpers that spell the binary as plain "adb"."""

        def _runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
            argv = list(argv)
            if argv and argv[0] == "adb":
                argv[0] = self.binary
            kwargs.pop("shell", None)
            return subprocess.run(argv, shell=False, **kwargs)

        return _runner

    def devices(self) -> list[dict[str, str]]:
        res = self.run(["devices", "-l"], timeout=15.0)
        out: list[dict[str, str]] = []
        for line in (res.stdout or "").splitlines():
            line = line.strip()
            if not line or line.lower().startswith("list of devices") or line.startswith("*"):
                continue
            parts = line.split()
            if len(parts) < 2 or not _SERIAL_RE.fullmatch(parts[0]):
                continue
            state = parts[1].lower()
            if state == "no" and len(parts) > 2:
                state = "no permissions"
            meta = dict(tok.split(":", 1) for tok in parts[2:] if ":" in tok)
            out.append({"serial": parts[0], "state": state, "model": meta.get("model", "")})
        return out

    def pair(self, host_port: str, code: str) -> subprocess.CompletedProcess:
        """`adb pair host:port` with the 6-digit Wireless debugging code on stdin (not argv)."""
        clean = validate_host_port(host_port)
        digits = re.sub(r"\D", "", str(code or ""))
        if len(digits) != 6:
            raise ValueError("The Wireless debugging pairing code has 6 digits.")
        return self.run(["pair", clean], stdin_text=digits + "\n", timeout=30.0)

    def connect(self, host_port: str) -> subprocess.CompletedProcess:
        clean = str(host_port or "").strip()
        if ":" not in clean:
            clean += ":5555"
        clean = validate_host_port(clean)
        return self.run(["connect", clean], timeout=20.0)


# ---------------------------------------------------------------------------
# Device identification
# ---------------------------------------------------------------------------

_PROBE_SCRIPT = (
    "echo sdk=$(getprop ro.build.version.sdk 2>/dev/null); "
    "echo release=$(getprop ro.build.version.release 2>/dev/null); "
    "echo model=$(getprop ro.product.model 2>/dev/null); "
    "echo abi=$(getprop ro.product.cpu.abi 2>/dev/null); "
    "echo hwserial=$(getprop ro.serialno 2>/dev/null); "
    "echo uid=$(id -u 2>/dev/null); "
    "if [ -e /etc/system-image/channel.ini ] || [ -e /etc/ubports ]; then echo ut=1; fi; "
    "if [ -r /etc/os-release ]; then echo os_id=$(. /etc/os-release; echo \"$ID\"); "
    "echo os_name=$(. /etc/os-release; echo \"$PRETTY_NAME\" | tr ' ' '_'); fi; "
    "if [ -r /etc/machine-id ]; then echo machine_id=$(cat /etc/machine-id); fi; "
    "command -v su >/dev/null 2>&1 && echo su=1; "
    "command -v python3 >/dev/null 2>&1 && echo python3=1; "
    # stdout only: Android 7-9 adb can return 0 even when `pm path` fails.
    "if command -v pm >/dev/null 2>&1; then for p in com.termux com.termux.boot com.termux.api; do "
    "echo \"pkg_$p=$(pm path $p 2>/dev/null | head -n1)\"; done; fi; "
    "echo wifi=$(ip -4 -o addr show wlan0 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1)"
)


@dataclass
class PhoneInfo:
    serial: str
    os: str = "unknown"  # android | ubuntu-touch | linux | unknown
    model: str = ""
    release: str = ""
    sdk: int = 0
    abi: str = ""
    hw_serial: str = ""
    wifi_ip: str = ""
    shell_uid: int = -1
    has_su: bool = False
    has_python3: bool = False
    packages: dict[str, bool] = field(default_factory=dict)

    @property
    def label(self) -> str:
        name = self.model or self.os
        return f"{name} ({self.serial})"

    def to_dict(self) -> dict[str, Any]:
        return {
            "serial": self.serial,
            "os": self.os,
            "model": self.model,
            "release": self.release,
            "sdk": self.sdk,
            "abi": self.abi,
            "hw_serial": self.hw_serial,
            "wifi_ip": self.wifi_ip,
            "has_su": self.has_su,
            "packages": dict(self.packages),
        }


def _parse_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().replace("\r", "")
    return out


def probe_phone(adb: AdbClient, serial: str) -> PhoneInfo:
    res = adb.shell(serial, _PROBE_SCRIPT, timeout=45.0)
    if res.returncode != 0 and not res.stdout:
        raise AdbSetupError(
            f"adb shell failed on {serial}: {(res.stderr or '').strip()[:160]}",
            fix="Unlock the phone, accept the 'Allow USB debugging' prompt, then run `adb devices`.",
        )
    kv = _parse_kv(res.stdout)
    info = PhoneInfo(serial=serial)
    info.model = kv.get("model", "")[:64]
    info.release = kv.get("release", "")[:16]
    info.abi = kv.get("abi", "")[:32]
    info.sdk = int(kv["sdk"]) if re.fullmatch(r"[0-9]{1,9}", kv.get("sdk", "")) else 0
    info.has_su = kv.get("su") == "1"
    info.has_python3 = kv.get("python3") == "1"
    info.shell_uid = int(kv["uid"]) if re.fullmatch(r"[0-9]{1,9}", kv.get("uid", "")) else -1
    raw_hw = kv.get("hwserial") or kv.get("machine_id") or ""
    info.hw_serial = _HW_SERIAL_RE.sub("", raw_hw)[:64]
    wifi = kv.get("wifi", "")
    try:
        info.wifi_ip = validate_host(wifi) if wifi else ""
    except ValueError:
        info.wifi_ip = ""
    os_id = kv.get("os_id", "").lower()
    if kv.get("ut") == "1" or os_id in {"ubuntu-touch", "ubports"} or "ubuntu_touch" in kv.get("os_name", "").lower():
        info.os = "ubuntu-touch"
    elif info.sdk > 0:
        info.os = "android"
    elif os_id or info.has_python3:
        info.os = "linux"
    if not info.model:
        info.model = kv.get("os_name", "").replace("_", " ")[:64]
    if info.os == "android":
        info.packages = {kind: "package:" in kv.get(f"pkg_{pkg}", "") for kind, pkg in TERMUX_APPS.items()}
    return info


# ---------------------------------------------------------------------------
# Code bundle the phone installs (the Master's own version, so both match)
# ---------------------------------------------------------------------------

_BUNDLE_TOP_FILES = ("phonecluster_cli.py", "pyproject.toml", "README.md", "LICENSE", "CHANGELOG.md")
_BUNDLE_DIRS = ("phonecluster", "scripts", "apps")
_BUNDLE_SKIP_PARTS = {"__pycache__", ".git", "custom", "logs", "config"}

_CLI_SHIM = (
    "#!/usr/bin/env python3\n"
    '"""Executable entry point for PhoneCluster."""\n\n'
    "from phonecluster.cli import main\n\n"
    'if __name__ == "__main__":\n'
    "    raise SystemExit(main())\n"
)


def _source_root() -> Path:
    return Path(__file__).resolve().parent.parent


def build_code_bundle(root: Optional[Path] = None) -> bytes:
    """A deterministic .tar.gz of the PhoneCluster code (never config, logs, secrets or custom apps)."""
    base = Path(root) if root is not None else _source_root()
    pkg_dir = Path(__file__).resolve().parent if root is None else base / "phonecluster"
    entries: list[tuple[str, Path]] = []
    for name in _BUNDLE_TOP_FILES:
        p = base / name
        if p.is_file() and not p.is_symlink():
            entries.append((name, p))
    for top in _BUNDLE_DIRS:
        src = pkg_dir if top == "phonecluster" else base / top
        if top == "scripts" and not src.is_dir():
            from .bundled import bundled_script

            found = bundled_script("02_termux_node_setup.sh")
            src = found.parent if found is not None else src
        if not src.is_dir():
            continue
        for p in sorted(src.rglob("*")):
            rel_parts = p.relative_to(src).parts
            if any(part in _BUNDLE_SKIP_PARTS for part in rel_parts[:-1]) or p.name in _BUNDLE_SKIP_PARTS:
                continue
            if p.is_symlink() or not p.is_file() or p.suffix in {".pyc", ".pyo"}:
                continue
            entries.append(("/".join((top,) + rel_parts), p))
    if not any(name == "phonecluster/cli.py" for name, _ in entries):
        raise AdbSetupError("Could not find the PhoneCluster package to send to the phones.")
    buf = io.BytesIO()
    import gzip

    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            names = set()
            for name, path in entries:
                data = path.read_bytes()
                _add_tar_bytes(tar, name, data, executable=bool(path.stat().st_mode & 0o111))
                names.add(name)
            if "phonecluster_cli.py" not in names:
                _add_tar_bytes(tar, "phonecluster_cli.py", _CLI_SHIM.encode("utf-8"), executable=True)
    return buf.getvalue()


def _add_tar_bytes(tar: tarfile.TarFile, name: str, data: bytes, *, executable: bool = False) -> None:
    info = tarfile.TarInfo(name=f"phonecluster/{name}")
    info.size = len(data)
    info.mode = 0o755 if executable else 0o644
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    tar.addfile(info, io.BytesIO(data))


# ---------------------------------------------------------------------------
# Script that runs on the phone (Termux, Ubuntu Touch, Debian chroot, Linux)
# ---------------------------------------------------------------------------


def render_phone_setup_script(
    *,
    run_key: str,
    channel: str,
    master: str,
    bundle_sha256: str,
    hub_url: str = "",
    bundle_path: str = "",
    worker_port: int = DEFAULT_WORKER_PORT_ON_PHONE,
    tier: int = 0,
    upgrade: bool = False,
) -> str:
    """Render the setup script. Every value is validated and shell-quoted; none of them is secret.

    channel "termux": typed into Termux; downloads from `hub_url` (adb reverse) and reports
    progress with HTTP beacons. channel "shell": run through `adb shell`; reads the bundle from
    `bundle_path` and reports progress as `@@pc-step` lines on stdout.
    The PIN is read by `pc join --pin-stdin` from stdin, so it never lands in argv or a file.
    """
    if channel not in {"termux", "shell"}:
        raise ValueError("channel must be termux or shell")
    if not _KEY_RE.fullmatch(run_key):
        raise ValueError("bad run key")
    if not re.fullmatch(r"[0-9a-f]{64}", bundle_sha256):
        raise ValueError("bad bundle sha256")
    if channel == "termux" and not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", hub_url):
        raise ValueError("hub_url must be http://127.0.0.1:<port>")
    if channel == "shell":
        bundle_path = _validate_android_path(bundle_path)
    if tier not in {0, 1, 2, 3}:
        raise ValueError("bad tier")
    if not 1 <= int(worker_port) <= 65535:
        raise ValueError("bad worker port")
    q = shlex.quote
    tier_arg = f" --tier {tier}" if tier else ""
    return f"""#!/usr/bin/env bash
# PhoneCluster phone setup (generated by `pc adb setup` on the Master; safe to run again).
set -u
umask 077
RUN_KEY={q(run_key)}
CHANNEL={q(channel)}
HUB={q(hub_url)}
BUNDLE_PATH={q(bundle_path)}
BUNDLE_SHA={q(bundle_sha256)}
MASTER={q(master)}
WORKER_PORT={int(worker_port)}
UPGRADE={1 if upgrade else 0}
DEST="$HOME/phonecluster"
WORK="$HOME/.cache/phonecluster-setup"

step() {{
  if [ "$CHANNEL" = termux ]; then
    curl -fsS -o /dev/null "$HUB/step/$RUN_KEY/$1" </dev/null 2>/dev/null || true
  else
    echo "@@pc-step $1"
  fi
}}
fail() {{
  echo "PhoneCluster setup failed: $2" >&2
  step "fail-$1"
  rm -rf "$WORK/lock"
  exit 1
}}

mkdir -p "$WORK"
if ! mkdir "$WORK/lock" 2>/dev/null; then
  HOLDER="$(cat "$WORK/lock/pid" 2>/dev/null || true)"  # gone if the phone went off or Termux was closed meanwhile
  if [ -n "$HOLDER" ] && ! kill -0 "$HOLDER" 2>/dev/null || [ -n "$(find "$WORK/lock" -maxdepth 0 -mmin +30 2>/dev/null)" ]; then
    rm -rf "$WORK/lock"; mkdir "$WORK/lock"
  else
    echo "Another PhoneCluster setup is already running on this phone." >&2
    exit 0
  fi
fi
echo $$ > "$WORK/lock/pid"
trap 'rm -rf "$WORK/lock"' EXIT
step started

# 1. Packages
if [ "$CHANNEL" = termux ]; then
  export DEBIAN_FRONTEND=noninteractive
  NEED=0
  for c in python3 openssl sshd curl tar termux-wake-lock; do command -v "$c" >/dev/null 2>&1 || NEED=1; done
  if [ "$NEED" = 1 ] || [ "$UPGRADE" = 1 ]; then
    echo "Installing Termux packages (python, openssl-tool, openssh, termux-api)..."
    # If the phone went off during an installation, apt refuses all work until dpkg has finished it.
    dpkg --force-confdef --force-confold --configure -a </dev/null || true
    if [ "$UPGRADE" = 1 ]; then  # refreshes the package index itself, like `pkg update`
      pkg upgrade -y -o Dpkg::Options::=--force-confold </dev/null || fail packages "pkg upgrade failed (check Wi-Fi, or run termux-change-repo)"
    else
      pkg update -y </dev/null || fail packages "pkg update failed (check Wi-Fi, or run termux-change-repo)"
    fi
    pkg install -y python openssl-tool openssh termux-api curl tar </dev/null || fail packages "pkg install failed"
  fi
else
  if ! command -v python3 >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
    if [ "$(id -u)" = 0 ] && command -v apt-get >/dev/null 2>&1; then
      DEBIAN_FRONTEND=noninteractive dpkg --force-confdef --force-confold --configure -a </dev/null || true  # as above
      apt-get update -qq </dev/null || true  # a fresh Debian has no package lists; what is installed may still do
      DEBIAN_FRONTEND=noninteractive apt-get install -y python3 openssl ca-certificates </dev/null \\
        || fail packages "apt-get install python3 openssl failed"
    else
      fail packages "python3 and openssl are needed (install them on the phone, then re-run pc adb setup)"
    fi
  fi
fi
step packages

# 2. Code bundle from the Master (checked against the SHA-256 the Master computed)
TGZ="$WORK/phonecluster.tar.gz"
if [ "$CHANNEL" = termux ]; then
  curl -fsS -o "$TGZ" "$HUB/bundle/$RUN_KEY" </dev/null || fail bundle "could not download the code from the Master over adb reverse"
else
  cp "$BUNDLE_PATH" "$TGZ" || fail bundle "bundle missing at $BUNDLE_PATH"
fi
GOT="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TGZ")"
[ "$GOT" = "$BUNDLE_SHA" ] || fail bundle "bundle checksum mismatch"
step bundle

# 3. Install (keeps config/, logs/ and apps/custom/; a git checkout is left alone)
if [ -d "$DEST/.git" ]; then
  echo "Keeping the existing git checkout in $DEST (update it with: pc update)."
else
  rm -rf "$WORK/unpack" && mkdir -p "$WORK/unpack" "$DEST"
  tar -xzf "$TGZ" -C "$WORK/unpack" </dev/null || fail install "could not unpack the bundle"
  for item in phonecluster scripts apps phonecluster_cli.py pyproject.toml README.md LICENSE CHANGELOG.md; do
    [ -e "$WORK/unpack/phonecluster/$item" ] || continue
    if [ "$item" = apps ] && [ -d "$DEST/apps/custom" ]; then
      mv "$DEST/apps/custom" "$WORK/custom-keep"
    fi
    rm -rf "$DEST/$item"
    mv "$WORK/unpack/phonecluster/$item" "$DEST/$item"
    if [ "$item" = apps ] && [ -d "$WORK/custom-keep" ]; then
      rm -rf "$DEST/apps/custom"; mv "$WORK/custom-keep" "$DEST/apps/custom"
    fi
  done
  rm -rf "$WORK/unpack"
fi
mkdir -p "$DEST/config" "$DEST/logs"
if [ "$CHANNEL" = termux ] && [ -n "${{PREFIX:-}}" ]; then BIN="$PREFIX/bin"; else BIN="$HOME/.local/bin"; fi
mkdir -p "$BIN"
# Android has no /usr/bin/env. Programs that Termux:Boot starts do not get the help of Termux's shell with that.
if [ "$BIN" = "${{PREFIX:-}}/bin" ]; then SH="$PREFIX/bin/sh"; else SH="/usr/bin/env sh"; fi
cat > "$BIN/phonecluster" <<EOF
#!$SH
export PHONECLUSTER_CONFIG="\\${{PHONECLUSTER_CONFIG:-$DEST/config/cluster.json}}"
exec python3 "$DEST/phonecluster_cli.py" "\\$@"
EOF
chmod 755 "$BIN/phonecluster"
ln -sf "$BIN/phonecluster" "$BIN/pc"
step installed

# 4. Pair with the Master over Wi-Fi. The Master opens a pairing window for this phone only now,
#    hands over its key fingerprint (adb reverse or stdin) and types the one-time PIN into the
#    hidden prompt of `pc join --pin-stdin`.
STTY_OFF=0
if [ "$CHANNEL" = termux ] && [ -t 0 ]; then stty -echo 2>/dev/null && STTY_OFF=1; fi
step pin
FINGERPRINT=""
if [ "$CHANNEL" = termux ]; then
  # The Master answers as soon as it is this phone's turn (one phone pairs at a time), or "wait".
  LOST=0
  while [ "$LOST" -lt 60 ]; do
    FINGERPRINT="$(curl -fsS "$HUB/fp/$RUN_KEY" </dev/null 2>/dev/null || true)"
    case "$FINGERPRINT" in
      wait) FINGERPRINT="" ;;
      "") LOST=$((LOST + 1)); sleep 1 ;;
      *) break ;;
    esac
  done
else
  IFS= read -r FINGERPRINT || true
fi
case "$FINGERPRINT" in
  *[!0-9A-F:-]*|"") [ "$STTY_OFF" = 1 ] && stty echo 2>/dev/null; fail join "no pairing fingerprint from the Master" ;;
esac
echo "Pairing with the Master at $MASTER (fingerprint $FINGERPRINT)..."
cd "$DEST"
python3 "$DEST/phonecluster_cli.py" --config "$DEST/config/cluster.json" join \\
  --master "$MASTER" --fingerprint "$FINGERPRINT" --pin-stdin --trust-ssh \\
  --worker-port "$WORKER_PORT"{tier_arg}
RC=$?
[ "$STTY_OFF" = 1 ] && stty echo 2>/dev/null
[ "$RC" = 0 ] || fail join "pairing failed (see the message above)"
step joined
rm -f "$TGZ"
step done
echo "PhoneCluster setup finished. You can close Termux; the worker keeps running."
"""


def render_typed_command(hub_url: str, run_key: str) -> str:
    """The short, secret-free line typed into Termux to fetch and run the setup script."""
    if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}", hub_url) or not _KEY_RE.fullmatch(run_key):
        raise ValueError("bad hub url or run key")
    return f"curl -fsS -o ~/.pc-setup.sh {hub_url}/script/{run_key} && bash ~/.pc-setup.sh"


def encode_input_text(text: str) -> str:
    """Escape text for Android's `input text` (spaces become %s); the result is shell-quoted."""
    if any(ord(c) < 32 or ord(c) > 126 for c in text):
        raise ValueError("input text must be printable ASCII")
    return shlex.quote(text.replace("%", "\\%").replace(" ", "%s"))


def render_magisk_worker_hook(chroot: str, node_id: str) -> str:
    """Magisk service.d hook: mount the chroot and start the worker after boot."""
    ch = _validate_android_path(chroot)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}", node_id):
        raise ValueError("bad node id")
    return f"""#!/system/bin/sh
# PhoneCluster worker auto-start for a Debian chroot (written by `pc adb setup`).
until [ "$(getprop sys.boot_completed)" = "1" ]; do sleep 2; done
sleep 5
CHROOT='{ch}'
[ -d "$CHROOT/etc" ] || exit 0
mkdir -p "$CHROOT/proc" "$CHROOT/sys" "$CHROOT/dev"
mountpoint -q "$CHROOT/proc" 2>/dev/null || mount -t proc proc "$CHROOT/proc"
mountpoint -q "$CHROOT/sys" 2>/dev/null || mount -t sysfs sysfs "$CHROOT/sys"
mountpoint -q "$CHROOT/dev" 2>/dev/null || mount -o bind /dev "$CHROOT/dev"
mkdir -p "$CHROOT/dev/pts"
mountpoint -q "$CHROOT/dev/pts" 2>/dev/null || mount -t devpts devpts "$CHROOT/dev/pts"
chroot "$CHROOT" /usr/bin/env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
  /bin/sh -c 'cd /root/phonecluster && mkdir -p logs && nohup python3 phonecluster_cli.py --config config/cluster.json worker --node-id {node_id} >> logs/worker-{node_id}.log 2>&1 &'
"""


# ---------------------------------------------------------------------------
# Hub: tiny loopback HTTP server reached by the phone through `adb reverse`
# ---------------------------------------------------------------------------


FINGERPRINT_POLL_SEC = 20.0  # how long one question of the phone for its turn may stay open


class _Run:
    def __init__(self, script: str, bundle: bytes) -> None:
        self.script = script.encode("utf-8")
        self.bundle = bundle
        self.steps: list[str] = []
        self.fingerprint = ""
        self.cancelled = False
        self.cond = threading.Condition()

    def set_fingerprint(self, fingerprint: str) -> None:
        with self.cond:
            self.fingerprint = fingerprint
            self.cond.notify_all()

    def cancel(self) -> None:
        with self.cond:
            self.cancelled = True
            self.cond.notify_all()

    def add_step(self, step: str) -> None:
        with self.cond:
            self.steps.append(step)
            self.cond.notify_all()

    def wait_for(self, predicate: Callable[[list[str]], bool], timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        with self.cond:
            while not predicate(self.steps):
                left = deadline - time.monotonic()
                if left <= 0 or self.cancelled:
                    return False
                self.cond.wait(timeout=left)
            return True

    def wait_fingerprint(self, timeout: float) -> str:
        """The fingerprint once it is this phone's turn to pair, "wait" while it is not, "" when the run is over."""
        with self.cond:
            self.cond.wait_for(lambda: self.fingerprint or self.cancelled, timeout)
            return "" if self.cancelled else self.fingerprint or "wait"


class SetupHub:
    """Serves the setup script + code bundle and collects progress beacons, on 127.0.0.1 only.

    Nothing it serves is secret; the run key in the paths only keeps a stale phone from
    reporting progress for the wrong run.
    """

    def __init__(self, port: int = 0) -> None:
        self._runs: dict[str, _Run] = {}
        self._lock = threading.Lock()
        hub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                parts = self.path.split("?", 1)[0].strip("/").split("/")
                run = hub._get(parts[1]) if len(parts) >= 2 else None
                if run is None:
                    self._send(HTTPStatus.NOT_FOUND, b"not found\n", "text/plain")
                    return
                if parts[0] == "script" and len(parts) == 2:
                    self._send(HTTPStatus.OK, run.script, "text/x-shellscript")
                elif parts[0] == "bundle" and len(parts) == 2:
                    self._send(HTTPStatus.OK, run.bundle, "application/gzip")
                elif parts[0] == "fp" and len(parts) == 2:
                    fp = run.wait_fingerprint(FINGERPRINT_POLL_SEC).encode("ascii")
                    self._send(HTTPStatus.OK if fp else HTTPStatus.NOT_FOUND, fp, "text/plain")
                elif parts[0] == "step" and len(parts) == 3 and _STEP_RE.fullmatch(parts[2]):
                    run.add_step(parts[2])
                    self._send(HTTPStatus.OK, b"ok\n", "text/plain")
                else:
                    self._send(HTTPStatus.NOT_FOUND, b"not found\n", "text/plain")

            def _send(self, status: int, body: bytes, ctype: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.server.daemon_threads = True
        self.port = int(self.server.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True)
        self._thread.start()

    def _get(self, key: str) -> Optional[_Run]:
        with self._lock:
            return self._runs.get(key)

    def add_run(self, script: str, bundle: bytes, key: str) -> _Run:
        run = _Run(script, bundle)
        with self._lock:
            self._runs[key] = run
        return run

    def drop_run(self, key: str) -> None:
        with self._lock:
            run = self._runs.pop(key, None)
        if run is not None:
            run.cancel()

    def close(self) -> None:
        with self._lock:
            runs = list(self._runs.values())
        for run in runs:
            run.cancel()
        self.server.shutdown()
        self.server.server_close()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


@dataclass
class AdbSetupOptions:
    config_path: Optional[str] = None
    serials: list[str] = field(default_factory=list)
    connect: list[str] = field(default_factory=list)
    master_host: str = ""
    pair_port: int = 0  # 0 = DEFAULT_PAIR_PORT
    worker_port: int = DEFAULT_WORKER_PORT_ON_PHONE
    tier: int = 0
    use_chroot: str = "auto"  # auto | never | <path>
    upgrade_packages: bool = False
    install_apps: bool = True
    apk_dir: str = ""
    force: bool = False
    dry_run: bool = False
    termux_timeout: float = 25.0
    setup_timeout: float = 900.0
    health_timeout: float = 30.0
    verify_health: bool = True
    adb_binary: str = ""


@dataclass
class PhoneResult:
    serial: str
    label: str = ""
    os: str = ""
    status: str = "pending"  # ok | skipped | failed | planned
    node_id: str = ""
    method: str = ""
    steps: list[str] = field(default_factory=list)
    message: str = ""
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("serial", "label", "os", "status", "node_id", "method", "steps", "message", "fix")}


def _node_for_phone(cfg: ClusterConfig, info: PhoneInfo) -> Optional[NodeConfig]:
    if info.hw_serial:
        tag = HW_TAG_PREFIX + info.hw_serial
        for n in cfg.nodes:
            if n.role != "master" and tag in (n.tags or []):
                return n
    for n in cfg.nodes:
        if n.role != "master" and f"usb-serial:{info.serial}" in (n.tags or []):
            return n
    return None


def _node_healthy(cfg: ClusterConfig, node: NodeConfig, timeout: float = 5.0) -> tuple[bool, str]:
    from .master import MasterController

    try:
        snap = MasterController(cfg).check_node_health(node)
    except Exception as exc:  # noqa: BLE001 - any failure means "not healthy"
        return False, str(exc)
    return bool(snap.online), str(snap.error or "")


def _choose_method(info: PhoneInfo, opts: AdbSetupOptions, adb: AdbClient) -> tuple[str, str]:
    """Return (method, chroot_path). Methods: termux | chroot | shell."""
    if info.os in {"ubuntu-touch", "linux"}:
        return "shell", ""
    if info.os != "android":
        raise AdbSetupError(
            f"Could not identify the OS of {info.serial}.",
            fix="Check that `adb -s <serial> shell getprop` works; plain Linux phones can join with `pc join` instead.",
        )
    explicit = opts.use_chroot not in {"auto", "never", ""}
    if opts.use_chroot == "never":
        if opts.tier == 2:
            raise AdbSetupError("--tier 2 needs the Debian chroot; drop --no-chroot.")
        return "termux", ""
    if info.has_su and (explicit or opts.tier in {0, 2}):
        candidates = (_validate_android_path(opts.use_chroot),) if explicit else DEFAULT_CHROOT_CANDIDATES
        r = adb.shell(
            info.serial,
            f"su -c 'for c in {' '.join(candidates)}; do test -x $c/bin/bash && echo chroot=$c && break; done'",
            timeout=30.0,
        )
        found = _parse_kv(r.stdout).get("chroot", "")
        if found in candidates:
            return "chroot", found
    if explicit or opts.tier == 2:
        raise AdbSetupError(
            "No Debian chroot found on this phone (it needs root).",
            fix=f"Create it first: pc onboard --mode tier2-debian --serial {info.serial}   (or leave out --tier 2 to use Termux)",
        )
    return "termux", ""


_HARDENING_COMMANDS = (
    ("Phantom Process Killer (Android 12)", "/system/bin/device_config set_sync_disabled_for_tests persistent"),
    ("Phantom Process Killer (Android 12)", "/system/bin/device_config put activity_manager max_phantom_processes 2147483647"),
    ("Phantom Process Killer (Android 13+)", "settings put global settings_enable_monitor_phantom_procs false"),
    ("Doze whitelist", "dumpsys deviceidle whitelist +com.termux"),
    ("Doze whitelist", "dumpsys deviceidle whitelist +com.termux.boot"),
    ("Doze whitelist", "dumpsys deviceidle whitelist +com.termux.api"),
)


def harden_android(adb: AdbClient, info: PhoneInfo) -> tuple[list[str], bool]:
    """Keep Android from killing the worker, and open Termux:Boot once so it may start the worker at boot.

    Returns the names of the tweaks that failed, and whether Termux:Boot opened.
    """
    steps = [(n, c) for n, c in _HARDENING_COMMANDS if not ("device_config" in c and info.sdk and info.sdk < 31)]
    steps.append(("Termux:Boot", "am start -n com.termux.boot/.BootActivity"))
    r = adb.shell(info.serial, adb_steps_script([c for _, c in steps]), timeout=90.0)
    outcome = parse_adb_steps(r.stdout, r.returncode, len(steps))
    boot_rc, boot_out = outcome.pop()
    failed = list(dict.fromkeys(name for (name, _), (rc, _out) in zip(steps, outcome) if rc != 0))
    return failed, boot_rc == 0 and "Error" not in boot_out


def _ensure_termux_apps(adb: AdbClient, info: PhoneInfo, opts: AdbSetupOptions, say: ProgressFn) -> None:
    missing = [kind for kind, ok in info.packages.items() if not ok]
    if not missing:
        return
    if not opts.install_apps:
        raise AdbSetupError(
            f"Missing apps: {', '.join(TERMUX_APPS[k] for k in missing)}.",
            fix="Install Termux, Termux:Boot and Termux:API from F-Droid (all three from the same source), then re-run.",
        )
    from .onboard import resolve_cached_apk

    for kind in missing:
        say(f"installing {kind} APK (verified F-Droid/GitHub build)")
        try:
            with _APK_LOCK:
                res = resolve_cached_apk(kind, abi=info.abi or "arm64-v8a", apk_dir=opts.apk_dir or None)
        except (ValueError, OSError) as exc:
            res = {"ok": False, "error": str(exc)}
        path = str(res.get("path") or "")
        if not res.get("ok", bool(path)) or not path:
            raise AdbSetupError(
                f"Could not get the {kind} APK: {res.get('error') or 'no verified download'}",
                fix="Install Termux, Termux:Boot and Termux:API from F-Droid by hand (or pass --apk-dir with the three APKs), then re-run.",
            )
        r = adb.run(["install", "-r", path], serial=info.serial, timeout=180.0)
        if r.returncode != 0 or "Failure" in (r.stdout or ""):
            raise AdbSetupError(
                f"adb install {kind} failed: {((r.stderr or r.stdout) or '').strip()[:160]}",
                fix="Uninstall Termux apps that came from another source (Play Store builds have a different signature), then re-run.",
            )
        info.packages[kind] = True


def _screen_ready(adb: AdbClient, serial: str) -> bool:
    # `dumpsys window` prints hundreds of KB; the phone picks out the few lines that matter.
    lock_state = "dumpsys window | grep -E 'mDreamingLockscreen|mShowingLockscreen|isKeyguardShowing|mKeyguardShowing'"
    for key in ("KEYCODE_WAKEUP", "82"):  # 82 dismisses a swipe-only lock screen
        r = adb.shell(serial, f"input keyevent {key}; {lock_state}", timeout=25.0)
        if not re.search(r"(mDreamingLockscreen|mShowingLockscreen|isKeyguardShowing|mKeyguardShowing)=true", r.stdout or ""):
            return True
    return False


class _PairingWindow:
    """Master-side pairing server reused for every phone in one run (one PIN per phone, one phone at a time)."""

    def __init__(self, cfg_path: Path, port: int) -> None:
        from .pairing import DEFAULT_PAIR_PORT, PairingManager, StandalonePairingServer

        self.cfg_path = cfg_path
        self.manager = PairingManager(config=load_config(cfg_path), config_path=cfg_path, enable_beacon=False)
        self.server = StandalonePairingServer(("0.0.0.0", port or DEFAULT_PAIR_PORT), self.manager)
        self.port = int(self.server.server_address[1])
        self.manager.pair_port = self.port
        self.turn = threading.Lock()  # held by the phone that is pairing; also guards changes to the config
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
        self._thread.start()

    def open(self, ttl: int, on_paired: Optional[Callable[[dict[str, Any]], None]] = None) -> dict[str, Any]:
        self.manager.config = load_config(self.cfg_path)
        info = self.manager.open_session(ttl_sec=ttl, max_devices=1, pair_port=self.port, on_paired=on_paired)
        info["pin_raw"] = re.sub(r"\D", "", str(info.get("pin") or ""))
        return info

    def paired(self) -> list[dict[str, Any]]:
        return list(self.manager.admin_status().get("recent_paired") or [])

    def close_session(self) -> None:
        self.manager.close_session()

    def close(self) -> None:
        self.manager.close_session()
        self.server.shutdown()
        self.server.wait_active_requests(timeout=5.0)
        self.server.server_close()


class _PairingTurn:
    """One phone's turn at the pairing window, however many phones are being set up.

    The window stays what it always was: one PIN for one phone, then closed. `open()` waits until the
    phone before has paired or given up; the turn ends the moment this phone has paired.
    """

    def __init__(self, window: _PairingWindow, before: Callable[[], None], after: Callable[[str], None]) -> None:
        self._window = window
        self._before = before  # both run while it is this phone's turn, so they may change the config
        self._after = after
        self._lock = threading.Lock()
        self._mine = False
        self._expiry: Optional[threading.Timer] = None
        self.node_id = ""

    def open(self, ttl: int) -> dict[str, Any]:
        self._window.turn.acquire()
        with self._lock:
            self._mine = True
            # A phone that never answers must not hold up the others longer than its PIN is valid.
            self._expiry = threading.Timer(ttl, self.close)
            self._expiry.daemon = True
            self._expiry.start()
        self._before()
        return self._window.open(ttl, on_paired=self._paired)

    def _paired(self, record: dict[str, Any]) -> None:
        with self._lock:
            if not self._mine:
                return  # gave up a moment ago; another phone may be pairing now
            self.node_id = str(record["id"])
            try:
                self._after(self.node_id)
            finally:
                self._end()

    def close(self) -> None:
        with self._lock:
            if self._mine:
                self._window.close_session()
                self._end()

    def _end(self) -> None:
        self._mine = False
        if self._expiry is not None:
            self._expiry.cancel()
        self._window.turn.release()


class _SharedSetup:
    """What the phones of one run share: the pairing window, the hub and the code bundle (built on first use)."""

    def __init__(self, cfg_path: Path, master_host: str, pair_port: int) -> None:
        self.cfg_path = cfg_path
        self.window = _PairingWindow(cfg_path, pair_port)
        self.hub = SetupHub()
        self.master_addr = f"{master_host}:{self.window.port}" if ":" not in master_host else f"[{master_host}]:{self.window.port}"
        self._lock = threading.Lock()
        self._bundle = b""
        self._bundle_sha = ""
        self._phones: dict[str, threading.Lock] = {}

    def bundle(self) -> tuple[bytes, str]:
        with self._lock:
            if not self._bundle:
                self._bundle = build_code_bundle()
                self._bundle_sha = hashlib.sha256(self._bundle).hexdigest()
            return self._bundle, self._bundle_sha

    def phone_lock(self, hw_serial: str) -> threading.Lock:
        """The same phone can be attached twice, by cable and by wireless debugging."""
        with self._lock:
            return self._phones.setdefault(hw_serial, threading.Lock())

    def close(self) -> None:
        self.hub.close()
        self.window.close()


_APK_LOCK = threading.Lock()  # phones that miss the same app share one download


def _for_each_phone(work: Callable[[int], None], count: int, on_abort: Callable[[], None]) -> None:
    """Run `work(0..count-1)`, up to `PHONES_AT_ONCE` together. Ctrl+C stops all of them."""
    if count == 1:
        work(0)
        return
    todo = iter(range(count))
    lock = threading.Lock()
    stop = threading.Event()

    def _worker() -> None:
        while not stop.is_set():
            with lock:
                idx = next(todo, None)
            if idx is None:
                return
            work(idx)

    threads = [threading.Thread(target=_worker, name=f"phone-setup-{i}", daemon=True) for i in range(min(count, PHONES_AT_ONCE))]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    except BaseException:
        stop.set()
        on_abort()
        for t in threads:  # let them undo `adb reverse`
            if t.ident is not None:
                t.join(timeout=2.0)
        raise


def setup_phones(
    opts: AdbSetupOptions,
    *,
    say: ProgressFn = print,
    adb: Optional[AdbClient] = None,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Set up every attached phone (or `opts.serials`). Returns a JSON-able summary."""
    adb = adb or AdbClient(opts.adb_binary)
    cfg_path = resolve_config_path(opts.config_path)

    for target in opts.connect:
        r = adb.connect(target)
        msg = ((r.stdout or "") + (r.stderr or "")).strip()
        say(f"adb connect {target}: {msg or 'rc=' + str(r.returncode)}")

    devices = adb.devices()
    results: list[PhoneResult] = []
    wanted = [validate_adb_serial(s) for s in opts.serials]
    if wanted:
        known = {d["serial"]: d for d in devices}
        devices = [known.get(s, {"serial": s, "state": "missing", "model": ""}) for s in wanted]
    if not devices:
        return {
            "ok": False,
            "results": [],
            "error": "No phone found over ADB.",
            "fix": (
                "USB: enable Developer options > USB debugging, plug the phone in and tap Allow.\n"
                "Wi-Fi (Android 11+): Developer options > Wireless debugging > Pair device with pairing code, then\n"
                "  pc adb pair <ip>:<pairing-port>   and   pc adb connect <ip>:<port>"
            ),
        }

    ready: list[str] = []
    for dev in devices:
        if dev["state"] == "device":
            ready.append(dev["serial"])
            continue
        fixes = {
            "unauthorized": "Unlock the phone and tap 'Allow USB debugging' (tick 'Always allow'), then re-run.",
            "offline": "Replug the cable or toggle USB debugging off and on, then re-run.",
            "no permissions": "Add Android udev rules / join the plugdev group on the Master (see docs/SETUP_GUIDE.md).",
            "missing": "That serial is not attached; check `adb devices`.",
        }
        results.append(
            PhoneResult(
                serial=dev["serial"],
                label=dev.get("model") or dev["serial"],
                status="failed",
                message=f"ADB state: {dev['state']}",
                fix=fixes.get(dev["state"], "Check `adb devices`."),
            )
        )

    master_host = ""
    if ready and not opts.dry_run:
        from .onboard import ensure_master_cluster_config

        created = ensure_master_cluster_config(cfg_path, master_host=opts.master_host or "")
        if created.get("created"):
            say(f"Created a new cluster config at {cfg_path}")
        master_host = opts.master_host or ""
        if not master_host:
            from .discovery import detect_local_ip

            master_host = detect_local_ip()
        master_host = validate_host(normalize_host(master_host))

    shared: Optional[_SharedSetup] = None
    if ready and not opts.dry_run:
        try:
            shared = _SharedSetup(cfg_path, master_host, opts.pair_port)
        except OSError as exc:
            raise AdbSetupError(
                f"Cannot open the pairing port on the Master: {exc}",
                fix="Another `pc pair` may be running; stop it or pass --pair-port <free port>.",
            ) from exc
    total = len(ready)
    if total > 1:
        say(f"Setting up {total} phones, up to {PHONES_AT_ONCE} at a time. Each line starts with the number of its phone.")
    phones = [PhoneResult(serial=serial) for serial in ready]
    say_lock = threading.Lock()  # whole lines, and a failure together with its fix

    def _one(idx: int) -> None:
        res = phones[idx]
        prefix = f"[{idx + 1}/{total}]"

        def note(msg: str, fix: str = "") -> None:
            res.steps.append(msg)
            with say_lock:
                say(f"{prefix} {res.label or res.serial}: {msg}")
                if fix:
                    say(f"{prefix}   fix: {fix}")

        try:
            _setup_one(res.serial, opts, adb, cfg_path, shared, res, note, sleep)
        except Exception as exc:  # noqa: BLE001 - one phone's problem must not stop the others
            res.status = "failed"
            res.message = str(exc) or type(exc).__name__
            res.fix = getattr(exc, "fix", "")
            note(f"FAILED: {res.message}", res.fix)

    try:
        _for_each_phone(_one, total, on_abort=shared.hub.close if shared is not None else lambda: None)
    finally:
        if shared is not None:
            shared.close()
    results += phones

    ok_count = sum(1 for r in results if r.status in {"ok", "skipped", "planned"})
    return {
        "ok": bool(results) and ok_count == len(results),
        "results": [r.to_dict() for r in results],
        "succeeded": ok_count,
        "failed": len(results) - ok_count,
        "config_path": str(cfg_path),
    }


def _setup_one(
    serial: str,
    opts: AdbSetupOptions,
    adb: AdbClient,
    cfg_path: Path,
    shared: Optional[_SharedSetup],
    res: PhoneResult,
    note: ProgressFn,
    sleep: Callable[[float], None],
) -> None:
    info = probe_phone(adb, serial)
    res.label = info.label
    res.os = info.os
    detail = f"Android {info.release} (API {info.sdk})" if info.os == "android" else info.os
    note(f"identified: {detail}, Wi-Fi {info.wifi_ip or 'not connected'}")
    if shared is None or not info.hw_serial:
        _setup_identified(info, opts, adb, cfg_path, shared, res, note, sleep)
        return
    with shared.phone_lock(info.hw_serial):
        _setup_identified(info, opts, adb, cfg_path, shared, res, note, sleep)


def _setup_identified(
    info: PhoneInfo,
    opts: AdbSetupOptions,
    adb: AdbClient,
    cfg_path: Path,
    shared: Optional[_SharedSetup],
    res: PhoneResult,
    note: ProgressFn,
    sleep: Callable[[float], None],
) -> None:
    serial = info.serial
    method, chroot = _choose_method(info, opts, adb)
    res.method = method if not chroot else f"chroot {chroot}"

    cfg = load_config(cfg_path) if cfg_path.exists() else None
    existing = _node_for_phone(cfg, info) if cfg is not None else None
    if existing is not None:
        res.node_id = existing.id
        if not opts.force and not opts.dry_run and opts.verify_health:
            healthy, _ = _node_healthy(cfg, existing)
            if healthy:
                res.status = "skipped"
                note(f"already set up as {existing.id} and answering; nothing to do (use --force to redo)")
                return
        note(f"known as {existing.id}; repairing it")

    if not info.wifi_ip and method != "chroot":
        raise AdbSetupError(
            "The phone is not on Wi-Fi.",
            fix="Connect it to the same Wi-Fi as the Master (ideally with a reserved DHCP address), then re-run.",
        )

    if opts.dry_run:
        res.status = "planned"
        plan = {
            "termux": "install/check Termux apps, harden, type the setup command into Termux, pair, start via Termux:Boot",
            "shell": "push code + script with adb, run it, pair, start via systemd --user (Ubuntu Touch) or nohup",
            "chroot": "push code into the Debian chroot, run it as root, pair, write a Magisk boot hook",
        }[method]
        note(f"plan: {plan}")
        return

    assert shared is not None

    def _follow_address() -> None:
        # Pairing matches the node by address: point the existing node at the new IP so it is re-used.
        now = load_config(cfg_path)
        node = _node_for_phone(now, info)
        if node is not None and info.wifi_ip and normalize_host(node.host) != info.wifi_ip:
            node.host = info.wifi_ip
            save_config(now, cfg_path)
            note(f"updated {node.id} to the phone's new address {info.wifi_ip}")

    def _label_node(node_id: str) -> None:
        now = load_config(cfg_path)
        node = now.get_node(node_id)
        if not node.tls_fingerprint:
            return  # refused below
        tags = [t for t in (node.tags or []) if not t.startswith(HW_TAG_PREFIX) and t not in {"adb-setup"}]
        if info.hw_serial:
            tags.append(HW_TAG_PREFIX + info.hw_serial)
        tags.append("adb-setup")
        node.tags = tags
        node.notes = f"{info.model or info.os} via pc adb setup ({res.method})"[:200]
        save_config(now, cfg_path)

    if method == "termux":
        _ensure_termux_apps(adb, info, opts, note)
        failed, boot_opened = harden_android(adb, info)
        if failed:
            note(f"WARNING: some Android tweaks failed ({', '.join(failed)}); on MIUI enable 'USB debugging (Security settings)'")
        else:
            note("Android hardening applied (Phantom Process Killer off, Doze whitelist)")
        if info.sdk >= 34:
            note("Android 14+: also enable Developer options > 'Disable child process restrictions' once")
        if boot_opened:
            note("Termux:Boot opened once so Android lets it start the worker on boot")

    key = secrets.token_hex(8)
    turn = _PairingTurn(shared.window, before=_follow_address, after=_label_node)
    try:
        if method == "termux":
            _run_termux(serial, opts, adb, shared, key, turn, note, sleep)
        else:
            _run_shell(info, method, chroot, opts, adb, shared, key, turn, note)
    finally:
        shared.hub.drop_run(key)
        turn.close()

    cfg = load_config(cfg_path)
    node = next((n for n in cfg.nodes if n.id == turn.node_id), None)
    if node is None:
        raise AdbSetupError("The phone did not finish pairing.", fix="Re-run `pc adb setup`; it is safe to repeat.")
    res.node_id = node.id
    if not node.tls_fingerprint:
        raise AdbSetupError(
            f"{node.id} paired without a TLS certificate, so the Master will refuse it.",
            fix="Install openssl on the phone (Termux: pkg install openssl-tool), then re-run.",
        )

    if method == "chroot":
        hook = render_magisk_worker_hook(chroot, node.id)
        r = adb.shell(
            serial,
            f"su -c 'mkdir -p /data/adb/service.d && cat > {DEFAULT_MAGISK_HOOK_PATH} && chmod 755 {DEFAULT_MAGISK_HOOK_PATH}'",
            stdin_text=hook,
            timeout=30.0,
        )
        if r.returncode == 0:
            note(f"boot hook written ({DEFAULT_MAGISK_HOOK_PATH})")
        else:
            note("WARNING: could not write the Magisk boot hook; the worker will not start after a reboot")

    if opts.verify_health:
        deadline = time.monotonic() + opts.health_timeout
        healthy, err = False, ""
        while time.monotonic() < deadline:
            healthy, err = _node_healthy(cfg, node)
            if healthy:
                break
            sleep(1.0)
        if not healthy:
            raise AdbSetupError(
                f"{node.id} paired but its worker does not answer ({err or 'timeout'}).",
                fix=f"Run `pc doctor` on the Master; on the phone check ~/phonecluster/logs/worker-{node.id}.log.",
            )
        note(f"{node.id} answers over pinned TLS")
    res.status = "ok"


def _run_termux(
    serial: str,
    opts: AdbSetupOptions,
    adb: AdbClient,
    shared: _SharedSetup,
    key: str,
    turn: _PairingTurn,
    note: ProgressFn,
    sleep: Callable[[float], None],
) -> None:
    hub = shared.hub
    bundle, bundle_sha = shared.bundle()
    rev = adb.run(["reverse", f"tcp:{hub.port}", f"tcp:{hub.port}"], serial=serial, timeout=15.0)
    if rev.returncode != 0:
        raise AdbSetupError(
            f"adb reverse failed: {(rev.stderr or rev.stdout or '').strip()[:160]}",
            fix="Update adb (platform-tools) on the Master; wireless debugging needs adb 30+.",
        )
    script = render_phone_setup_script(
        run_key=key,
        channel="termux",
        master=shared.master_addr,
        bundle_sha256=bundle_sha,
        hub_url=hub.url,
        worker_port=opts.worker_port,
        tier=opts.tier if opts.tier in {1, 3} else 0,
        upgrade=opts.upgrade_packages,
    )
    run = hub.add_run(script, bundle, key)
    try:
        if not _screen_ready(adb, serial):
            raise AdbSetupError("The phone's screen is locked.", fix="Unlock the phone (keep it on), then re-run.")
        typed = render_typed_command(hub.url, key)
        started = False
        for attempt in range(3):
            adb.shell(serial, "am start -n com.termux/.app.TermuxActivity", timeout=15.0)
            sleep(3.0 if attempt == 0 else 6.0)
            adb.shell(serial, f"input text {encode_input_text(typed)}; input keyevent 66", timeout=30.0)
            if run.wait_for(lambda s: "started" in s, opts.termux_timeout):
                started = True
                break
            note("Termux did not start the setup yet (first start still installing?); trying again")
        if not started:
            raise AdbSetupError(
                "Termux did not run the setup command.",
                fix="Open Termux on the phone once, wait for its first-start install to finish, keep the screen on, then re-run.",
            )
        note(STEP_LABELS["started"])
        def _on_pin() -> None:
            pairing = turn.open(ttl=180)
            run.set_fingerprint(str(pairing["fingerprint"]))
            _type_pin(adb, serial, pairing["pin_raw"])

        _follow_steps(run, opts.setup_timeout, note, on_pin=_on_pin)
    finally:
        adb.run(["reverse", "--remove", f"tcp:{hub.port}"], serial=serial, timeout=10.0)


def _type_pin(adb: AdbClient, serial: str, pin: str) -> None:
    if not re.fullmatch(r"[0-9]{6}", pin):
        raise AdbSetupError("internal: bad PIN")
    # The PIN goes on adb's stdin, so it is not in the Master's process list.
    adb.run(["shell"], serial=serial, stdin_text=f"input text {pin}\ninput keyevent 66\nexit\n", timeout=20.0)


def _follow_steps(run: _Run, timeout: float, note: ProgressFn, on_pin: Callable[[], None]) -> None:
    seen = 1  # "started" already reported
    pin_sent = False
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise AdbSetupError("Setup on the phone timed out.", fix="Look at the Termux screen for the error, then re-run.")
        run.wait_for(lambda s, n=seen: len(s) > n, left)
        if run.cancelled:
            raise AdbSetupError("Setup was stopped.", fix="Run `pc adb setup` again; it is safe to repeat.")
        with run.cond:
            new = run.steps[seen:]
            seen = len(run.steps)
        for step in new:
            if step.startswith("fail-"):
                raise AdbSetupError(
                    f"phone reported a failure at '{step[5:]}'",
                    fix="The Termux screen shows the details; fix that and re-run `pc adb setup`.",
                )
            if step in STEP_LABELS and step != "started":
                note(STEP_LABELS[step])
            if step == "pin" and not pin_sent:
                pin_sent = True
                on_pin()
            if step == "done":
                return


def _run_shell(
    info: PhoneInfo,
    method: str,
    chroot: str,
    opts: AdbSetupOptions,
    adb: AdbClient,
    shared: _SharedSetup,
    key: str,
    turn: _PairingTurn,
    note: ProgressFn,
) -> None:
    import tempfile

    bundle, bundle_sha = shared.bundle()

    serial = info.serial
    stage = "/data/local/tmp/pc-setup" if info.os == "android" else "/tmp/pc-setup"
    inner = "/tmp/pc-setup" if method == "chroot" else stage
    script = render_phone_setup_script(
        run_key=key,
        channel="shell",
        master=shared.master_addr,
        bundle_sha256=bundle_sha,
        bundle_path=f"{inner}/phonecluster.tar.gz",
        worker_port=opts.worker_port,
        tier=2 if method == "chroot" else (opts.tier if opts.tier in {1, 3} else 0),
        upgrade=opts.upgrade_packages,
    )
    with tempfile.TemporaryDirectory(prefix="pc-adb-") as tmp:
        tdir = Path(tmp)
        (tdir / "phonecluster.tar.gz").write_bytes(bundle)
        (tdir / "setup.sh").write_text(script, encoding="utf-8")
        adb.shell(serial, f"rm -rf {stage} && mkdir -p {stage}", timeout=15.0)
        files = [str(tdir / name) for name in ("phonecluster.tar.gz", "setup.sh")]
        r = adb.run(["push", *files, f"{stage}/"], serial=serial, timeout=240.0)
        if r.returncode != 0:
            raise AdbSetupError(f"adb push failed: {(r.stderr or r.stdout or '').strip()[:160]}")
    note("code and setup script copied to the phone")
    if method == "chroot":
        cmd = (
            f"su -c 'mkdir -p {chroot}/tmp && rm -rf {chroot}{inner} && cp -r {stage} {chroot}{inner} && rm -rf {stage} && "
            f"chroot {chroot} /usr/bin/env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "
            f"/bin/bash {inner}/setup.sh; rm -rf {chroot}{inner}'"
        )
    else:
        cmd = f"bash {stage}/setup.sh; rc=$?; rm -rf {stage}; exit $rc"
    proc = adb.popen_shell(serial, cmd)
    drive_shell_setup(proc, turn, opts.setup_timeout, note, rerun="pc adb setup")


def drive_shell_setup(
    proc: subprocess.Popen,
    window: "_PairingWindow | _PairingTurn",
    timeout: float,
    note: ProgressFn,
    *,
    rerun: str,
) -> None:
    """Follow a setup script's `@@pc-step` lines; at the PIN step open the pairing window for this phone and
    send its fingerprint and one-time PIN on the script's stdin (never in argv or a file)."""
    assert proc.stdin is not None and proc.stdout is not None
    pin_sent = False
    tail: list[str] = []
    done = False
    deadline = time.monotonic() + timeout
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    try:
        for line in proc.stdout:
            line = line.rstrip("\n")
            if line.startswith("@@pc-step "):
                step = line.split(" ", 1)[1].strip()
                if step.startswith("fail-"):
                    continue
                if step in STEP_LABELS:
                    note(STEP_LABELS[step])
                if step == "pin" and not pin_sent:
                    pin_sent = True
                    pairing = window.open(ttl=180)
                    try:
                        # Fingerprint, then the one-time PIN, on the script's stdin (never argv).
                        proc.stdin.write(str(pairing["fingerprint"]) + "\n" + pairing["pin_raw"] + "\n")
                        proc.stdin.flush()
                    except OSError:
                        pass
                if step == "done":
                    done = True
            elif line.strip():
                tail.append(line.strip())
                tail = tail[-6:]
        proc.wait(timeout=max(1.0, deadline - time.monotonic()))
    finally:
        timer.cancel()
        try:
            proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        proc.stdout.close()
    if not done:
        detail = " | ".join(tail[-3:]) or f"exit code {proc.returncode}"
        raise AdbSetupError(f"setup on the phone failed: {detail[:300]}", fix=f"Fix the problem shown and re-run `{rerun}`.")


def list_phones(opts: AdbSetupOptions, adb: Optional[AdbClient] = None) -> list[dict[str, Any]]:
    """Attached phones with OS and whether they already belong to the cluster."""
    adb = adb or AdbClient(opts.adb_binary)
    cfg_path = resolve_config_path(opts.config_path)
    cfg = load_config(cfg_path) if cfg_path.exists() else None
    devices = adb.devices()
    rows: list[dict[str, Any]] = []
    for dev, info in zip(devices, _probe_ready(adb, devices)):
        row: dict[str, Any] = {"serial": dev["serial"], "state": dev["state"], "model": dev.get("model", "")}
        if isinstance(info, PhoneInfo):
            row.update(info.to_dict())
            node = _node_for_phone(cfg, info) if cfg is not None else None
            row["node_id"] = node.id if node is not None else ""
        elif info is not None:
            row["error"] = str(info)
        rows.append(row)
    return rows


def _probe_ready(adb: AdbClient, devices: list[dict[str, str]]) -> "list[PhoneInfo | AdbSetupError | None]":
    """What each phone says about itself, asked together: its answer, the problem, or None if adb cannot use it yet."""
    found: "list[PhoneInfo | AdbSetupError | None]" = [None] * len(devices)

    def _ask(idx: int) -> None:
        if devices[idx]["state"] == "device":
            try:
                found[idx] = probe_phone(adb, devices[idx]["serial"])
            except AdbSetupError as exc:
                found[idx] = exc

    _for_each_phone(_ask, len(devices), on_abort=lambda: None)
    return found


def unenrolled_adb_phones(cfg: ClusterConfig, adb_binary: str = "") -> list[dict[str, Any]]:
    """For `pc doctor`: attached phones not in the cluster yet (empty if adb is missing)."""
    try:
        adb = AdbClient(adb_binary, timeout=10.0)
    except AdbSetupError:
        return []
    devices = adb.devices()
    out: list[dict[str, Any]] = []
    for dev, info in zip(devices, _probe_ready(adb, devices)):
        if info is None:
            out.append({"serial": dev["serial"], "state": dev["state"]})
        elif isinstance(info, PhoneInfo) and _node_for_phone(cfg, info) is None:
            out.append({"serial": dev["serial"], "state": "device", "model": info.model, "os": info.os})
    return out


def summary_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2)


__all__ = [
    "AdbClient",
    "AdbSetupError",
    "AdbSetupOptions",
    "PhoneInfo",
    "SetupHub",
    "build_code_bundle",
    "encode_input_text",
    "list_phones",
    "probe_phone",
    "render_magisk_worker_hook",
    "render_phone_setup_script",
    "render_typed_command",
    "setup_phones",
    "unenrolled_adb_phones",
    "__version__",
]
