"""Safe ADB, Root Execution, Magisk USB Boot Persistence & MediaTek `vr-25/acc` Helpers.

Zero external dependencies (Python 3.9+ stdlib only).

Core safety invariants enforced throughout this module:
- Every subprocess invocation uses `shell=False` with explicit argument arrays.
- Every ADB serial (`^[A-Za-z0-9._:-]{4,64}$`), Android path, file mode, owner,
  node ID, and RFC1918 `/16` subnet prefix is strictly validated before execution.
- Root scripts are NEVER passed as multi-line quoted blocks to `adb shell su -c '...'`;
  they are always streamed over stdin to `["adb", "-s", serial, "shell", "su", "-c", "sh"]`.
- Root file installation NEVER uses `mv /sdcard/...` into `/data/adb/service.d/`;
  it stages safely into `/data/local/tmp/.pc-stage-...` and installs via
  `cp` + `rm -f` + `chown` + `chmod` + `restorecon`.
- `configure_acc_safely()` NEVER invokes interactive `acc -t` or `acc -D restart` over ADB.
"""

from __future__ import annotations

import base64
import ipaddress
import math
import re
import secrets
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from .usb_hardening import (
    CommandRunner,
    VALID_VID_RE,
    validate_usb_pin_serial,
)
from .usbhub import DEFAULT_USB_SUBNET_PREFIX, validate_subnet_prefix

DEFAULT_ACC_CONFIG_PATH = "/data/adb/vr25/acc-data/config.txt"
DEFAULT_MAGISK_USB_BOOT_PATH = "/data/adb/service.d/99-phonecluster-usb.sh"
DEFAULT_USB_BOOT_LOG_PATH = "/data/local/tmp/pc-usb-boot.log"

_VALID_ANDROID_PATH_RE = re.compile(r"^/[A-Za-z0-9._/@+-]+(?:/[A-Za-z0-9._/@+-]+)*$")
_VALID_FILE_MODE_RE = re.compile(r"^[0-7]{3,4}$")
_VALID_FILE_OWNER_RE = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_.-]*:[A-Za-z0-9_.][A-Za-z0-9_.-]*$")
_VALID_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_VALID_SWITCH_SPEC_RE = re.compile(r"^[A-Za-z0-9_./: -]{3,160}$")

# Priority-ordered non-destructive sysfs/proc charging switch candidates for vr-25/acc
_ACC_SWITCH_CANDIDATES: tuple[dict[str, str], ...] = (
    {
        "spec": "/proc/mtk_battery_cmd/current_cmd 0::0 0::1",
        "path": "/proc/mtk_battery_cmd/current_cmd",
        "on_val": "0::0",
        "off_val": "0::1",
        "max_path": "",
    },
    {
        "spec": "battery/input_suspend 0 1",
        "path": "/sys/class/power_supply/battery/input_suspend",
        "on_val": "0",
        "off_val": "1",
        "max_path": "",
    },
    {
        "spec": "battery/charge_control_limit 0 battery/charge_control_limit_max",
        "path": "/sys/class/power_supply/battery/charge_control_limit",
        "on_val": "0",
        "off_val": "",
        "max_path": "/sys/class/power_supply/battery/charge_control_limit_max",
    },
)


# ---------------------------------------------------------------------------
# Strict Input Validation
# ---------------------------------------------------------------------------

def validate_android_path(path: str) -> str:
    """Validate an absolute Android filesystem path (blocks NUL, newlines, quotes, and `..` traversal)."""
    if not isinstance(path, str):
        raise ValueError(f"Invalid Android path {path!r} (must be a string)")
    if any(ch in path for ch in ("\x00", "\n", "\r", "'", '"', "`", "$", ";", "|", "&", "<", ">", "\\")):
        raise ValueError(f"Invalid Android path {path!r} (forbidden characters)")
    clean = path.strip()
    if not clean or clean != path or clean == "/" or "//" in clean:
        raise ValueError(f"Invalid Android path {path!r} (must be a normalized non-root absolute path)")
    if ".." in clean.split("/"):
        raise ValueError(f"Invalid Android path {path!r} (path traversal '..' forbidden)")
    if not _VALID_ANDROID_PATH_RE.fullmatch(clean):
        raise ValueError(f"Invalid Android path {path!r}")
    return clean


def validate_file_mode(mode: str) -> str:
    """Validate an octal file permission mode (`^[0-7]{3,4}$`)."""
    if not isinstance(mode, str):
        raise ValueError(f"Invalid file mode {mode!r} (must be a string)")
    if any(ch in mode for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Invalid file mode {mode!r} (control characters forbidden)")
    clean = mode.strip()
    if not _VALID_FILE_MODE_RE.fullmatch(clean):
        raise ValueError(f"Invalid file mode {mode!r} (expected 3 or 4 octal digits, e.g. '0755')")
    return clean


def validate_file_owner(owner: str) -> str:
    """Validate a `user:group` ownership specification (`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`)."""
    if not isinstance(owner, str):
        raise ValueError(f"Invalid file owner {owner!r} (must be a string)")
    if any(ch in owner for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Invalid file owner {owner!r} (control characters forbidden)")
    clean = owner.strip()
    if not _VALID_FILE_OWNER_RE.fullmatch(clean):
        raise ValueError(f"Invalid file owner {owner!r} (expected 'user:group', e.g. '0:0')")
    return clean


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"timeout must be a positive number (got {timeout!r})")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"timeout must be a positive finite number (got {timeout!r})")
    return val


def _validate_usb_index(idx: int) -> int:
    if isinstance(idx, bool) or not isinstance(idx, int) or not (1 <= idx <= 254):
        raise ValueError(f"USB node index must be an integer between 1 and 254 (got {idx!r})")
    return idx


def _validate_optional_node_id(node_id: str) -> str:
    if not node_id:
        return ""
    if not isinstance(node_id, str) or any(ch in node_id for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Invalid node_id {node_id!r}")
    clean = node_id.strip()
    if not _VALID_NODE_ID_RE.fullmatch(clean):
        raise ValueError(f"Invalid node_id {node_id!r} (must match ^[a-z0-9][a-z0-9_-]{{0,31}}$)")
    return clean


def _validate_usb_ipv4(raw_ip: str) -> str:
    if not raw_ip:
        return ""
    if not isinstance(raw_ip, str) or any(ch in raw_ip for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Invalid usb_ip {raw_ip!r}")
    clean = raw_ip.strip()
    try:
        addr = ipaddress.IPv4Address(clean)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 usb_ip {raw_ip!r}") from exc
    return str(addr)


# ---------------------------------------------------------------------------
# Safe ADB & Root Subprocess Primitives
# ---------------------------------------------------------------------------

def adb_list_devices(
    *,
    cmd_runner: CommandRunner | None = None,
    timeout: float = 10.0,
) -> list[dict[str, str]]:
    """Parse `adb devices -l` cleanly, distinguishing device/unauthorized/offline/no permissions."""
    eff_timeout = _validate_timeout(timeout)
    if cmd_runner is None and not shutil.which("adb"):
        return []
    runner = cmd_runner or subprocess.run
    try:
        res = runner(
            ["adb", "devices", "-l"],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=eff_timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return []

    output = res.stdout or ""
    devices: list[dict[str, str]] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("list of devices") or line.startswith("*"):
            continue
        m = re.match(r"^(\S+)\s+(.+)$", line)
        if not m:
            continue
        serial = m.group(1)
        rest = m.group(2).strip()
        if any(ch in serial for ch in ("\x00", "\n", "\r")) or serial.startswith("-"):
            continue

        rest_lower = rest.lower()
        meta: dict[str, str] = {}
        if rest_lower.startswith("no permissions"):
            state = "no permissions"
            tail = rest[len("no permissions"):].strip()
            for tok in tail.split():
                if ":" in tok and not tok.startswith(("http:", "https:", "[http:", "[https:")):
                    k, v = tok.split(":", 1)
                    k_clean = k.strip().lower()
                    if k_clean in {"model", "device", "transport_id", "usb", "product"}:
                        meta[k_clean] = v.strip().rstrip("];,")
            detail = (
                "Missing host USB permissions for ADB — add udev rules or join plugdev group"
                + (f" ({tail})" if tail else "")
            )
        else:
            parts = rest.split()
            if not parts:
                continue
            state = parts[0].strip().lower()
            for tok in parts[1:]:
                if ":" in tok:
                    k, v = tok.split(":", 1)
                    meta[k.strip().lower()] = v.strip()
            if state == "device":
                model_lbl = meta.get("model") or meta.get("device") or ""
                detail = f"ready ({model_lbl})" if model_lbl else "ready"
            elif state == "unauthorized":
                detail = "USB debugging not authorized — unlock phone screen and tap Allow USB debugging"
            elif state == "offline":
                detail = "Device offline — replug USB cable or toggle USB debugging"
            else:
                detail = f"state={state}"

        devices.append(
            {
                "serial": serial,
                "state": state,
                "model": meta.get("model", ""),
                "device": meta.get("device", ""),
                "transport_id": meta.get("transport_id", ""),
                "detail": detail,
            }
        )

    devices.sort(key=lambda d: (d["serial"], d["transport_id"]))
    return devices


def adb_run(
    serial: str,
    argv_or_cmd: list[str] | str,
    *,
    timeout: float = 30.0,
    cmd_runner: CommandRunner | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run an ADB command against a strictly validated serial using `shell=False`.

    - When `argv_or_cmd` is a list of arguments (e.g. `["shell", "true"]` or `["reboot"]`),
      executes `["adb", "-s", serial, *argv_or_cmd]`.
    - When `argv_or_cmd` is a string, executes it as a remote shell command via
      `["adb", "-s", serial, "shell", cmd]` (or streams via stdin to `shell sh` if multi-line).
    """
    clean_serial = validate_usb_pin_serial(serial)
    eff_timeout = _validate_timeout(timeout)
    runner = cmd_runner or subprocess.run

    if isinstance(argv_or_cmd, str):
        if "\x00" in argv_or_cmd or not argv_or_cmd.strip():
            raise ValueError("ADB shell command must be a non-empty string without NUL bytes")
        if "\n" in argv_or_cmd or "\r" in argv_or_cmd:
            script_payload = argv_or_cmd if argv_or_cmd.endswith("\n") else f"{argv_or_cmd}\n"
            return runner(
                ["adb", "-s", clean_serial, "shell", "sh"],
                input=script_payload,
                shell=False,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=eff_timeout,
            )
        return runner(
            ["adb", "-s", clean_serial, "shell", argv_or_cmd],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=eff_timeout,
        )

    if isinstance(argv_or_cmd, (list, tuple)):
        if not argv_or_cmd:
            raise ValueError("ADB argument list must not be empty")
        clean_args: list[str] = []
        for arg in argv_or_cmd:
            if not isinstance(arg, str) or "\x00" in arg:
                raise ValueError(f"Invalid ADB argument {arg!r} (must be string without NUL bytes)")
            clean_args.append(arg)
        return runner(
            ["adb", "-s", clean_serial, *clean_args],
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=eff_timeout,
        )

    raise TypeError(f"argv_or_cmd must be list[str] or str (got {type(argv_or_cmd).__name__})")


_STEP_MARK_RE = re.compile(r"@@pc-rc ([0-9]{1,3}) ([0-9]{1,3})")


def adb_steps_script(commands: list[str]) -> str:
    """One shell line that runs every command, also after one fails, and reports each exit code."""
    return "; ".join(f"{cmd} </dev/null 2>&1; echo \"@@pc-rc {i} $?\"" for i, cmd in enumerate(commands))


def parse_adb_steps(stdout: str, returncode: int, count: int) -> list[tuple[int, str]]:
    """`(exit code, output)` of each command of `adb_steps_script`.

    A command without a report (the phone went away half-way) gets adb's own exit code, never 0 when
    other commands did report.
    """
    found: dict[int, tuple[int, str]] = {}
    pos = 0
    for m in _STEP_MARK_RE.finditer(stdout or ""):
        found[int(m.group(1))] = (int(m.group(2)), stdout[pos:m.start()].strip())
        pos = m.end()
    missing = (returncode or (1 if found else 0), "" if not returncode else "no answer from the phone")
    return [found.get(i, missing) for i in range(count)]


def adb_run_root(
    serial: str,
    script_text: str,
    *,
    timeout: float = 30.0,
    mount_master: bool = False,
    cmd_runner: CommandRunner | None = None,
) -> subprocess.CompletedProcess[str]:
    """Execute a root shell script on Android by streaming `script_text` over stdin to `su -c sh`.

    When `mount_master=True`, invokes `su -mm -c sh` so mounts enter PID 1's global mount namespace
    (required for Magisk isolated mount namespaces), falling back to `su -c sh` only if `su` rejects `-mm`.
    NEVER passes multi-line quoted blocks to `adb shell su -c '...'`.
    """
    clean_serial = validate_usb_pin_serial(serial)
    eff_timeout = _validate_timeout(timeout)
    if not isinstance(script_text, str) or "\x00" in script_text:
        raise ValueError("script_text must be a string without NUL bytes")
    payload = script_text if script_text.endswith("\n") else f"{script_text}\n"
    runner = cmd_runner or subprocess.run
    if mount_master:
        res_mm = runner(
            ["adb", "-s", clean_serial, "shell", "su", "-mm", "-c", "sh"],
            input=payload,
            shell=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=eff_timeout,
        )
        err_low = f"{res_mm.stderr or ''} {res_mm.stdout or ''}".lower()
        if res_mm.returncode == 0 or not any(
            tok in err_low for tok in ("invalid option", "unknown option", "unrecognized option", "usage:")
        ):
            return res_mm
    return runner(
        ["adb", "-s", clean_serial, "shell", "su", "-c", "sh"],
        input=payload,
        shell=False,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=eff_timeout,
    )


def adb_has_root(
    serial: str,
    *,
    timeout: float = 15.0,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Verify root (`uid=0`) access over ADB, handling Magisk interactive prompt timeouts cleanly."""
    clean_serial = validate_usb_pin_serial(serial)
    eff_timeout = _validate_timeout(timeout)
    try:
        res = adb_run_root(clean_serial, "id\n", timeout=eff_timeout, cmd_runner=cmd_runner)
    except subprocess.TimeoutExpired:
        return {
            "has_root": False,
            "uid": None,
            "timed_out": True,
            "detail": "Magisk root prompt timed out — unlock phone screen and tap Grant",
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "has_root": False,
            "uid": None,
            "timed_out": False,
            "detail": f"ADB root check failed: {exc}",
        }

    out = (res.stdout or "").strip()
    err = (res.stderr or "").strip()
    m = re.search(r"\buid=(\d+)", out)
    uid_val = int(m.group(1)) if m else None
    has_root = res.returncode == 0 and uid_val == 0
    detail = out or err or f"su exited with rc={res.returncode}"
    return {
        "has_root": has_root,
        "uid": uid_val,
        "timed_out": False,
        "detail": detail[:300],
    }


def adb_install_root_file(
    serial: str,
    content: str,
    dest_path: str,
    *,
    mode: str = "0755",
    owner: str = "0:0",
    cmd_runner: CommandRunner | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Safely install a root-owned file on Android without `mv /sdcard/...` SELinux issues.

    Streams base64-encoded content via stdin into `/data/local/tmp/.pc-stage-<rand>`, then
    installs using `cp` + `rm -f` + `chown` + `chmod` + `restorecon`.
    """
    clean_serial = validate_usb_pin_serial(serial)
    clean_dest = validate_android_path(dest_path)
    clean_mode = validate_file_mode(mode)
    clean_owner = validate_file_owner(owner)
    eff_timeout = _validate_timeout(timeout)
    if not isinstance(content, str) or "\x00" in content:
        raise ValueError("content must be a string without NUL bytes")

    parent_dir = str(Path(clean_dest).parent)
    if not parent_dir or parent_dir == ".":
        parent_dir = "/"
    token = secrets.token_hex(8)
    stage_path = f"/data/local/tmp/.pc-stage-{token}"
    heredoc_delim = f"__PC_B64_{token.upper()}__"
    b64_raw = base64.b64encode(content.encode("utf-8")).decode("ascii")
    b64_lines = "\n".join(b64_raw[i:i + 76] for i in range(0, len(b64_raw), 76)) if b64_raw else ""

    q_stage = shlex.quote(stage_path)
    q_dest = shlex.quote(clean_dest)
    q_parent = shlex.quote(parent_dir)

    script = (
        "export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH\n"
        "set -e\n"
        f"STAGE={q_stage}\n"
        f"DEST={q_dest}\n"
        f"DEST_DIR={q_parent}\n"
        "trap 'rm -f \"$STAGE\"' EXIT\n"
        "mkdir -p \"$DEST_DIR\"\n"
        f"cat <<'{heredoc_delim}' | (base64 -d 2>/dev/null || toybox base64 -d 2>/dev/null || busybox base64 -d) > \"$STAGE\"\n"
        + (f"{b64_lines}\n" if b64_lines else "")
        + f"{heredoc_delim}\n"
        "cp \"$STAGE\" \"$DEST\"\n"
        "rm -f \"$STAGE\"\n"
        f"chown {clean_owner} \"$DEST\"\n"
        f"chmod {clean_mode} \"$DEST\"\n"
        "if command -v restorecon >/dev/null 2>&1; then\n"
        "  restorecon \"$DEST\" 2>/dev/null || true\n"
        "fi\n"
    )

    try:
        res = adb_run_root(clean_serial, script, timeout=eff_timeout, cmd_runner=cmd_runner)
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "dest_path": clean_dest,
            "mode": clean_mode,
            "owner": clean_owner,
            "detail": "Timed out installing root file over ADB (check Magisk prompt or USB cable)",
        }
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "ok": False,
            "dest_path": clean_dest,
            "mode": clean_mode,
            "owner": clean_owner,
            "detail": f"ADB root file install failed: {exc}",
        }

    if res.returncode != 0:
        err = (res.stderr or res.stdout or f"rc={res.returncode}").strip()[:300]
        return {
            "ok": False,
            "dest_path": clean_dest,
            "mode": clean_mode,
            "owner": clean_owner,
            "detail": f"Failed to install {clean_dest}: {err}",
        }
    return {
        "ok": True,
        "dest_path": clean_dest,
        "mode": clean_mode,
        "owner": clean_owner,
        "detail": f"Installed {clean_dest} ({clean_owner} {clean_mode})",
    }


def _parse_kv_lines(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw_line in (text or "").splitlines():
        if "=" not in raw_line:
            continue
        k, v = raw_line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _normalize_vid_candidate(raw: str) -> str:
    clean = str(raw or "").strip().lower()
    if clean.startswith("0x"):
        clean = clean[2:]
    if VALID_VID_RE.fullmatch(clean):
        return clean
    return ""


def adb_get_android_info(
    serial: str,
    *,
    cmd_runner: CommandRunner | None = None,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Inspect Android version, ABI, ROM (Lineage/MIUI), Termux packages/user, and USB functions/VID."""
    clean_serial = validate_usb_pin_serial(serial)
    eff_timeout = _validate_timeout(timeout)

    probe_script = (
        "echo \"SDK=$(getprop ro.build.version.sdk 2>/dev/null)\"\n"
        "echo \"RELEASE=$(getprop ro.build.version.release 2>/dev/null)\"\n"
        "echo \"ABI=$(getprop ro.product.cpu.abi 2>/dev/null)\"\n"
        "echo \"MODEL=$(getprop ro.product.model 2>/dev/null)\"\n"
        "echo \"DEVICE=$(getprop ro.product.device 2>/dev/null)\"\n"
        "echo \"LINEAGE=$(getprop ro.lineage.version 2>/dev/null)\"\n"
        "echo \"MIUI=$(getprop ro.miui.ui.version.name 2>/dev/null)\"\n"
        "echo \"USB_PERSIST=$(getprop persist.sys.usb.config 2>/dev/null)\"\n"
        "echo \"USB_CUR=$(getprop sys.usb.config 2>/dev/null)\"\n"
        "echo \"USB_SVC=$(svc usb getFunctions 2>/dev/null | tr '\\n' ' ')\"\n"
        "echo \"USB_VID=$(cat /config/usb_gadget/g1/idVendor /sys/class/android_usb/android0/idVendor 2>/dev/null | head -n 1)\"\n"
        "echo \"---PKGS---\"\n"
        "pm list packages -U com.termux 2>/dev/null || pm list packages com.termux 2>/dev/null || true\n"
    )

    kv: dict[str, str] = {}
    pkgs_raw = ""
    try:
        res = adb_run(clean_serial, probe_script, timeout=eff_timeout, cmd_runner=cmd_runner)
        stdout = res.stdout or ""
        if "---PKGS---" in stdout:
            head, pkgs_raw = stdout.split("---PKGS---", 1)
        else:
            head = stdout
        kv = _parse_kv_lines(head)
    except (OSError, subprocess.SubprocessError):
        pass

    sdk_int: int | None = None
    raw_sdk = kv.get("SDK", "")
    if raw_sdk.isdigit():
        sdk_int = int(raw_sdk)

    packages = {
        "com.termux": False,
        "com.termux.api": False,
        "com.termux.boot": False,
    }
    termux_uid_fallback = ""
    for line in pkgs_raw.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        pkg_tok = parts[0]
        if pkg_tok.startswith("package:"):
            pkg_name = pkg_tok[len("package:"):].strip()
            if pkg_name in packages:
                packages[pkg_name] = True
            if pkg_name == "com.termux":
                for extra in parts[1:]:
                    if extra.startswith("uid:"):
                        uid_s = extra[len("uid:"):].strip()
                        if uid_s.isdigit():
                            uid_n = int(uid_s)
                            user_id = uid_n // 100000
                            app_id = uid_n % 100000
                            if app_id >= 10000:
                                termux_uid_fallback = f"u{user_id}_a{app_id - 10000}"

    usb_vid = _normalize_vid_candidate(kv.get("USB_VID", ""))
    termux_user = ""

    # Best-effort root probe for exact Termux home owner (stat -c %U) and root-only usb_gadget idVendor
    root_probe = (
        "echo \"TERMUX_USER=$(stat -c %U /data/data/com.termux/files/home 2>/dev/null || true)\"\n"
        "echo \"USB_VID=$(cat /config/usb_gadget/g1/idVendor /sys/class/android_usb/android0/idVendor 2>/dev/null | head -n 1 || true)\"\n"
    )
    try:
        r_root = adb_run_root(clean_serial, root_probe, timeout=min(10.0, eff_timeout), cmd_runner=cmd_runner)
        if r_root.returncode == 0:
            rkv = _parse_kv_lines(r_root.stdout or "")
            cand_user = rkv.get("TERMUX_USER", "").strip()
            if cand_user and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", cand_user) and cand_user != "UNKNOWN":
                termux_user = cand_user
            if not usb_vid:
                usb_vid = _normalize_vid_candidate(rkv.get("USB_VID", ""))
    except (OSError, subprocess.SubprocessError):
        pass

    if not termux_user:
        termux_user = termux_uid_fallback

    usb_svc = kv.get("USB_SVC", "").strip()
    if usb_svc.lower().startswith(("error", "unknown", "usage", "java.")):
        usb_svc = ""
    usb_functions = usb_svc or kv.get("USB_CUR", "").strip() or kv.get("USB_PERSIST", "").strip()

    lineage_version = kv.get("LINEAGE", "")
    miui_version = kv.get("MIUI", "")

    return {
        "serial": clean_serial,
        "sdk_int": sdk_int,
        "android_version": kv.get("RELEASE", ""),
        "abi": kv.get("ABI", ""),
        "model": kv.get("MODEL", ""),
        "device": kv.get("DEVICE", ""),
        "lineage_version": lineage_version,
        "miui_version": miui_version,
        "is_lineage": bool(lineage_version),
        "is_miui": bool(miui_version),
        "packages": packages,
        "termux_user": termux_user,
        "usb_functions": usb_functions,
        "usb_vid": usb_vid,
    }


# ---------------------------------------------------------------------------
# Bulletproof Magisk USB RNDIS Boot Script
# ---------------------------------------------------------------------------

def render_magisk_usb_boot_script(
    idx: int,
    *,
    prefix: str = DEFAULT_USB_SUBNET_PREFIX,
    node_id: str = "",
) -> str:
    """Render a POSIX `/system/bin/sh` Magisk `service.d` USB RNDIS boot script.

    Features:
    - Runs non-blocking in a backgrounded subshell `( ... ) &` so Magisk boot never stalls.
    - Waits for `sys.boot_completed == 1`, sleeps 10s, logs timestamped steps to
      `/data/local/tmp/pc-usb-boot.log`.
    - Enables `rndis0` via `/system/bin/svc usb setFunctions rndis` if absent.
    - Assigns `<prefix>.<idx>.2/30`, brings `rndis0` up, and installs a STRICTLY scoped
      `<prefix>.0.0/16` route + Android `netd` policy rule (`pref 5000`) without EVER
      installing a `0.0.0.0/0` route on `rndis0` (preserving `wlan0` Dual-Plane routing).
    - Re-applies once after 20s to survive late Android `netd` / USB gadget resets.
    """
    clean_idx = _validate_usb_index(idx)
    clean_prefix = validate_subnet_prefix(prefix)
    clean_node = _validate_optional_node_id(node_id)

    host_ip = f"{clean_prefix}.{clean_idx}.1"
    phone_ip = f"{clean_prefix}.{clean_idx}.2"
    cluster_cidr = f"{clean_prefix}.0.0/16"
    node_label = f"node={clean_node}, " if clean_node else ""

    return f"""#!/system/bin/sh
# {DEFAULT_MAGISK_USB_BOOT_PATH}
# PhoneCluster Persistent USB RNDIS Boot Script ({node_label}idx={clean_idx}, subnet={clean_prefix}.{clean_idx}.0/30)
# Scoped strictly to {cluster_cidr} so wlan0 uplink routing stays untouched.
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH

LOG_FILE="{DEFAULT_USB_BOOT_LOG_PATH}"

log_step() {{
  ts="$(date '+%Y-%m-%dT%H:%M:%S' 2>/dev/null || echo 'boot')"
  printf '%s [pc-usb] %s\\n' "$ts" "$1" >> "$LOG_FILE" 2>/dev/null || true
}}

apply_usb_net() {{
  pass_label="$1"
  log_step "Pass ${{pass_label}}: checking rndis0 interface"
  if [ ! -d /sys/class/net/rndis0 ]; then
    log_step "Pass ${{pass_label}}: rndis0 missing, enabling via /system/bin/svc usb setFunctions rndis"
    /system/bin/svc usb setFunctions rndis >> "$LOG_FILE" 2>&1 || true
    tries=0
    while [ ! -d /sys/class/net/rndis0 ] && [ "$tries" -lt 15 ]; do
      sleep 1
      tries=$((tries + 1))
    done
  fi
  if [ ! -d /sys/class/net/rndis0 ]; then
    log_step "Pass ${{pass_label}}: rndis0 still absent after wait"
    return 1
  fi
  /system/bin/ip addr flush dev rndis0 2>/dev/null || true
  /system/bin/ip addr add {phone_ip}/30 dev rndis0 2>/dev/null || true
  /system/bin/ip link set rndis0 up 2>/dev/null || true
  /system/bin/ip route replace {cluster_cidr} via {host_ip} dev rndis0 src {phone_ip} 2>/dev/null || true
  /system/bin/ip rule del to {cluster_cidr} 2>/dev/null || true
  /system/bin/ip rule add to {cluster_cidr} lookup main pref 5000 2>/dev/null || true
  log_step "Pass ${{pass_label}}: configured rndis0={phone_ip}/30 route={cluster_cidr} via {host_ip} (pref 5000)"
  return 0
}}

if [ "${{1:-}}" = "--now" ]; then
  log_step "Immediate foreground apply requested (--now)"
  apply_usb_net "immediate"
  exit $?
fi

(
  log_step "Boot script started; waiting for sys.boot_completed=1"
  boot_wait=0
  while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$boot_wait" -lt 120 ]; do
    sleep 2
    boot_wait=$((boot_wait + 2))
  done
  log_step "Boot completed (waited ${{boot_wait}}s); sleeping 10s for USB and netd settle"
  sleep 10
  apply_usb_net "initial" || true
  sleep 20
  log_step "Re-applying USB RNDIS IP, scoped route, and pref 5000 rule after 20s"
  apply_usb_net "reapply" || true
  log_step "Boot script complete"
) >/dev/null 2>&1 &
"""


# ---------------------------------------------------------------------------
# Safe MediaTek / Rooted `vr-25/acc` Auto-Configurator
# ---------------------------------------------------------------------------

def _replace_or_note_key(
    lines: list[str],
    pattern: re.Pattern[str],
    replacement_fn: Callable[[re.Match[str]], str],
) -> tuple[list[str], bool]:
    replaced = False
    new_lines: list[str] = []
    for ln in lines:
        m = pattern.match(ln)
        if m and not replaced:
            new_lines.append(replacement_fn(m))
            replaced = True
        else:
            new_lines.append(ln)
    return new_lines, replaced


def update_acc_config_text(
    config_text: str,
    *,
    working_switch: str,
    inverted_polarity: bool = False,
) -> str:
    """Update `/data/adb/vr25/acc-data/config.txt` across both `v2023.10.16` and `v2025.5.18-dev+` schemas.

    Persists:
    - `capacity=(5 50 55 60 false false)`
    - max charging voltage `3900` (preserving camelCase / snake_case / short key schema)
    - max charging current `500` (preserving camelCase / snake_case / short key schema)
    - `chargingSwitch=(<working_switch> --)` (or `charging_switch=(...)` when snake_case exists)
    - MediaTek inverted polarity flags (`batt_status_workaround=false`, `discharge_polarity=+`) when detected.
    """
    clean_switch = str(working_switch or "").strip()
    if (
        not clean_switch
        or any(ch in clean_switch for ch in ("\x00", "\n", "\r", ";", "`", "$", "|", "&", "<", ">", "'", '"'))
        or not _VALID_SWITCH_SPEC_RE.fullmatch(clean_switch)
    ):
        raise ValueError(f"Invalid charging switch specification {working_switch!r}")

    lines = (config_text or "").splitlines()
    has_camel = any(
        re.match(r"^\s*(?:maxChargingVoltage|maxChargingCurrent|chargingSwitch|battStatusWorkaround)=", ln)
        for ln in lines
    )
    has_short_mc = any(re.match(r"^\s*(?:mcv|mcc)=", ln) for ln in lines)

    # 1. capacity=(5 50 55 60 false false)
    lines, cap_done = _replace_or_note_key(
        lines,
        re.compile(r"^(\s*)capacity=.*$"),
        lambda m: f"{m.group(1)}capacity=(5 50 55 60 false false)",
    )
    if not cap_done:
        lines.append("capacity=(5 50 55 60 false false)")

    # 2. Max charging voltage = 3900
    lines, mcv_done = _replace_or_note_key(
        lines,
        re.compile(r"^(\s*)(maxChargingVoltage|max_charging_voltage|mcv)=(.*)$"),
        lambda m: (
            f"{m.group(1)}{m.group(2)}=(3900)"
            if (m.group(2) == "maxChargingVoltage" or m.group(3).lstrip().startswith("("))
            else f"{m.group(1)}{m.group(2)}=3900"
        ),
    )
    if not mcv_done:
        if has_camel:
            lines.append("maxChargingVoltage=(3900)")
        elif has_short_mc:
            lines.append("mcv=3900")
        else:
            lines.append("max_charging_voltage=(3900)")

    # 3. Max charging current = 500
    lines, mcc_done = _replace_or_note_key(
        lines,
        re.compile(r"^(\s*)(maxChargingCurrent|max_charging_current|mcc)=(.*)$"),
        lambda m: (
            f"{m.group(1)}{m.group(2)}=(500)"
            if (m.group(2) == "maxChargingCurrent" or m.group(3).lstrip().startswith("("))
            else f"{m.group(1)}{m.group(2)}=500"
        ),
    )
    if not mcc_done:
        if has_camel:
            lines.append("maxChargingCurrent=(500)")
        elif has_short_mc:
            lines.append("mcc=500")
        else:
            lines.append("max_charging_current=(500)")

    # 4. chargingSwitch=(<working_switch> --)
    lines, sw_done = _replace_or_note_key(
        lines,
        re.compile(r"^(\s*)(chargingSwitch|charging_switch)=.*$"),
        lambda m: f"{m.group(1)}{m.group(2)}=({clean_switch} --)",
    )
    if not sw_done:
        lines.append(f"chargingSwitch=({clean_switch} --)")

    # 5. MediaTek inverted current polarity flags
    if inverted_polarity:
        lines, bsw_camel = _replace_or_note_key(
            lines,
            re.compile(r"^(\s*)battStatusWorkaround=.*$"),
            lambda m: f"{m.group(1)}battStatusWorkaround=false",
        )
        lines, bsw_snake = _replace_or_note_key(
            lines,
            re.compile(r"^(\s*)batt_status_workaround=.*$"),
            lambda m: f"{m.group(1)}batt_status_workaround=false",
        )
        if not bsw_snake:
            lines.append("batt_status_workaround=false")

        lines, dp_camel = _replace_or_note_key(
            lines,
            re.compile(r"^(\s*)dischargePolarity=.*$"),
            lambda m: f"{m.group(1)}dischargePolarity=+",
        )
        lines, dp_snake = _replace_or_note_key(
            lines,
            re.compile(r"^(\s*)discharge_polarity=.*$"),
            lambda m: f"{m.group(1)}discharge_polarity=+",
        )
        if not dp_snake:
            lines.append("discharge_polarity=+")
        _ = (bsw_camel, dp_camel)

    return "\n".join(lines).rstrip("\n") + "\n"


def _read_battery_sysfs(
    serial: str,
    *,
    cmd_runner: CommandRunner | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    script = (
        "echo \"STATUS=$(cat /sys/class/power_supply/battery/status 2>/dev/null || true)\"\n"
        "echo \"CURRENT_NOW=$(cat /sys/class/power_supply/battery/current_now 2>/dev/null || true)\"\n"
        "echo \"CAPACITY=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || true)\"\n"
    )
    res = adb_run_root(serial, script, timeout=timeout, cmd_runner=cmd_runner)
    kv = _parse_kv_lines(res.stdout or "")
    current_now: int | None = None
    raw_cur = kv.get("CURRENT_NOW", "").strip()
    if raw_cur and re.fullmatch(r"-?[0-9]+", raw_cur):
        current_now = int(raw_cur)
    capacity: int | None = None
    raw_cap = kv.get("CAPACITY", "").strip()
    if raw_cap and raw_cap.isdigit():
        capacity = int(raw_cap)
    return {
        "ok": res.returncode == 0,
        "status": kv.get("STATUS", "").strip(),
        "current_now": current_now,
        "capacity": capacity,
        "raw": (res.stdout or "").strip(),
    }


def _check_usb_connectivity(
    serial: str,
    usb_ip: str,
    *,
    cmd_runner: CommandRunner | None = None,
) -> bool:
    runner = cmd_runner or subprocess.run
    try:
        if usb_ip:
            res = runner(
                ["ping", "-c", "1", "-W", "2", usb_ip],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=6.0,
            )
            return res.returncode == 0
        res = adb_run(serial, ["shell", "true"], timeout=10.0, cmd_runner=cmd_runner)
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def configure_acc_safely(
    serial: str,
    *,
    usb_ip: str = "",
    cmd_runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Safely configure `vr-25/acc` for 24/7 Li-Po safety without interactive `acc -t` or `acc -D restart`.

    Steps:
    1. Inspects `/data/adb/vr25/acc-data/config.txt` and installed `acc` version (`v2023.10.16` vs `v2025.5.18-dev+`).
    2. Auto-detects MediaTek inverted current polarity (`status == "Charging"` and `current_now < 0`).
    3. Probes safe non-destructive sysfs charging switches in strict priority order, verifying BOTH
       charging pause and uninterrupted USB connectivity (restoring any non-working candidate).
    4. Persists `capacity=(5 50 55 60 false false)`, max voltage `3900`, max current `500`,
       working `chargingSwitch`, and detected polarity flags directly into `config.txt`.
    5. Waits 15s for `accd` auto-reload and verifies charging is paused when capacity > 60%.
    """
    clean_serial = validate_usb_pin_serial(serial)
    clean_usb_ip = _validate_usb_ipv4(usb_ip)
    notes: list[str] = []

    # 1. Inspect existing acc config, version, battery state, and candidate sysfs availability
    inspect_script = (
        f"if [ -f {shlex.quote(DEFAULT_ACC_CONFIG_PATH)} ]; then echo 'CONFIG_EXISTS=1'; else echo 'CONFIG_EXISTS=0'; fi\n"
        "ACC_VER=\"\"\n"
        "for mp in /data/adb/vr25/acc/module.prop /data/adb/modules/acc/module.prop; do\n"
        "  if [ -f \"$mp\" ]; then\n"
        "    ACC_VER=\"$(grep -E '^version=' \"$mp\" 2>/dev/null | head -n 1 | cut -d= -f2-)\"\n"
        "    [ -n \"$ACC_VER\" ] && break\n"
        "  fi\n"
        "done\n"
        "if [ -z \"$ACC_VER\" ] && command -v acc >/dev/null 2>&1; then\n"
        "  ACC_VER=\"$(acc --version 2>/dev/null | head -n 1 || true)\"\n"
        "fi\n"
        "echo \"ACC_VERSION=$ACC_VER\"\n"
        "echo \"BAT_STATUS=$(cat /sys/class/power_supply/battery/status 2>/dev/null || true)\"\n"
        "echo \"BAT_CURRENT=$(cat /sys/class/power_supply/battery/current_now 2>/dev/null || true)\"\n"
        "echo \"BAT_CAPACITY=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || true)\"\n"
        "for idx_p in "
        "0:/proc/mtk_battery_cmd/current_cmd "
        "1:/sys/class/power_supply/battery/input_suspend "
        "2:/sys/class/power_supply/battery/charge_control_limit; do\n"
        "  k=\"${idx_p%%:*}\"\n"
        "  p=\"${idx_p#*:}\"\n"
        "  if [ -e \"$p\" ]; then echo \"CAND_${k}_EXISTS=1\"; else echo \"CAND_${k}_EXISTS=0\"; fi\n"
        "done\n"
        "echo \"CAND_2_MAX=$(cat /sys/class/power_supply/battery/charge_control_limit_max 2>/dev/null || true)\"\n"
        "echo '---CONFIG_BEGIN---'\n"
        f"cat {shlex.quote(DEFAULT_ACC_CONFIG_PATH)} 2>/dev/null || true\n"
        "echo '---CONFIG_END---'\n"
    )

    try:
        r_insp = adb_run_root(clean_serial, inspect_script, timeout=20.0, cmd_runner=cmd_runner)
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "ok": False,
            "serial": clean_serial,
            "dry_run": bool(dry_run),
            "installed": False,
            "error": f"Failed to inspect vr-25/acc over ADB root: {exc}",
        }

    if r_insp.returncode != 0:
        err = (r_insp.stderr or r_insp.stdout or f"rc={r_insp.returncode}").strip()[:300]
        return {
            "ok": False,
            "serial": clean_serial,
            "dry_run": bool(dry_run),
            "installed": False,
            "error": f"ADB root inspection failed: {err}",
        }

    raw_out = r_insp.stdout or ""
    header_part = raw_out
    config_text = ""
    if "---CONFIG_BEGIN---" in raw_out:
        header_part, rest_cfg = raw_out.split("---CONFIG_BEGIN---", 1)
        if "---CONFIG_END---" in rest_cfg:
            config_text = rest_cfg.split("---CONFIG_END---", 1)[0].lstrip("\r\n")
        else:
            config_text = rest_cfg.lstrip("\r\n")

    kv = _parse_kv_lines(header_part)
    config_exists = kv.get("CONFIG_EXISTS") == "1"
    acc_version = kv.get("ACC_VERSION", "").strip()

    if not config_exists:
        return {
            "ok": False,
            "serial": clean_serial,
            "dry_run": bool(dry_run),
            "installed": False,
            "acc_version": acc_version,
            "config_path": DEFAULT_ACC_CONFIG_PATH,
            "error": f"vr-25/acc config not found at {DEFAULT_ACC_CONFIG_PATH}",
        }

    is_legacy_v2023 = (
        "2023" in acc_version
        or "maxChargingVoltage=" in config_text
        or "maxChargingCurrent=" in config_text
    )
    schema = "v2023" if is_legacy_v2023 else "v2025+"
    upgrade_hint = ""
    if "2023.10.16" in acc_version or "2023." in acc_version:
        upgrade_hint = (
            f"Detected vr-25/acc {acc_version}; optional upgrade via `acc -u dev` "
            "is recommended while temporary Wi-Fi is still active."
        )
        notes.append(upgrade_hint)

    # 2. Auto-detect MediaTek inverted current polarity
    initial_status = kv.get("BAT_STATUS", "").strip()
    initial_current: int | None = None
    raw_init_cur = kv.get("BAT_CURRENT", "").strip()
    if raw_init_cur and re.fullmatch(r"-?[0-9]+", raw_init_cur):
        initial_current = int(raw_init_cur)
    initial_capacity: int | None = None
    raw_init_cap = kv.get("BAT_CAPACITY", "").strip()
    if raw_init_cap and raw_init_cap.isdigit():
        initial_capacity = int(raw_init_cap)

    inverted_polarity = (
        initial_status.lower() == "charging"
        and initial_current is not None
        and initial_current < 0
    )
    if inverted_polarity:
        notes.append(
            f"MediaTek inverted current polarity detected (status={initial_status}, current_now={initial_current}); "
            "will set batt_status_workaround=false and discharge_polarity=+."
        )

    # Determine available candidates in priority order
    available_candidates: list[dict[str, str]] = []
    cand2_max = kv.get("CAND_2_MAX", "").strip()
    for idx_c, cand in enumerate(_ACC_SWITCH_CANDIDATES):
        if kv.get(f"CAND_{idx_c}_EXISTS") != "1":
            continue
        item = dict(cand)
        if item["max_path"]:
            if not (cand2_max and cand2_max.isdigit() and int(cand2_max) > 0):
                continue
            item["off_val"] = cand2_max
        available_candidates.append(item)

    if dry_run:
        planned_switch = available_candidates[0]["spec"] if available_candidates else ""
        preview = (
            update_acc_config_text(config_text, working_switch=planned_switch, inverted_polarity=inverted_polarity)
            if planned_switch
            else config_text
        )
        return {
            "ok": bool(available_candidates),
            "serial": clean_serial,
            "dry_run": True,
            "installed": True,
            "acc_version": acc_version,
            "schema": schema,
            "inverted_polarity": inverted_polarity,
            "initial_battery": {
                "status": initial_status,
                "current_now": initial_current,
                "capacity": initial_capacity,
            },
            "available_switches": [c["spec"] for c in available_candidates],
            "working_switch": planned_switch,
            "probed_switches": [],
            "config_path": DEFAULT_ACC_CONFIG_PATH,
            "config_preview": preview,
            "charging_paused_verified": False,
            "upgrade_hint": upgrade_hint,
            "notes": notes,
        }

    # 3. Safe non-destructive sysfs switch probe in priority order
    working_switch = ""
    probed_switches: list[dict[str, Any]] = []

    for cand in available_candidates:
        spec = cand["spec"]
        node_path = cand["path"]
        on_val = cand["on_val"]
        off_val = cand["off_val"]

        write_off_script = f"printf '%s\\n' {shlex.quote(off_val)} > {shlex.quote(node_path)}\n"
        try:
            r_off = adb_run_root(clean_serial, write_off_script, timeout=15.0, cmd_runner=cmd_runner)
            wrote_off = r_off.returncode == 0
        except (OSError, subprocess.SubprocessError) as exc:
            probed_switches.append(
                {"switch": spec, "ok": False, "usb_alive": False, "status_after": "", "detail": f"write failed: {exc}"}
            )
            continue

        if not wrote_off:
            probed_switches.append(
                {
                    "switch": spec,
                    "ok": False,
                    "usb_alive": True,
                    "status_after": initial_status,
                    "detail": (r_off.stderr or r_off.stdout or "write non-zero").strip()[:200],
                }
            )
            continue

        sleep_fn(3)
        usb_alive = _check_usb_connectivity(clean_serial, clean_usb_ip, cmd_runner=cmd_runner)
        status_after = ""
        if usb_alive:
            try:
                bat_after = _read_battery_sysfs(clean_serial, cmd_runner=cmd_runner, timeout=12.0)
                status_after = str(bat_after.get("status") or "")
            except (OSError, subprocess.SubprocessError):
                usb_alive = False

        status_paused = status_after.lower() in {"discharging", "not charging"}
        passed = bool(usb_alive and status_paused)
        probed_switches.append(
            {
                "switch": spec,
                "ok": passed,
                "usb_alive": usb_alive,
                "status_after": status_after,
                "detail": (
                    f"Charging paused ({status_after}) with USB link alive"
                    if passed
                    else (
                        "USB connectivity lost during switch probe"
                        if not usb_alive
                        else f"Battery status remained '{status_after or 'unknown'}' (expected Discharging/Not charging)"
                    )
                ),
            }
        )

        if passed:
            working_switch = spec
            break

        # Restore non-working candidate before trying the next one
        restore_script = f"printf '%s\\n' {shlex.quote(on_val)} > {shlex.quote(node_path)}\n"
        try:
            adb_run_root(clean_serial, restore_script, timeout=12.0, cmd_runner=cmd_runner)
        except (OSError, subprocess.SubprocessError):
            pass

    if not working_switch:
        return {
            "ok": False,
            "serial": clean_serial,
            "dry_run": False,
            "installed": True,
            "acc_version": acc_version,
            "schema": schema,
            "inverted_polarity": inverted_polarity,
            "initial_battery": {
                "status": initial_status,
                "current_now": initial_current,
                "capacity": initial_capacity,
            },
            "working_switch": "",
            "probed_switches": probed_switches,
            "config_path": DEFAULT_ACC_CONFIG_PATH,
            "charging_paused_verified": False,
            "upgrade_hint": upgrade_hint,
            "notes": notes,
            "error": "No non-destructive charging switch paused charging while keeping USB alive",
        }

    # 4. Persist all 4 settings directly into /data/adb/vr25/acc-data/config.txt
    new_config_text = update_acc_config_text(
        config_text,
        working_switch=working_switch,
        inverted_polarity=inverted_polarity,
    )
    install_res = adb_install_root_file(
        clean_serial,
        new_config_text,
        DEFAULT_ACC_CONFIG_PATH,
        mode="0644",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=30.0,
    )
    if not install_res["ok"]:
        return {
            "ok": False,
            "serial": clean_serial,
            "dry_run": False,
            "installed": True,
            "acc_version": acc_version,
            "schema": schema,
            "inverted_polarity": inverted_polarity,
            "working_switch": working_switch,
            "probed_switches": probed_switches,
            "config_path": DEFAULT_ACC_CONFIG_PATH,
            "charging_paused_verified": False,
            "upgrade_hint": upgrade_hint,
            "notes": notes,
            "error": install_res["detail"],
        }

    # 5. Wait 15s for accd auto-reload (NEVER call acc -D restart!) and verify pause when capacity > 60%
    sleep_fn(15)
    try:
        post_bat = _read_battery_sysfs(clean_serial, cmd_runner=cmd_runner, timeout=15.0)
    except (OSError, subprocess.SubprocessError) as exc:
        post_bat = {"ok": False, "status": "", "current_now": None, "capacity": None, "error": str(exc)}

    post_status = str(post_bat.get("status") or "")
    post_capacity = post_bat.get("capacity")
    if post_capacity is not None and post_capacity > 60:
        charging_paused_verified = bool(post_status) and post_status.lower() != "charging"
        if not charging_paused_verified:
            notes.append(
                f"Battery capacity is {post_capacity}% (> 60%) after 15s accd reload, "
                f"but status is still '{post_status or 'unknown'}'."
            )
    else:
        charging_paused_verified = bool(post_bat.get("ok"))
        if post_capacity is not None:
            notes.append(
                f"Battery capacity is {post_capacity}% (<= 60% pause ceiling); charging pause will engage above 60%."
            )

    return {
        "ok": charging_paused_verified,
        "serial": clean_serial,
        "dry_run": False,
        "installed": True,
        "acc_version": acc_version,
        "schema": schema,
        "inverted_polarity": inverted_polarity,
        "initial_battery": {
            "status": initial_status,
            "current_now": initial_current,
            "capacity": initial_capacity,
        },
        "working_switch": working_switch,
        "probed_switches": probed_switches,
        "config_path": DEFAULT_ACC_CONFIG_PATH,
        "applied_settings": {
            "capacity": "(5 50 55 60 false false)",
            "max_charging_voltage_mv": 3900,
            "max_charging_current_ma": 500,
            "charging_switch": f"({working_switch} --)",
            "batt_status_workaround": False if inverted_polarity else None,
            "discharge_polarity": "+" if inverted_polarity else None,
        },
        "post_reload_battery": {
            "status": post_status,
            "capacity": post_capacity,
            "current_now": post_bat.get("current_now"),
        },
        "charging_paused_verified": charging_paused_verified,
        "upgrade_hint": upgrade_hint,
        "notes": notes,
        "config_preview": new_config_text,
    }
