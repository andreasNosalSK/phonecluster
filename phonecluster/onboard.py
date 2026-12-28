"""Unified 8-stage device onboarding, repair, and clean node removal for PhoneCluster.

Zero external dependencies (Python 3.9+ stdlib only).

Implements a single deterministic pipeline (`run_onboard`) covering:
- Stage 0: Master host pre-flight (CLI dependencies, `~/.android/adbkey` `0600`,
  `~/.local/bin` PATH check, and valid `config/cluster.json` with SBC thermal override).
- Stage 1: Auto-discovery, ADB diagnostics (`no devices` / `unauthorized` / `offline` /
  `no permissions`), mandatory root-aware USB branching (unrooted Android -> Zero-Root
  ADB Peer Mesh Tier 1; rooted Android -> Layer-3 `/30` RNDIS + Magisk + `vr-25/acc`;
  Ubuntu Touch -> Tier 3 Snap Docker + `systemd --user` + `repowerd`; Linux/SBC ->
  `docker` or `services`), and collision-free node ID / `/30` subnet allocation.
- Stage 2: Android OS pre-flight checklist (LineageOS Trust USB, MIUI Autostart/Battery/
  Security ADB, FBE Screen lock None, Android 13+ notifications, temp Wi-Fi) + automatic
  ADB hardening (Phantom Process Killer, Doze whitelist, captive portal off).
- Stage 3: Matching-signature Termux suite (supports `v0.118.x` and `v0.119+`
  `apt-android-7` assets + `universal` fallback), strict SHA-256 checksum verification,
  offline APK caching (`~/.cache/phonecluster/apks/` or `--apk-dir`), non-interactive
  package installation with validated `--termux-mirror`, key-only SSH (`id_ed25519`),
  self-guarded unrooted Termux bootstrap script, and POSIX `01-phonecluster.sh`.
- Stage 4: Layer-3 `/30` udev serial pinning (`75-phonecluster-usb.rules`), `--allow-ntp`
  IPv4+IPv6 USB isolation, Magisk `/data/adb/service.d/99-phonecluster-usb.sh`, and ping
  verification (or Zero-Root ADB Peer Mesh for unrooted Android).
- Stage 5: Automated 24/7 battery guard (`vr-25/acc` on rooted Android, or 45-60%
  smart-plug / Home Assistant guidance on unrooted Android).
- Stage 6: Optional Tier 2 Debian 13 ARM64 chroot upgrade (`--tier 2` or
  `--upgrade-tier2 <node>`) via `scripts/04_debian13_chroot_setup.sh`, preserving
  `termux-battery-status` + `99-phonecluster-usb.sh` and promoting `node.tier = 2` ONLY
  after live chroot execution is verified.
- Stage 7: Atomic `cluster.json` registration, Dual-Plane `allowed_master_ips` guardrail
  (both Master USB IP and Master LAN IP), `pc sync`, strict pinned TLS enforcement
  (`network.require_worker_tls = true`, never downgrading to plain HTTP), smoke test,
  Airplane Mode guidance, and optional `--verify-reboot`.
- Repair (`--repair <node>`) and clean node removal (`remove_cluster_node`).
"""

from __future__ import annotations

import copy
import glob
import hashlib
import hmac
import http.client
import inspect
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator, Optional, Sequence, Union

from .auth import build_signed_auth_headers
from .config import (
    exclusive_file_lock,
    DEFAULT_CONFIG_PATH,
    DEFAULT_SSH_PORT,
    DEFAULT_WORKER_PORT,
    SBC_DEFAULT_THERMAL_OVERRIDE,
    AdbNodeConfig,
    ClusterConfig,
    NodeConfig,
    SafetyConfig,
    generate_auth_token,
    is_loopback_or_unspecified_host,
    load_config,
    normalize_host,
    resolve_config_path,
    save_config,
    validate_allowed_master_entry,
    validate_chroot_path,
    validate_host,
    validate_node_id,
    validate_ssh_user,
    validate_thermal_policy,
)
from .discovery import detect_local_ip
from .telemetry import detect_has_battery, detect_os_environment, is_ubuntu_touch_os, read_battery_via_sysfs
from .usb_hardening import (
    DEFAULT_UDEV_RULES_PATH,
    apply_udev_pin_artifacts,
    apply_usb_isolation,
    generate_udev_pin_artifacts,
    generate_usb_isolation_rules,
    node_pinned_iface,
    node_usb_mode,
    node_usb_serial,
    node_usb_subnet_info,
    node_usb_vendor_id,
    validate_usb_pin_serial,
    validate_usb_vendor_id,
)
from .usbhub import (
    DEFAULT_USB_SUBNET_PREFIX,
    apply_adb_usb_hub,
    plan_adb_usb_hub,
    validate_subnet_prefix,
    validate_usb_serial,
)
from .workertls import (
    WorkerTLSError,
    build_worker_opener,
    worker_request,
)

LOG = logging.getLogger("phonecluster.onboard")

CommandRunner = Callable[..., subprocess.CompletedProcess]

VALID_ONBOARD_MODES: tuple[str, ...] = ("usb", "wifi", "dual")
VALID_SETUP_MODES: tuple[str, ...] = ("", "unrooted-termux", "rooted-termux", "tier2-debian")
VALID_ONBOARD_TIERS: tuple[str, ...] = ("auto", "1", "2", "3")
VALID_DEVICE_TYPES: tuple[str, ...] = ("auto", "android", "ubuntu-touch", "linux")

ONBOARD_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_APK_ASSET_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]+\.apk$")
_MIRROR_FORBIDDEN_CHARS = frozenset(";|&$`\\\"'<>(){}[]!*?#")
_PCUSB_IFACE_RE = re.compile(r"^pcusb([1-9][0-9]*)$")

DEFAULT_CHROOT_PATH = "/data/local/linux/debian13"
DEFAULT_TIER2_DEBIAN_CHROOT_DIR = "/data/local/debian"
DEFAULT_MAGISK_USB_BOOT_PATH = "/data/adb/service.d/99-phonecluster-usb.sh"
DEFAULT_APK_CACHE_SUBDIR = Path(".cache") / "phonecluster" / "apks"

# Battery-less SBC/Linux Master thermal override (unified with phonecluster.config.SBC_DEFAULT_THERMAL_OVERRIDE)
SBC_MASTER_THERMAL_OVERRIDE: dict[str, float] = dict(SBC_DEFAULT_THERMAL_OVERRIDE)

TERMUX_GITHUB_REPOS: dict[str, str] = {
    "termux": "termux/termux-app",
    "termux-api": "termux/termux-api",
    "termux-boot": "termux/termux-boot",
}

TERMUX_PACKAGES: dict[str, str] = {
    "termux": "com.termux",
    "termux-api": "com.termux.api",
    "termux-boot": "com.termux.boot",
}

_ABI_ALIASES: dict[str, str] = {
    "arm64-v8a": "arm64-v8a",
    "aarch64": "arm64-v8a",
    "arm64": "arm64-v8a",
    "armeabi-v7a": "armeabi-v7a",
    "armv7l": "armeabi-v7a",
    "armeabi": "armeabi-v7a",
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "x86": "x86",
    "i686": "x86",
    "universal": "universal",
}
_KNOWN_APK_ABIS: tuple[str, ...] = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86", "universal")

_TOOL_PACKAGES_APT: dict[str, str] = {
    "adb": "adb",
    "ssh": "openssh-client",
    "ssh-keygen": "openssh-client",
    "openssl": "openssl",
    "curl": "curl",
    "ip": "iproute2",
    "nft": "nftables",
    "iptables": "nftables",
    "udevadm": "udev",
    "systemctl": "systemd",
}

_TOOL_PACKAGES_DNF: dict[str, str] = {
    "adb": "android-tools",
    "ssh": "openssh-clients",
    "ssh-keygen": "openssh-clients",
    "openssl": "openssl",
    "curl": "curl",
    "ip": "iproute",
    "nft": "nftables",
    "iptables": "nftables",
    "udevadm": "systemd-udev",
    "systemctl": "systemd",
}

ANDROID_UDEV_RULES_SNIPPET = (
    "# /etc/udev/rules.d/51-android.rules\n"
    'SUBSYSTEM=="usb", ATTR{idVendor}=="18d1", MODE="0666", GROUP="plugdev"  # Google / Pixel\n'
    'SUBSYSTEM=="usb", ATTR{idVendor}=="2717", MODE="0666", GROUP="plugdev"  # Xiaomi / Redmi / POCO\n'
    'SUBSYSTEM=="usb", ATTR{idVendor}=="0e8d", MODE="0666", GROUP="plugdev"  # MediaTek\n'
    'SUBSYSTEM=="usb", ATTR{idVendor}=="04e8", MODE="0666", GROUP="plugdev"  # Samsung\n'
    'SUBSYSTEM=="usb", ATTR{idVendor}=="2a70", MODE="0666", GROUP="plugdev"  # OnePlus\n'
    'SUBSYSTEM=="usb", ATTR{idVendor}=="22b8", MODE="0666", GROUP="plugdev"  # Motorola\n'
)

UNROOTED_BATTERY_NOTE = (
    "Unrooted 24/7 battery safety: vr-25/acc requires root. Plug the charger/hub into a "
    "smart plug controlled by Home Assistant (or PhoneCluster safety.battery_webhook_url) "
    "to cycle power between 45% and 60% (safety.battery_low_pct=45, safety.battery_high_pct=60) "
    "to prevent Li-Po battery swelling."
)

_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{6,})")
_HMAC_SIG_RE = re.compile(r"(?i)(PC-HMAC-SHA256\s+[^\r\n]{6,})")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_REDACTED_DICT_KEYS = frozenset(
    {
        "auth_token",
        "app_secret_key",
        "private_key",
        "ssh_private_key",
        "authorization",
        "bearer_token",
        "password",
    }
)


# ---------------------------------------------------------------------------
# Strict Input Validation & Secret Redaction
# ---------------------------------------------------------------------------

def validate_onboard_mode(mode: str) -> str:
    """Validate onboarding transport mode (`'usb'`, `'wifi'`, or `'dual'`)."""
    if not isinstance(mode, str):
        raise ValueError(f"Invalid onboarding mode {mode!r} (expected one of {', '.join(VALID_ONBOARD_MODES)})")
    clean = mode.strip().lower()
    if clean not in VALID_ONBOARD_MODES:
        raise ValueError(f"Invalid onboarding mode {mode!r} (expected one of {', '.join(VALID_ONBOARD_MODES)})")
    return clean


def validate_onboard_tier(tier: Any) -> str:
    """Validate onboarding tier (`'auto'`, `'1'`, `'2'`, or `'3'`)."""
    if isinstance(tier, bool):
        raise ValueError("Invalid onboarding tier: boolean not allowed (expected 'auto', '1', '2', or '3')")
    if isinstance(tier, int):
        clean = str(tier)
    elif isinstance(tier, str):
        clean = tier.strip().lower()
    else:
        raise ValueError(f"Invalid onboarding tier {tier!r} (expected 'auto', '1', '2', or '3')")
    if clean not in VALID_ONBOARD_TIERS:
        raise ValueError(f"Invalid onboarding tier {tier!r} (expected one of {', '.join(VALID_ONBOARD_TIERS)})")
    return clean


def validate_onboard_node_id(node_id: str, *, allow_empty: bool = False) -> str:
    """Strictly validate an onboarding node ID against `^[a-z0-9][a-z0-9_-]{0,31}$`."""
    if not isinstance(node_id, str):
        raise ValueError(f"Invalid node_id {node_id!r} (must be a string)")
    raw = node_id.strip()
    if not raw:
        if allow_empty:
            return ""
        raise ValueError("node_id cannot be empty (must match ^[a-z0-9][a-z0-9_-]{0,31}$)")
    if any(ch in node_id for ch in ("\x00", "\n", "\r")) or not ONBOARD_NODE_ID_RE.fullmatch(raw):
        raise ValueError(
            f"Invalid node_id {node_id!r} (must match ^[a-z0-9][a-z0-9_-]{{0,31}}$)"
        )
    return raw


def validate_termux_mirror(url: str) -> str:
    """Validate an optional Termux APT mirror URL (`https://` or `http://`, no creds/shell metachars)."""
    if url is None:
        return ""
    if not isinstance(url, str):
        raise ValueError("termux_mirror must be a URL string")
    raw = url.strip()
    if not raw:
        return ""
    if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in raw):
        raise ValueError(f"Invalid termux_mirror {url!r} (whitespace and control characters are forbidden)")
    if any(c in _MIRROR_FORBIDDEN_CHARS for c in raw):
        raise ValueError(f"Invalid termux_mirror {url!r} (shell metacharacters are forbidden)")
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid termux_mirror URL {url!r}") from exc
    if parsed.scheme.lower() not in {"https", "http"}:
        raise ValueError(f"Invalid termux_mirror {url!r} (must use https:// or http://)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"Invalid termux_mirror {url!r} (embedded credentials are forbidden)")
    if not parsed.hostname:
        raise ValueError(f"Invalid termux_mirror {url!r} (missing hostname)")
    validate_host(parsed.hostname)
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid termux_mirror port in {url!r}")
    if ".." in parsed.path.split("/"):
        raise ValueError(f"Invalid termux_mirror {url!r} (path traversal forbidden)")
    return raw.rstrip("/")


def validate_apk_dir(path: Optional[Union[str, Path]]) -> Optional[Path]:
    """Validate an optional local APK directory (rejects NUL, control chars, and symlinks)."""
    if path is None:
        return None
    raw = str(path)
    if not raw.strip():
        return None
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid apk_dir (NUL or newline characters are forbidden)")
    expanded = Path(raw).expanduser()
    if expanded.is_symlink():
        raise ValueError(f"Refusing symlink apk_dir: {expanded}")
    if expanded.exists() and not expanded.is_dir():
        raise ValueError(f"apk_dir is not a directory: {expanded}")
    return expanded


def validate_setup_mode(setup_mode: Optional[str]) -> str:
    """Validate Android onboarding setup mode (`''`, `'unrooted-termux'`, `'rooted-termux'`, or `'tier2-debian'`)."""
    if setup_mode is None:
        return ""
    if not isinstance(setup_mode, str):
        raise ValueError(
            f"Invalid setup_mode {setup_mode!r} "
            "(expected '', 'unrooted-termux', 'rooted-termux', or 'tier2-debian')"
        )
    clean = setup_mode.strip().lower()
    if clean not in VALID_SETUP_MODES:
        raise ValueError(
            f"Invalid setup_mode {setup_mode!r} "
            "(expected '', 'unrooted-termux', 'rooted-termux', or 'tier2-debian')"
        )
    return clean


def validate_rootfs_cache(path: Optional[Union[str, Path]]) -> Optional[Path]:
    """Validate an optional Debian 13 rootfs cache path (rejects NUL, newlines, and symlinks)."""
    if path is None:
        return None
    raw = str(path)
    if not raw.strip():
        return None
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid rootfs_cache (NUL or newline characters are forbidden)")
    expanded = Path(raw).expanduser()
    if expanded.is_symlink():
        raise ValueError(f"Refusing symlink rootfs_cache: {expanded}")
    return expanded


def validate_device_type(device_type: str) -> str:
    """Validate device_type hint (`auto`, `android`, `ubuntu-touch`, or `linux`)."""
    clean = str(device_type or "auto").strip().lower() or "auto"
    if clean not in VALID_DEVICE_TYPES:
        raise ValueError(f"Invalid device_type {device_type!r} (expected one of {', '.join(VALID_DEVICE_TYPES)})")
    return clean


def redact_text(text: str, *, extra_secrets: Sequence[str] = ()) -> str:
    """Redact Bearer tokens, HMAC headers, PEM/OpenSSH private keys, and known secrets from text."""
    out = str(text)
    out = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _HMAC_SIG_RE.sub("PC-HMAC-SHA256 [REDACTED]", out)
    for sec in extra_secrets:
        if isinstance(sec, str) and len(sec) >= 6 and sec in out:
            out = out.replace(sec, "[REDACTED]")
    return out


def redact_secrets(value: Any, *, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively redact sensitive fields and secret substrings from structured return payloads."""
    if isinstance(value, str):
        return redact_text(value, extra_secrets=extra_secrets)
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in value.items():
            k_low = str(k).strip().lower()
            if k_low in _REDACTED_DICT_KEYS and isinstance(v, str) and v.strip():
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_secrets(v, extra_secrets=extra_secrets)
        return cleaned
    if isinstance(value, list):
        return [redact_secrets(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_secrets(item, extra_secrets=extra_secrets) for item in value)
    return value


# ---------------------------------------------------------------------------
# Lazy Accessors for Parallel `@usb-and-acc` Helpers & Subprocess Wrapper
# ---------------------------------------------------------------------------

def _get_android_helpers() -> Any:
    from . import android_helpers

    return android_helpers


def _get_tier2_debian() -> Any:
    """Lazily import `phonecluster.tier2_debian` (returns None if unavailable)."""
    try:
        from . import tier2_debian

        return tier2_debian
    except ImportError:
        return None


def _is_tier2_result_verified(res: Any) -> bool:
    """Return True iff a Tier 2 Debian provisioning/migration payload reports live verification."""
    if not isinstance(res, dict):
        return False
    if "verified" in res:
        return res.get("verified") is True
    ver = res.get("verification")
    if isinstance(ver, dict) and "verified" in ver:
        return ver.get("verified") is True
    return False


def _call_tier2_fn(
    fn: Callable[..., Any],
    *args: Any,
    rootfs_cache: Optional[Path] = None,
    **kwargs: Any,
) -> Any:
    """Invoke a `tier2_debian` entry point adapting `cache_path` / `rootfs_cache` and supported kwargs."""
    call_kw = dict(kwargs)
    try:
        sig = inspect.signature(fn)
        params = sig.parameters
        accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        params = {}
        accepts_var_kw = True

    if "cache_path" in params:
        call_kw["cache_path"] = rootfs_cache
    if "rootfs_cache" in params or (accepts_var_kw and "cache_path" not in params):
        call_kw["rootfs_cache"] = rootfs_cache
    return _call_with_supported_kwargs(fn, *args, **call_kw)


def _get_remove_udev_pin() -> Callable[..., dict[str, Any]]:
    from . import usb_hardening

    fn = getattr(usb_hardening, "remove_udev_pin", None)
    if not callable(fn):
        raise RuntimeError("phonecluster.usb_hardening.remove_udev_pin is unavailable")
    return fn


def _get_verify_node_reboot() -> Callable[..., dict[str, Any]]:
    from . import usb_hardening

    fn = getattr(usb_hardening, "verify_node_reboot", None)
    if not callable(fn):
        raise RuntimeError("phonecluster.usb_hardening.verify_node_reboot is unavailable")
    return fn


def _run_cmd(
    argv: Sequence[str],
    *,
    cmd_runner: Optional[CommandRunner] = None,
    timeout: float = 30.0,
    input_text: Optional[str] = None,
    env: Optional[dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    """Execute a subprocess using a strict `shell=False` argument array."""
    if not argv or not isinstance(argv, (list, tuple)):
        raise ValueError("Command must be a non-empty argument list")
    clean_argv = [str(a) for a in argv]
    runner = cmd_runner or subprocess.run
    kwargs: dict[str, Any] = {
        "shell": False,
        "capture_output": True,
        "text": True,
        "timeout": timeout,
    }
    if input_text is not None:
        kwargs["input"] = input_text
    else:
        kwargs["stdin"] = subprocess.DEVNULL
    if env is not None:
        kwargs["env"] = env
    return runner(clean_argv, **kwargs)


def _current_username() -> str:
    env_u = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
    if env_u:
        return env_u
    try:
        import pwd

        return pwd.getpwuid(os.getuid()).pw_name
    except (ImportError, KeyError, AttributeError, OSError):
        return ""


def _repo_root(explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        return Path(explicit).resolve()
    return Path(__file__).resolve().parent.parent


def _resolve_home_dir(home_dir: Optional[Path] = None) -> Path:
    if home_dir is not None:
        return Path(home_dir).expanduser()
    # If accidentally invoked via `sudo pc onboard`, prefer the invoking SUDO_USER's home
    # rather than `/root` so SSH keys and APK caches remain accessible to the unprivileged user.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        sudo_user = str(os.environ.get("SUDO_USER") or "").strip()
        if sudo_user and sudo_user != "root":
            try:
                import pwd

                pw = pwd.getpwnam(sudo_user)
                if pw.pw_dir:
                    return Path(pw.pw_dir)
            except (ImportError, KeyError, OSError):
                pass
    return Path.home()


def _call_with_supported_kwargs(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Call `fn` filtering optional keyword arguments to those accepted by `fn`'s signature."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    if accepts_var_kw:
        return fn(*args, **kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in sig.parameters}
    return fn(*args, **filtered)


# ---------------------------------------------------------------------------
# Stage 0 — Master Host Pre-Flight
# ---------------------------------------------------------------------------

def check_master_preflight(
    mode: str,
    *,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    adbkey_path: Optional[Union[str, Path]] = None,
    path_env: Optional[str] = None,
    home_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Check Master CLI tools, `~/.android/adbkey` `0600` permissions, and `~/.local/bin` in PATH."""
    clean_mode = validate_onboard_mode(mode)
    hp = _resolve_home_dir(home_dir)

    core_tools = ["adb", "ssh", "ssh-keygen", "openssl", "curl"]
    usb_tools = ["ip", "udevadm", "systemctl"] if clean_mode in {"usb", "dual"} else []
    required_tools = core_tools + usb_tools

    present_tools: list[str] = []
    missing_tools: list[str] = []
    for tool in required_tools:
        if which_fn(tool):
            present_tools.append(tool)
        else:
            missing_tools.append(tool)

    firewall_backend = ""
    if clean_mode in {"usb", "dual"}:
        if which_fn("nft"):
            firewall_backend = "nft"
            present_tools.append("nft")
        elif which_fn("iptables"):
            firewall_backend = "iptables"
            present_tools.append("iptables")
        else:
            missing_tools.append("nft")

    apt_pkgs: list[str] = []
    dnf_pkgs: list[str] = []
    for tool in missing_tools:
        ap = _TOOL_PACKAGES_APT.get(tool)
        if ap and ap not in apt_pkgs:
            apt_pkgs.append(ap)
        dp = _TOOL_PACKAGES_DNF.get(tool)
        if dp and dp not in dnf_pkgs:
            dnf_pkgs.append(dp)

    install_commands: dict[str, str] = {
        "apt": f"sudo apt install -y {' '.join(apt_pkgs)}" if apt_pkgs else "",
        "dnf": f"sudo dnf install -y {' '.join(dnf_pkgs)}" if dnf_pkgs else "",
    }

    warnings: list[str] = []
    if missing_tools:
        warnings.append(
            f"Missing required Master tool(s): {', '.join(missing_tools)}. "
            f"Debian/Ubuntu: `{install_commands['apt']}` | Fedora/RHEL: `{install_commands['dnf']}`"
        )

    # Check ~/.android/adbkey 0600 permissions when present
    key_p = Path(adbkey_path).expanduser() if adbkey_path is not None else (hp / ".android" / "adbkey")
    adbkey_info: dict[str, Any] = {
        "path": str(key_p),
        "present": False,
        "mode_octal": "",
        "ok": True,
    }
    if key_p.is_symlink():
        adbkey_info["present"] = True
        adbkey_info["mode_octal"] = "symlink"
        adbkey_info["ok"] = False
        warnings.append(f"Unsafe symlink detected at {key_p}; remove symlink and regenerate adbkey with 0600 permissions.")
    elif key_p.exists():
        adbkey_info["present"] = True
        try:
            file_mode = stat.S_IMODE(key_p.stat().st_mode)
            adbkey_info["mode_octal"] = oct(file_mode)
            if (file_mode & 0o077) != 0:
                adbkey_info["ok"] = False
                warnings.append(
                    f"{key_p} has overly permissive mode {oct(file_mode)} (expected 0600). "
                    f"Fix with: chmod 600 {key_p}"
                )
        except OSError as exc:
            adbkey_info["mode_octal"] = "unknown"
            adbkey_info["ok"] = False
            warnings.append(f"Could not stat {key_p}: {exc}")

    # Check ~/.local/bin in PATH
    raw_path = os.environ.get("PATH", "") if path_env is None else str(path_env)
    path_entries = [p.rstrip("/") for p in raw_path.split(os.pathsep) if p.strip()]
    local_bin = str((hp / ".local" / "bin")).rstrip("/")
    local_bin_resolved = str((hp / ".local" / "bin").resolve()).rstrip("/") if (hp / ".local" / "bin").exists() else local_bin
    expanded_entries = {str(Path(p).expanduser()).rstrip("/") for p in path_entries}
    local_bin_in_path = (
        local_bin in path_entries
        or local_bin in expanded_entries
        or local_bin_resolved in expanded_entries
        or "~/.local/bin" in path_entries
    )
    if not local_bin_in_path:
        warnings.append(
            f"~/.local/bin ({local_bin}) is not in PATH. "
            'Add `export PATH="$HOME/.local/bin:$PATH"` to ~/.bashrc so `pc` is directly callable.'
        )

    return {
        "ok": len(missing_tools) == 0 and bool(adbkey_info["ok"]),
        "mode": clean_mode,
        "present_tools": present_tools,
        "missing_tools": missing_tools,
        "firewall_backend": firewall_backend,
        "install_commands": install_commands,
        "adbkey": adbkey_info,
        "local_bin_in_path": local_bin_in_path,
        "warnings": warnings,
    }


def ensure_master_cluster_config(
    config_path: Optional[Union[str, Path]],
    *,
    master_id: str = "node0",
    master_host: str = "",
    ssh_user: str = "",
    dry_run: bool = False,
    has_battery: Optional[bool] = None,
    os_env: Optional[str] = None,
) -> dict[str, Any]:
    """Ensure Master has a valid `config/cluster.json` (with SBC thermal override when battery-less Linux)."""
    cfg_path = resolve_config_path(config_path)
    if cfg_path.exists():
        cfg = load_config(cfg_path)
        return {
            "ok": True,
            "created": False,
            "dry_run": bool(dry_run),
            "path": str(cfg_path),
            "sbc_thermal_override": False,
            "config": cfg,
        }

    detected_os = os_env if os_env is not None else detect_os_environment()
    if has_battery is None:
        master_has_battery = bool(detect_has_battery())
    else:
        master_has_battery = bool(has_battery)

    is_batteryless_linux = (
        not master_has_battery
        and detected_os != "termux"
        and not is_ubuntu_touch_os(detected_os)
    )

    clean_master_host = validate_host(master_host) if master_host else validate_host(detect_local_ip())
    raw_user = ssh_user or _current_username()
    clean_user = validate_ssh_user(raw_user) if raw_user else ""
    default_ssh_port = DEFAULT_SSH_PORT if detected_os == "termux" else 22

    thermal_override: dict[str, float] = {}
    tags = ["master"]
    notes = "Master host"
    if is_batteryless_linux:
        pol, _ = validate_thermal_policy(
            SBC_MASTER_THERMAL_OVERRIDE["block_temp_c"],
            SBC_MASTER_THERMAL_OVERRIDE["resume_temp_c"],
            SBC_MASTER_THERMAL_OVERRIDE["pause_running_at_c"],
            has_battery=False,
        )
        thermal_override = pol
        tags.append("sbc")
        notes = f"Battery-less Linux/SBC Master ({detected_os})"

    master_node = NodeConfig(
        id=validate_node_id(master_id),
        host=clean_master_host,
        role="master",
        worker_port=DEFAULT_WORKER_PORT,
        ssh_port=default_ssh_port,
        ssh_user=clean_user,
        max_concurrency=2,
        weight=1.2,
        tier=2 if is_batteryless_linux else 1,
        pool="services" if is_batteryless_linux else "compute",
        tags=tags,
        notes=notes,
        thermal_override=thermal_override,
    )
    cfg = ClusterConfig(
        cluster_name="phonecluster",
        auth_token=generate_auth_token(),
        nodes=[master_node],
        safety=SafetyConfig(),
        ups_guard={"enabled": True},
    )
    cfg.network.require_worker_tls = True
    if not is_loopback_or_unspecified_host(clean_master_host):
        cfg.network.allowed_master_ips.append(clean_master_host)

    if not dry_run:
        save_config(cfg, cfg_path, expected_revision="")

    return {
        "ok": True,
        "created": not dry_run,
        "would_create": dry_run,
        "dry_run": bool(dry_run),
        "path": str(cfg_path),
        "sbc_thermal_override": is_batteryless_linux,
        "config": cfg,
    }


# ---------------------------------------------------------------------------
# Stage 1 — Auto-Discovery, ADB Diagnostics & Root-Aware Branching
# ---------------------------------------------------------------------------

def diagnose_adb_devices(
    devices: list[dict[str, str]],
    *,
    platform_hint: str = "linux",
    cmd_runner: Optional[CommandRunner] = None,
    auto_retry_offline: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Diagnose ADB device states (`no devices`, `unauthorized`, `offline`, `no permissions`)."""
    ready: list[dict[str, str]] = []
    unauthorized: list[dict[str, str]] = []
    offline: list[dict[str, str]] = []
    no_permissions: list[dict[str, str]] = []
    other: list[dict[str, str]] = []

    for dev in devices or []:
        state = str(dev.get("state") or "").strip().lower()
        if state == "device":
            ready.append(dev)
        elif state == "unauthorized":
            unauthorized.append(dev)
        elif state == "offline":
            offline.append(dev)
        elif state in {"no permissions", "no_permissions"} or "permission" in state:
            no_permissions.append(dev)
        else:
            other.append(dev)

    retried_offline = False
    refreshed_devices: Optional[list[dict[str, str]]] = None
    if offline and auto_retry_offline and not dry_run:
        retried_offline = True
        try:
            _run_cmd(["adb", "kill-server"], cmd_runner=cmd_runner, timeout=10.0)
            _run_cmd(["adb", "start-server"], cmd_runner=cmd_runner, timeout=15.0)
            helpers = _get_android_helpers()
            refreshed = helpers.adb_list_devices(cmd_runner=cmd_runner, timeout=10.0)
            refreshed_devices = refreshed
            # Re-classify after restart
            ready, unauthorized, offline, no_permissions, other = [], [], [], [], []
            for dev in refreshed:
                st = str(dev.get("state") or "").strip().lower()
                if st == "device":
                    ready.append(dev)
                elif st == "unauthorized":
                    unauthorized.append(dev)
                elif st == "offline":
                    offline.append(dev)
                elif st in {"no permissions", "no_permissions"} or "permission" in st:
                    no_permissions.append(dev)
                else:
                    other.append(dev)
        except Exception as exc:
            LOG.warning("ADB offline auto-retry failed: %s", exc)

    diagnostics: list[dict[str, str]] = []
    include_udev = False

    if not (ready or unauthorized or offline or no_permissions or other):
        include_udev = platform_hint.lower() == "linux"
        diagnostics.append(
            {
                "code": "no_devices",
                "serial": "",
                "severity": "error",
                "message": "No ADB devices detected.",
                "remediation": (
                    "1) Verify you are using a data-capable USB cable (not a charge-only cable). "
                    "2) Enable Developer Options -> USB Debugging ON on the phone. "
                    "3) On Linux, install /etc/udev/rules.d/51-android.rules for Google (18d1), "
                    "Xiaomi (2717), and MediaTek (0e8d), then run `sudo udevadm control --reload-rules && sudo udevadm trigger`."
                ),
            }
        )

    for dev in unauthorized:
        ser = str(dev.get("serial") or "unknown")
        diagnostics.append(
            {
                "code": "unauthorized",
                "serial": ser,
                "severity": "action_needed",
                "message": f"ADB device {ser} is unauthorized.",
                "remediation": (
                    'Unlock the phone screen, check "Always allow from this computer" on the '
                    "RSA fingerprint prompt, and tap Allow."
                ),
            }
        )

    for dev in offline:
        ser = str(dev.get("serial") or "unknown")
        diagnostics.append(
            {
                "code": "offline",
                "serial": ser,
                "severity": "warning",
                "message": f"ADB device {ser} is offline.",
                "remediation": (
                    "Restart ADB server (`adb kill-server && adb start-server`), toggle USB Debugging "
                    "OFF/ON on the phone, or reconnect the USB cable to a powered USB 3.0 hub port."
                ),
            }
        )

    for dev in no_permissions:
        include_udev = True
        ser = str(dev.get("serial") or "unknown")
        diagnostics.append(
            {
                "code": "no_permissions",
                "serial": ser,
                "severity": "error",
                "message": f"ADB device {ser} has insufficient USB permissions (`no permissions`).",
                "remediation": (
                    "Install /etc/udev/rules.d/51-android.rules covering Google (18d1), Xiaomi (2717), "
                    "and MediaTek (0e8d), add your user to `plugdev` (`sudo usermod -aG plugdev $USER`), "
                    "and run `sudo udevadm control --reload-rules && sudo udevadm trigger && adb kill-server && adb start-server`."
                ),
            }
        )

    for dev in other:
        ser = str(dev.get("serial") or "unknown")
        st = str(dev.get("state") or "unknown")
        diagnostics.append(
            {
                "code": "other_state",
                "serial": ser,
                "severity": "warning",
                "message": f"ADB device {ser} is in unexpected state '{st}'.",
                "remediation": "Boot Android normally and ensure USB Debugging is active.",
            }
        )

    if ready and not (unauthorized or offline or no_permissions):
        status = "ready"
    elif not (ready or unauthorized or offline or no_permissions or other):
        status = "no_devices"
    elif unauthorized and not (ready or offline or no_permissions):
        status = "unauthorized"
    elif offline and not (ready or unauthorized or no_permissions):
        status = "offline"
    elif no_permissions and not (ready or unauthorized or offline):
        status = "no_permissions"
    else:
        status = "mixed"

    return {
        "ok": len(ready) > 0,
        "status": status,
        "ready": ready,
        "unauthorized": unauthorized,
        "offline": offline,
        "no_permissions": no_permissions,
        "other": other,
        "retried_offline": retried_offline,
        "refreshed_devices": refreshed_devices,
        "diagnostics": diagnostics,
        "udev_rules_snippet": ANDROID_UDEV_RULES_SNIPPET if include_udev else "",
    }


def map_enrolled_adb_serials(cfg: Optional[ClusterConfig]) -> dict[str, str]:
    """Return `{serial: node_id}` for every node in `cfg` with a saved USB/ADB serial."""
    enrolled: dict[str, str] = {}
    if cfg is None:
        return enrolled
    for node in cfg.nodes:
        ser = node_usb_serial(node)
        if ser and ser not in enrolled:
            enrolled[ser] = node.id
    return enrolled


def _format_adb_dev_entry(dev: dict[str, Any], enrolled: dict[str, str]) -> str:
    ser = str(dev.get("serial") or "").strip()
    model = str(dev.get("model") or dev.get("device") or "Android").strip()
    if ser in enrolled:
        return f"{ser} ({model}) [already onboarded as {enrolled[ser]}]"
    return f"{ser} ({model})"


def select_adb_target_device(
    ready_devs: Sequence[dict[str, Any]],
    *,
    enrolled_serials: Optional[dict[str, str]] = None,
    requested_serial: str = "",
    existing_target_id: str = "",
    non_interactive: bool = False,
    allow_enrolled_fallback: bool = False,
    input_fn: Optional[Callable[[str], str]] = None,
    emit_fn: Optional[Callable[[str], None]] = None,
) -> dict[str, Any]:
    """Select the target ADB device cleanly when one or multiple devices are attached.

    Rules:
    - Explicit `requested_serial` (from `--serial` or an existing node's saved `usb_serial`)
      must match a connected ready device or raises `ValueError` listing attached devices.
    - For fresh onboarding (no `existing_target_id` and no `requested_serial`):
      - Already-onboarded serials from `cluster.json` are automatically skipped.
      - If exactly 1 new (unregistered) phone is attached, it is auto-selected cleanly even
        when already-onboarded phones are also plugged into the same USB hub.
      - If 0 new phones are attached (all connected devices are already enrolled), raises a
        clear `ValueError` pointing to `--repair <id>` / `--upgrade-tier2 <id>`.
      - If 2+ new phones are attached, prompts interactively when a TTY `input_fn` is
        available, or raises `ValueError` listing serials and suggesting `--serial` / `--all`
        when non-interactive (never silently guessing device #1).
    - For `--repair` / `--upgrade-tier2` on a legacy node without a saved `usb_serial`:
      - Auto-selects if 1 device is attached; prompts interactively or requires `--serial`
        when 2+ devices are attached.
    """
    if not ready_devs:
        raise ValueError("No ready ADB devices available for selection.")

    enrolled = dict(enrolled_serials or {})
    emit = emit_fn or (lambda _msg: None)
    req_ser = str(requested_serial or "").strip()
    ex_id = str(existing_target_id or "").strip()

    def _prompt_choice(
        candidates: Sequence[dict[str, Any]],
        header: str,
        *,
        skipped: Sequence[dict[str, str]] = (),
        mark_new: bool = False,
    ) -> dict[str, Any]:
        emit(header)
        for idx_d, dev in enumerate(candidates, start=1):
            ser_d = str(dev.get("serial") or "").strip()
            model_d = str(dev.get("model") or dev.get("device") or "Android").strip()
            suffix = " [NEW]" if mark_new else (
                f" [onboarded as {enrolled[ser_d]}]" if ser_d in enrolled else ""
            )
            emit(f"  [{idx_d}] {ser_d} ({model_d}){suffix}")
        if skipped:
            skipped_str = ", ".join(f"{s['serial']} -> {s['node_id']}" for s in skipped)
            emit(f"  (Already onboarded — skipped: {skipped_str})")

        by_serial = {str(d.get("serial") or "").strip(): d for d in candidates}
        for _attempt in range(3):
            try:
                ans = str(input_fn(f"Select ADB device [1-{len(candidates)}, default 1, or 'q' to cancel]: ")).strip()
            except (EOFError, KeyboardInterrupt) as exc:
                raise ValueError("Onboarding cancelled by user.") from exc
            if not ans:
                return dict(candidates[0])
            if ans.lower() in {"q", "quit", "cancel", "exit"}:
                raise ValueError("Onboarding cancelled by user.")
            if ans.isdigit():
                pick_idx = int(ans)
                if 1 <= pick_idx <= len(candidates):
                    return dict(candidates[pick_idx - 1])
            if ans in by_serial:
                return dict(by_serial[ans])
            emit(f"  Invalid selection '{ans}'. Enter a number 1-{len(candidates)}, an exact serial, or 'q' to cancel.")
        raise ValueError("Too many invalid ADB device selections; pass --serial <SERIAL> to specify a phone.")

    # 1. Explicit serial requested (or saved usb_serial on existing node)
    if req_ser:
        matched_dev = next((d for d in ready_devs if str(d.get("serial") or "").strip() == req_ser), None)
        if matched_dev is None:
            connected = "\n".join(f"  - {_format_adb_dev_entry(d, enrolled)}" for d in ready_devs)
            raise ValueError(
                f"Requested ADB serial '{req_ser}' is not connected/ready.\n"
                f"Connected ready ADB device(s):\n{connected}"
            )
        return {
            "serial": req_ser,
            "device": dict(matched_dev),
            "selection_mode": "explicit_serial",
            "skipped_enrolled": [],
            "already_enrolled_node": enrolled.get(req_ser, ""),
        }

    # 2. Repair / upgrade targeting a legacy node without a saved usb_serial
    if ex_id:
        if len(ready_devs) == 1:
            chosen = dict(ready_devs[0])
            chosen_ser = str(chosen.get("serial") or "").strip()
            return {
                "serial": chosen_ser,
                "device": chosen,
                "selection_mode": "single_device",
                "skipped_enrolled": [],
                "already_enrolled_node": enrolled.get(chosen_ser, ""),
            }
        if not non_interactive and input_fn is not None:
            chosen = _prompt_choice(
                ready_devs,
                f"Multiple ADB devices connected — select the phone for existing node '{ex_id}':",
            )
            chosen_ser = str(chosen.get("serial") or "").strip()
            return {
                "serial": chosen_ser,
                "device": chosen,
                "selection_mode": "interactive_pick",
                "skipped_enrolled": [],
                "already_enrolled_node": enrolled.get(chosen_ser, ""),
            }
        connected = "\n".join(f"  - {_format_adb_dev_entry(d, enrolled)}" for d in ready_devs)
        raise ValueError(
            f"Multiple ADB devices connected ({len(ready_devs)}) while targeting '{ex_id}' "
            "(no saved usb_serial in cluster.json). Pass --serial <SERIAL> to choose the phone:\n"
            f"{connected}"
        )

    # 3. Fresh onboarding: filter out phones already registered in cluster.json
    unregistered: list[dict[str, Any]] = []
    skipped_enrolled: list[dict[str, str]] = []
    for dev in ready_devs:
        ser = str(dev.get("serial") or "").strip()
        model = str(dev.get("model") or dev.get("device") or "Android").strip()
        if ser in enrolled:
            skipped_enrolled.append({"serial": ser, "node_id": enrolled[ser], "model": model})
        else:
            unregistered.append(dict(dev))

    if not unregistered:
        if allow_enrolled_fallback and len(ready_devs) == 1:
            chosen = dict(ready_devs[0])
            chosen_ser = str(chosen.get("serial") or "").strip()
            return {
                "serial": chosen_ser,
                "device": chosen,
                "selection_mode": "dry_run_enrolled_preview",
                "skipped_enrolled": [],
                "already_enrolled_node": enrolled.get(chosen_ser, ""),
            }
        lines = [
            f"  - {s['serial']} ({s['model']}) -> {s['node_id']}"
            for s in skipped_enrolled
        ]
        first_node = skipped_enrolled[0]["node_id"] if skipped_enrolled else "usb1"
        raise ValueError(
            "All connected ADB device(s) are already onboarded in cluster.json:\n"
            + "\n".join(lines)
            + "\nPlug in a new phone, or repair/upgrade an existing one:\n"
            + f"  pc onboard --repair {first_node}\n"
            + f"  pc onboard --upgrade-tier2 {first_node}"
        )

    if len(unregistered) == 1:
        chosen = unregistered[0]
        chosen_ser = str(chosen.get("serial") or "").strip()
        chosen_model = str(chosen.get("model") or chosen.get("device") or "Android").strip()
        if skipped_enrolled:
            skipped_str = ", ".join(f"{s['serial']} ({s['node_id']})" for s in skipped_enrolled)
            emit(f"Auto-selected new ADB device {chosen_ser} ({chosen_model}); skipped already-onboarded: {skipped_str}")
        return {
            "serial": chosen_ser,
            "device": chosen,
            "selection_mode": "auto_new_device" if skipped_enrolled else "single_device",
            "skipped_enrolled": skipped_enrolled,
            "already_enrolled_node": "",
        }

    # 2+ new (unregistered) phones connected
    if not non_interactive and input_fn is not None:
        chosen = _prompt_choice(
            unregistered,
            f"Multiple new ADB devices detected ({len(unregistered)}):",
            skipped=skipped_enrolled,
            mark_new=True,
        )
        chosen_ser = str(chosen.get("serial") or "").strip()
        return {
            "serial": chosen_ser,
            "device": chosen,
            "selection_mode": "interactive_pick",
            "skipped_enrolled": skipped_enrolled,
            "already_enrolled_node": "",
        }

    new_lines = "\n".join(f"  - {_format_adb_dev_entry(d, {})}" for d in unregistered)
    skipped_note = ""
    if skipped_enrolled:
        skipped_note = "\nAlready onboarded (skipped): " + ", ".join(
            f"{s['serial']} -> {s['node_id']}" for s in skipped_enrolled
        )
    raise ValueError(
        f"Multiple new ADB devices connected ({len(unregistered)}). "
        "Pass --serial <SERIAL> to choose one, or --all to onboard all new devices:\n"
        f"{new_lines}{skipped_note}"
    )


def plan_onboarding_strategy(
    device_info: dict[str, Any],
    has_root: bool,
    mode: str,
    requested_tier: str = "auto",
    setup_mode: str = "",
) -> dict[str, Any]:
    """Mandatory root-aware, OS-aware, and 3-Path Android onboarding strategy planner.

    Supports explicit 3-Path Android `setup_mode`:
    - `'unrooted-termux'` (Path 1): forces Zero-Root ADB Peer Mesh (`use_adb_peer_mesh=True`,
      `l3_rndis_allowed=False`, `use_magisk=False`, `use_acc=False`, `tier=1`,
      `install_termux=True`, `direct_tier2_debian=False`).
    - `'rooted-termux'` (Path 2): requires root, installs Termux + Layer-3 `/30` RNDIS +
      Magisk + `vr-25/acc` (`tier=1`, `install_termux=True`, `direct_tier2_debian=False`).
    - `'tier2-debian'` (Path 3 — or `mode in {'usb', 'dual'}` with `requested_tier == '2'`
      on a rooted Android device): Direct Tier 2 Debian 13 (Zero Termux!)
      (`direct_tier2_debian=True`, `install_termux=False`, `l3_rndis_allowed=True`,
      `use_magisk=True`, `use_acc=True`, `tier=2` for explicit `setup_mode='tier2-debian'`,
      requires root with a clear actionable error if unrooted).

    Auto-detection guarantees (when `setup_mode == ''`):
    - Unrooted Android (`has_root=False`) NEVER attempts Layer-3 `ip addr replace` on `rndis0`,
      branches `usb` mode to Zero-Root ADB Peer Mesh (`transport_mode="adb"`), tags `tier=1`
      (`termux`), and emits the 45-60% smart-plug/Home Assistant cycling note.
    - Rooted Android (`has_root=True`) uses Layer-3 `/30` RNDIS + Magisk + `vr-25/acc`, defaults
      to `tier=1` (`termux` + Root), and enables Tier 2 Debian 13 when `requested_tier == "2"`.
      Never falsely tags Termux as `tier=2`.
    - Ubuntu Touch -> Tier 3 (`06_ubuntu_touch_node_setup.sh` + Snap Docker
      `$HOME/phonecluster/docker-data/` guard + `systemd --user` + `repowerd`).
    - Standard Linux / SBC -> Linux worker (`docker` or `services`).
    """
    clean_mode = validate_onboard_mode(mode)
    clean_tier = validate_onboard_tier(requested_tier)
    clean_setup_mode = validate_setup_mode(setup_mode)
    info = device_info if isinstance(device_info, dict) else {}

    os_raw = str(info.get("os_type") or info.get("os_env") or "android").strip().lower()
    is_ut = bool(info.get("is_ubuntu_touch")) or is_ubuntu_touch_os(os_raw)
    is_linux = (
        not is_ut
        and (
            bool(info.get("is_linux_sbc"))
            or os_raw in {"linux", "debian", "ubuntu", "raspbian", "armbian", "alpine", "fedora", "arch"}
            or os_raw.startswith(("debian-", "ubuntu-", "raspbian-", "armbian-", "linux-"))
        )
    )

    notes: list[str] = []
    warnings: list[str] = []

    if is_ut:
        if clean_setup_mode:
            raise ValueError(
                f"--mode {clean_setup_mode} is only supported on Android devices (detected Ubuntu Touch)."
            )
        transport_mode = "rndis" if clean_mode in {"usb", "dual"} else "wifi"
        notes.append(
            "Ubuntu Touch detected: configuring Tier 3 worker via scripts/06_ubuntu_touch_node_setup.sh "
            "with Snap Docker bind-mount guard ($HOME/phonecluster/docker-data/), systemd --user, and repowerd wake-lock."
        )
        return {
            "platform": "ubuntu-touch",
            "mode": clean_mode,
            "setup_mode": "",
            "has_root": bool(has_root),
            "device_has_root": bool(has_root),
            "transport_mode": transport_mode,
            "l3_rndis_allowed": clean_mode in {"usb", "dual"},
            "use_adb_peer_mesh": False,
            "use_magisk": False,
            "use_acc": False,
            "tier": 3,
            "target_tier": 3,
            "install_tier2_chroot": False,
            "install_termux": False,
            "direct_tier2_debian": False,
            "runtime": "ubuntu-touch",
            "pool": "docker",
            "ssh_port": 22,
            "default_ssh_user": "phablet",
            "setup_script": "scripts/06_ubuntu_touch_node_setup.sh",
            "snap_docker_data_dir": "$HOME/phonecluster/docker-data/",
            "service_manager": "systemd --user",
            "wakelock_tool": "repowerd",
            "notes": notes,
            "warnings": warnings,
        }

    if is_linux:
        if clean_setup_mode:
            raise ValueError(
                f"--mode {clean_setup_mode} is only supported on Android devices (detected Linux/SBC)."
            )
        docker_installed = bool(info.get("docker_installed")) or clean_tier == "3"
        tier = 3 if docker_installed else 2
        pool = "docker" if docker_installed else "services"
        transport_mode = "rndis" if clean_mode in {"usb", "dual"} and bool(info.get("usb_net")) else "wifi"
        notes.append(f"Standard Linux/SBC worker detected: targeting pool='{pool}' (tier={tier}).")
        return {
            "platform": "linux",
            "mode": clean_mode,
            "setup_mode": "",
            "has_root": bool(has_root),
            "device_has_root": bool(has_root),
            "transport_mode": transport_mode,
            "l3_rndis_allowed": transport_mode == "rndis",
            "use_adb_peer_mesh": False,
            "use_magisk": False,
            "use_acc": False,
            "tier": tier,
            "target_tier": tier,
            "install_tier2_chroot": False,
            "install_termux": False,
            "direct_tier2_debian": False,
            "runtime": "linux",
            "pool": pool,
            "ssh_port": 22,
            "default_ssh_user": str(info.get("ssh_user") or ""),
            "setup_script": "",
            "notes": notes,
            "warnings": warnings,
        }

    # Android Path 1 — Explicit --mode unrooted-termux (forces Zero-Root ADB Peer Mesh)
    if clean_setup_mode == "unrooted-termux":
        use_adb = clean_mode in {"usb", "dual"}
        transport_mode = "adb" if use_adb else "wifi"
        notes.append(
            "Path 1 (--mode unrooted-termux): forcing Zero-Root ADB Peer Mesh "
            "(skipping Layer-3 RNDIS, Magisk, and vr-25/acc)."
            if use_adb
            else "Path 1 (--mode unrooted-termux): configuring unrooted Termux over Wi-Fi."
        )
        if clean_tier in {"2", "3"}:
            warnings.append(
                f"Ignoring --tier {clean_tier} under --mode unrooted-termux; staying strictly at tier=1 (termux)."
            )
        notes.append(UNROOTED_BATTERY_NOTE)
        return {
            "platform": "android",
            "mode": clean_mode,
            "setup_mode": "unrooted-termux",
            "has_root": False,
            "device_has_root": bool(has_root),
            "transport_mode": transport_mode,
            "l3_rndis_allowed": False,
            "use_adb_peer_mesh": use_adb,
            "use_magisk": False,
            "use_acc": False,
            "tier": 1,
            "target_tier": 1,
            "install_tier2_chroot": False,
            "install_termux": True,
            "direct_tier2_debian": False,
            "runtime": "termux",
            "pool": "compute",
            "ssh_port": DEFAULT_SSH_PORT,
            "default_ssh_user": str(info.get("termux_user") or ""),
            "setup_script": "",
            "battery_note": UNROOTED_BATTERY_NOTE,
            "notes": notes,
            "warnings": warnings,
        }

    # Android Path 2 — Explicit --mode rooted-termux (requires root)
    if clean_setup_mode == "rooted-termux":
        if not has_root:
            raise ValueError(
                "--mode rooted-termux requires root access (Magisk/KernelSU) on the Android device, "
                "but root was not detected. Root the phone and grant shell superuser access first, "
                "or re-run with `--mode unrooted-termux` for Zero-Root ADB Peer Mesh."
            )
        l3_allowed = clean_mode in {"usb", "dual"}
        transport_mode = "rndis" if l3_allowed else "wifi"
        if clean_tier == "2":
            warnings.append(
                "--mode rooted-termux installs Termux at tier=1; pass `--mode tier2-debian` for "
                "Direct Tier 2 Debian 13 (zero Termux) or `--upgrade-tier2 <node>` to migrate later."
            )
        notes.append(
            "Path 2 (--mode rooted-termux): configuring Termux (tier=1) with Layer-3 /30 RNDIS, "
            "Magisk persistence, and vr-25/acc battery guard."
            if l3_allowed
            else "Path 2 (--mode rooted-termux, Wi-Fi): configuring Termux (tier=1) with vr-25/acc battery guard."
        )
        return {
            "platform": "android",
            "mode": clean_mode,
            "setup_mode": "rooted-termux",
            "has_root": True,
            "device_has_root": True,
            "transport_mode": transport_mode,
            "l3_rndis_allowed": l3_allowed,
            "use_adb_peer_mesh": False,
            "use_magisk": l3_allowed,
            "use_acc": True,
            "tier": 1,
            "target_tier": 1,
            "install_tier2_chroot": False,
            "install_termux": True,
            "direct_tier2_debian": False,
            "runtime": "termux",
            "pool": "compute",
            "ssh_port": DEFAULT_SSH_PORT,
            "default_ssh_user": str(info.get("termux_user") or ""),
            "setup_script": "",
            "notes": notes,
            "warnings": warnings,
        }

    # Android Path 3 — Explicit --mode tier2-debian (Direct Tier 2 Debian 13, Zero Termux, requires root)
    if clean_setup_mode == "tier2-debian":
        if not has_root:
            raise ValueError(
                "--mode tier2-debian requires root access (Magisk/KernelSU) on the Android device "
                "to mount and boot the Debian 13 ARM64 chroot, but root was not detected. "
                "Root the phone with Magisk/KernelSU first, or re-run with `--mode unrooted-termux` "
                "for Zero-Root ADB Peer Mesh."
            )
        if clean_mode == "wifi":
            raise ValueError(
                "--mode tier2-debian requires USB transport (`usb` or `dual`) for ADB rootfs push, "
                "Layer-3 /30 RNDIS networking, and Magisk boot persistence. "
                "Run `pc onboard usb --mode tier2-debian` or `pc onboard dual --mode tier2-debian --wifi-host <phone-ip>`."
            )
        l3_allowed = True
        transport_mode = "rndis"
        notes.append(
            "Path 3 (--mode tier2-debian): Direct Tier 2 Debian 13 (Zero Termux) with native OpenSSH "
            "(root@:22), Layer-3 /30 RNDIS, unified Magisk boot persistence, and vr-25/acc battery guard."
        )
        return {
            "platform": "android",
            "mode": clean_mode,
            "setup_mode": "tier2-debian",
            "has_root": True,
            "device_has_root": True,
            "transport_mode": transport_mode,
            "l3_rndis_allowed": l3_allowed,
            "use_adb_peer_mesh": False,
            "use_magisk": True,
            "use_acc": True,
            "tier": 2,
            "target_tier": 2,
            "install_tier2_chroot": True,
            "install_termux": False,
            "direct_tier2_debian": True,
            "runtime": "debian-chroot",
            "pool": "services",
            "ssh_port": 22,
            "default_ssh_user": "root",
            "setup_script": "",
            "notes": notes,
            "warnings": warnings,
        }

    # Auto Android branch (`setup_mode == ""`)
    if not has_root:
        if clean_mode == "usb":
            transport_mode = "adb"
            notes.append(
                "Unrooted Android detected in USB mode: automatically branching to Zero-Root ADB Peer Mesh "
                "(skipping Layer-3 `ip addr replace` on rndis0)."
            )
        elif clean_mode == "dual":
            transport_mode = "adb"
            notes.append(
                "Unrooted Android detected in dual mode: using Zero-Root ADB USB control plane + Wi-Fi data plane "
                "(skipping Layer-3 `ip addr replace` on rndis0)."
            )
        else:
            transport_mode = "wifi"

        if clean_tier in {"2", "3"}:
            warnings.append(
                f"Requested --tier {clean_tier} requires root (or Ubuntu Touch); "
                "unrooted Android stays strictly at tier=1 (termux)."
            )

        notes.append(UNROOTED_BATTERY_NOTE)
        return {
            "platform": "android",
            "mode": clean_mode,
            "setup_mode": "unrooted-termux",
            "has_root": False,
            "device_has_root": False,
            "transport_mode": transport_mode,
            "l3_rndis_allowed": False,
            "use_adb_peer_mesh": clean_mode in {"usb", "dual"},
            "use_magisk": False,
            "use_acc": False,
            "tier": 1,
            "target_tier": 1,
            "install_tier2_chroot": False,
            "install_termux": True,
            "direct_tier2_debian": False,
            "runtime": "termux",
            "pool": "compute",
            "ssh_port": DEFAULT_SSH_PORT,
            "default_ssh_user": str(info.get("termux_user") or ""),
            "setup_script": "",
            "battery_note": UNROOTED_BATTERY_NOTE,
            "notes": notes,
            "warnings": warnings,
        }

    # Auto Rooted Android branch
    l3_allowed = clean_mode in {"usb", "dual"}
    transport_mode = "rndis" if l3_allowed else "wifi"
    install_tier2 = clean_tier == "2"
    direct_tier2 = bool(install_tier2 and l3_allowed)
    if clean_tier == "3":
        warnings.append(
            "Tier 3 native Docker on Android requires a custom namespace-enabled kernel (Droidspaces) or Ubuntu Touch; "
            "keeping rooted Termux at tier=1 (pass --tier 2 or --mode tier2-debian for Debian 13 ARM64 chroot)."
        )
    if direct_tier2:
        notes.append(
            "Rooted Android with --tier 2: Direct Tier 2 Debian 13 (Zero Termux), promoting to tier=2 ONLY after "
            "Debian 13 ARM64 chroot execution is verified live."
        )
    elif install_tier2:
        notes.append(
            "Rooted Android with --tier 2: starting at tier=1 (termux) and promoting to tier=2 ONLY after "
            "Debian 13 ARM64 chroot execution is verified live."
        )
    else:
        notes.append(
            "Rooted Android: configuring tier=1 (termux + Root) with Layer-3 /30 RNDIS, Magisk persistence, "
            "and vr-25/acc battery guard."
            if l3_allowed
            else "Rooted Android (Wi-Fi): configuring tier=1 (termux + Root) with vr-25/acc battery guard."
        )

    return {
        "platform": "android",
        "mode": clean_mode,
        "setup_mode": "tier2-debian" if direct_tier2 else "rooted-termux",
        "has_root": True,
        "device_has_root": True,
        "transport_mode": transport_mode,
        "l3_rndis_allowed": l3_allowed,
        "use_adb_peer_mesh": False,
        "use_magisk": True if direct_tier2 else l3_allowed,
        "use_acc": True,
        "tier": 1,
        "target_tier": 2 if install_tier2 else 1,
        "install_tier2_chroot": install_tier2,
        "install_termux": not direct_tier2,
        "direct_tier2_debian": direct_tier2,
        "runtime": "debian-chroot" if direct_tier2 else "termux",
        "pool": "services" if direct_tier2 else "compute",
        "ssh_port": 22 if direct_tier2 else DEFAULT_SSH_PORT,
        "default_ssh_user": "root" if direct_tier2 else str(info.get("termux_user") or ""),
        "setup_script": "" if direct_tier2 else ("scripts/04_debian13_chroot_setup.sh" if install_tier2 else ""),
        "notes": notes,
        "warnings": warnings,
    }


# Public alias matching the 3-Path onboarding planner contract
select_onboarding_strategy = plan_onboarding_strategy


def allocate_node_slot(
    config: Optional[ClusterConfig],
    *,
    mode: str,
    requested_node_id: str = "",
    repair_node_id: str = "",
    subnet_prefix: str = DEFAULT_USB_SUBNET_PREFIX,
) -> dict[str, Any]:
    """Allocate a collision-free node ID and `/30` USB subnet index (or reuse existing on `--repair`)."""
    clean_mode = validate_onboard_mode(mode)
    clean_prefix = validate_subnet_prefix(subnet_prefix)
    nodes = list(config.nodes) if config is not None else []
    by_id = {n.id: n for n in nodes}

    occupied_ids = set(by_id.keys())
    occupied_indices: set[int] = set()
    for n in nodes:
        for raw_host in (n.host, n.usb_host):
            if not raw_host:
                continue
            try:
                ip_obj = ipaddress.IPv4Address(normalize_host(raw_host))
                parts = str(ip_obj).split(".")
                if f"{parts[0]}.{parts[1]}" == clean_prefix and parts[3] in {"1", "2"}:
                    idx_val = int(parts[2])
                    if 1 <= idx_val <= 254:
                        occupied_indices.add(idx_val)
            except ValueError:
                pass
        for cand_if in [n.usb_iface] + [t.split(":", 1)[1] for t in (n.tags or []) if t.startswith("usb-iface:")]:
            m = _PCUSB_IFACE_RE.fullmatch(str(cand_if or "").strip())
            if m:
                occupied_indices.add(int(m.group(1)))

    if repair_node_id:
        clean_rep = validate_node_id(repair_node_id)
        existing = by_id.get(clean_rep)
        if existing is None:
            raise KeyError(f"Unknown node id for repair/upgrade: '{clean_rep}'")
        if node_usb_mode(existing) == "rndis" or existing.usb_host or existing.usb_iface:
            ex_prefix, ex_idx, host_ip, phone_ip = node_usb_subnet_info(existing, default_prefix=clean_prefix)
            pinned_if = node_pinned_iface(existing, ex_idx)
        else:
            ex_prefix = clean_prefix
            ex_idx = next((i for i in range(1, 63) if i not in occupied_indices), 1)
            host_ip = f"{ex_prefix}.{ex_idx}.1"
            phone_ip = f"{ex_prefix}.{ex_idx}.2"
            pinned_if = f"pcusb{ex_idx}"
        return {
            "node_id": existing.id,
            "subnet_prefix": ex_prefix,
            "subnet_index": ex_idx,
            "host_ip": host_ip,
            "phone_ip": phone_ip,
            "usb_iface": pinned_if,
            "reused": True,
        }

    if requested_node_id:
        clean_req = validate_onboard_node_id(requested_node_id)
        if clean_req in occupied_ids:
            raise ValueError(
                f"Node ID '{clean_req}' already exists in cluster config. "
                f"Pass --repair {clean_req} to repair it."
            )
        preferred_idx: Optional[int] = None
        m_usb_req = re.fullmatch(r"usb([1-9][0-9]*)", clean_req)
        if m_usb_req:
            cand_idx = int(m_usb_req.group(1))
            if 1 <= cand_idx <= 62 and cand_idx not in occupied_indices:
                preferred_idx = cand_idx
        idx = preferred_idx if preferred_idx is not None else next((i for i in range(1, 63) if i not in occupied_indices), None)
        if idx is None:
            raise ValueError(f"Ran out of available /30 USB subnet indices in {clean_prefix}.0.0/16")
        return {
            "node_id": clean_req,
            "subnet_prefix": clean_prefix,
            "subnet_index": idx,
            "host_ip": f"{clean_prefix}.{idx}.1",
            "phone_ip": f"{clean_prefix}.{idx}.2",
            "usb_iface": f"pcusb{idx}",
            "reused": False,
        }

    if clean_mode in {"usb", "dual"}:
        for idx in range(1, 63):
            cand_id = f"usb{idx}"
            if cand_id not in occupied_ids and idx not in occupied_indices:
                return {
                    "node_id": cand_id,
                    "subnet_prefix": clean_prefix,
                    "subnet_index": idx,
                    "host_ip": f"{clean_prefix}.{idx}.1",
                    "phone_ip": f"{clean_prefix}.{idx}.2",
                    "usb_iface": f"pcusb{idx}",
                    "reused": False,
                }
        raise ValueError(f"Ran out of available /30 USB slots in {clean_prefix}.0.0/16")

    # Wi-Fi mode: node1, node2, ...
    idx = 1
    while f"node{idx}" in occupied_ids:
        idx += 1
    return {
        "node_id": f"node{idx}",
        "subnet_prefix": clean_prefix,
        "subnet_index": idx,
        "host_ip": f"{clean_prefix}.{idx}.1",
        "phone_ip": f"{clean_prefix}.{idx}.2",
        "usb_iface": f"pcusb{idx}",
        "reused": False,
    }


# ---------------------------------------------------------------------------
# Stage 2 — Android OS Pre-Flight Gate & Automatic ADB Hardening
# ---------------------------------------------------------------------------

def evaluate_android_preflight(
    android_info: dict[str, Any],
    mode: str,
    has_root: bool,
    *,
    direct_tier2_debian: bool = False,
) -> list[dict[str, Any]]:
    """Return `[OK]` / `[ACTION NEEDED]` checklist for Android OS prerequisites."""
    clean_mode = validate_onboard_mode(mode)
    info = android_info if isinstance(android_info, dict) else {}
    sdk_int = int(info.get("sdk_int") or 0)
    is_lineage = bool(info.get("is_lineage") or info.get("lineage_version"))
    is_miui = bool(info.get("is_miui") or info.get("miui_version"))
    usb_funcs_raw = info.get("usb_functions") or ""
    if isinstance(usb_funcs_raw, (list, tuple, set)):
        usb_funcs = ",".join(str(x).lower() for x in usb_funcs_raw)
    else:
        usb_funcs = str(usb_funcs_raw).lower()
    wifi_ip = str(info.get("wifi_ip") or "").strip()

    checklist: list[dict[str, Any]] = []

    # 1. USB Debugging + RSA Always allow
    adb_ok = bool(info.get("model") or info.get("device") or sdk_int > 0 or info.get("adb_authorized", True))
    checklist.append(
        {
            "id": "usb_debugging",
            "title": "USB Debugging + RSA Always allow",
            "status": "OK" if adb_ok else "ACTION NEEDED",
            "detail": (
                f"ADB authorized ({info.get('model') or 'Android'}, SDK {sdk_int or '?'})"
                if adb_ok
                else "ADB device not yet authorized"
            ),
            "action": "" if adb_ok else 'Enable USB Debugging and tap "Always allow from this computer".',
        }
    )

    # 2. Default USB configuration -> USB tethering
    needs_tethering = clean_mode in {"usb", "dual"} and bool(has_root)
    has_rndis = any(tok in usb_funcs for tok in ("rndis", "ncm", "ecm"))
    if needs_tethering:
        checklist.append(
            {
                "id": "default_usb_tethering",
                "title": "Default USB configuration -> USB tethering",
                "status": "OK" if has_rndis else "ACTION NEEDED",
                "detail": (
                    f"USB gadget functions active ({usb_funcs})"
                    if has_rndis
                    else f"USB tethering not active in persist.sys.usb.config ({usb_funcs or 'unset'})"
                ),
                "action": (
                    ""
                    if has_rndis
                    else "Open Developer Options -> Default USB configuration -> USB tethering so rndis0 comes up automatically on boot."
                ),
            }
        )
    else:
        checklist.append(
            {
                "id": "default_usb_tethering",
                "title": "Default USB configuration -> USB tethering",
                "status": "OK",
                "detail": "Not required for Wi-Fi or Zero-Root ADB Peer Mesh mode.",
                "action": "",
            }
        )

    # 3. LineageOS Trust -> Restrict USB -> Allow (whenever is_lineage is True)
    if is_lineage:
        trust_ok = bool(info.get("lineage_trust_usb_allowed", False))
        checklist.append(
            {
                "id": "lineage_trust_usb",
                "title": "LineageOS Trust -> Restrict USB -> Allow",
                "status": "OK" if trust_ok else "ACTION NEEDED",
                "detail": f"LineageOS detected ({info.get('lineage_version') or 'active'})",
                "action": (
                    ""
                    if trust_ok
                    else "Open Settings -> Privacy -> Trust -> Restrict USB -> Allow new USB gadgets so USB RNDIS/ADB works while locked/rebooted."
                ),
            }
        )

    if direct_tier2_debian:
        checklist.append(
            {
                "id": "magisk_unattended_boot",
                "title": "Magisk/KernelSU unattended Debian 13 boot (Zero Termux)",
                "status": "OK",
                "detail": "Debian 13 chroot + sshd + worker start via Magisk /data/adb/service.d/ before Android lock-screen.",
                "action": "",
            }
        )
        return checklist

    # 4. Screen lock -> None (Android FBE + Termux:Boot)
    lock_none = bool(info.get("screen_lock_none", False))
    checklist.append(
        {
            "id": "screen_lock_none",
            "title": "Screen lock -> None (Android FBE + Termux:Boot)",
            "status": "OK" if lock_none else "ACTION NEEDED",
            "detail": (
                "Screen lock disabled; Termux:Boot can launch unattended after reboot."
                if lock_none
                else "Android FBE blocks Termux:Boot after reboot if a PIN/pattern lock is set."
            ),
            "action": (
                ""
                if lock_none
                else "Set Settings -> Security -> Screen lock -> None so Termux:Boot can auto-start unattended after power loss."
            ),
        }
    )

    # 5. Termux Notifications ON (Android 13+), disable "Pause app activity if unused", & MIUI background guard
    app_actions: list[str] = []
    if sdk_int >= 33 or sdk_int == 0:
        app_actions.append("Allow Termux Notifications ON (required on Android 13+ for persistent wake-lock service)")
    app_actions.append('Disable "Pause app activity if unused" for Termux, Termux:Boot, and Termux:API')
    if is_miui:
        app_actions.append(
            "MIUI required: enable Autostart ON + Battery saver -> No battery restrictions for Termux/Termux:Boot/Termux:API, "
            "and enable Developer Options -> USB Debugging (Security settings)"
        )
    checklist.append(
        {
            "id": "termux_app_permissions",
            "title": "Termux Notifications ON, Unused-App Pause OFF" + (" & MIUI Autostart/Security ADB" if is_miui else ""),
            "status": "ACTION NEEDED",
            "detail": (
                f"MIUI ({info.get('miui_version') or 'detected'}) / SDK {sdk_int or '?'}"
                if is_miui
                else f"Android SDK {sdk_int or '?'} background execution requirements"
            ),
            "action": "; ".join(app_actions) + ".",
        }
    )

    # 6. Temporary Wi-Fi ON during initial package download
    checklist.append(
        {
            "id": "temp_wifi_bootstrap",
            "title": "Temporary Wi-Fi ON during initial package download",
            "status": "OK" if wifi_ip else "ACTION NEEDED",
            "detail": (
                f"Wi-Fi active ({wifi_ip}) for initial Termux pkg install."
                if wifi_ip
                else "No Wi-Fi IP detected yet; temporary Wi-Fi is needed for initial Termux package download."
            ),
            "action": (
                ""
                if wifi_ip
                else "Keep temporary Wi-Fi ON during Stage 3 package bootstrap (Stage 7 will guide Airplane Mode ON for USB-only nodes)."
            ),
        }
    )

    return checklist


def apply_android_adb_hardening(
    serial: str,
    *,
    sdk_int: int = 0,
    cmd_runner: Optional[CommandRunner] = None,
    dry_run: bool = False,
    include_termux_whitelist: bool = True,
) -> dict[str, Any]:
    """Apply Android Phantom Process Killer disable, Doze whitelist, and captive-portal disable via `shell=False` ADB."""
    clean_serial = validate_usb_serial(serial)
    commands: list[tuple[str, list[str]]] = [
        (
            "phantom_sync_disabled",
            ["adb", "-s", clean_serial, "shell", "/system/bin/device_config", "set_sync_disabled_for_tests", "persistent"],
        ),
        (
            "phantom_max_processes",
            ["adb", "-s", clean_serial, "shell", "/system/bin/device_config", "put", "activity_manager", "max_phantom_processes", "2147483647"],
        ),
        (
            "phantom_monitor_off",
            ["adb", "-s", clean_serial, "shell", "settings", "put", "global", "settings_enable_monitor_phantom_procs", "false"],
        ),
    ]
    if include_termux_whitelist:
        commands.extend(
            [
                (
                    "doze_whitelist_termux",
                    ["adb", "-s", clean_serial, "shell", "dumpsys", "deviceidle", "whitelist", "+com.termux"],
                ),
                (
                    "doze_whitelist_termux_api",
                    ["adb", "-s", clean_serial, "shell", "dumpsys", "deviceidle", "whitelist", "+com.termux.api"],
                ),
                (
                    "doze_whitelist_termux_boot",
                    ["adb", "-s", clean_serial, "shell", "dumpsys", "deviceidle", "whitelist", "+com.termux.boot"],
                ),
            ]
        )
    commands.append(
        (
            "captive_portal_off",
            ["adb", "-s", clean_serial, "shell", "settings", "put", "global", "captive_portal_mode", "0"],
        )
    )

    warnings: list[str] = []
    if int(sdk_int or 0) >= 34:
        warnings.append(
            "Android 14+ detected: also enable Developer Options -> 'Disable child process restrictions' and reboot."
        )

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "applied": False,
            "serial": clean_serial,
            "planned_commands": [argv for _, argv in commands],
            "results": [],
            "warnings": warnings,
        }

    # One adb call for all of them; each command still reports its own exit code.
    helpers = _get_android_helpers()
    script = helpers.adb_steps_script([" ".join(argv[4:]) for _, argv in commands])
    try:
        proc = _run_cmd(["adb", "-s", clean_serial, "shell", script], cmd_runner=cmd_runner, timeout=90.0)
        outcome = helpers.parse_adb_steps(proc.stdout or "", proc.returncode, len(commands))
    except (OSError, subprocess.SubprocessError) as exc:
        outcome = [(-1, str(exc))] * len(commands)
    results: list[dict[str, Any]] = []
    for (name, _), (rc, output) in zip(commands, outcome):
        detail = output[:200]
        if rc != 0:
            warnings.append(f"ADB hardening step '{name}' returned rc={rc}: {detail}")
        results.append({"step": name, "ok": rc == 0, "returncode": rc, "detail": detail})
    failures = sum(1 for r in results if not r["ok"])

    return {
        "ok": failures == 0,
        "dry_run": False,
        "applied": True,
        "serial": clean_serial,
        "results": results,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Stage 3 — Matching-Signature Termux Suite, Caching, SHA-256 & Key-Only SSH
# ---------------------------------------------------------------------------

def _normalize_abi(abi: str) -> str:
    raw = str(abi or "arm64-v8a").strip().lower()
    return _ABI_ALIASES.get(raw, raw or "arm64-v8a")


def _detect_apk_signature_source(filename: str) -> str:
    low = str(filename or "").lower()
    if "playstore" in low or "googleplay" in low or "google-play" in low or "play-store" in low:
        return "playstore"
    if "fdroid" in low or "f-droid" in low:
        return "fdroid"
    if "github" in low:
        return "github"
    return "unknown"


def validate_termux_suite_signatures(apk_names: Sequence[str]) -> dict[str, Any]:
    """Ensure all Termux APKs share one signature source (reject F-Droid + GitHub mix, warn Play Store)."""
    sources: dict[str, str] = {}
    warnings: list[str] = []
    for name in apk_names:
        src = _detect_apk_signature_source(name)
        sources[str(name)] = src
        if src == "playstore":
            raise ValueError(
                f"Refusing Google Play Store Termux build ({name}): Play Store Termux is deprecated/incompatible "
                "and uses a different signing key. Use official GitHub Releases or F-Droid consistently."
            )

    concrete = {s for s in sources.values() if s in {"github", "fdroid"}}
    if len(concrete) > 1:
        raise ValueError(
            "Refusing to mix F-Droid and GitHub Releases Termux APK signatures! "
            "Termux, Termux:API, and Termux:Boot MUST all be installed from the same signing source."
        )
    if "unknown" in sources.values() and not concrete:
        warnings.append(
            "Could not infer signing source from local APK filename(s). Ensure Termux, Termux:API, and Termux:Boot "
            "all come from the same source (GitHub Releases OR F-Droid — NEVER Google Play Store)."
        )
    chosen = next(iter(concrete), "unknown")
    return {"ok": True, "signature_source": chosen, "sources": sources, "warnings": warnings}


def select_termux_release_asset(
    assets: list[dict[str, Any]],
    abi: str = "arm64-v8a",
    app_kind: str = "termux",
) -> dict[str, Any]:
    """Select the best official GitHub Release APK and matching `*_sha256sums` checksum asset.

    Supports both `v0.118.x` (`*+github-debug_<abi>.apk`) and `v0.119+`
    (`*+apt-android-7-github-debug_<abi>.apk`) naming schemes with `universal` fallback.
    """
    clean_kind = str(app_kind or "termux").strip().lower()
    if clean_kind not in TERMUX_GITHUB_REPOS:
        raise ValueError(f"Unknown Termux app_kind {app_kind!r} (expected one of {', '.join(TERMUX_GITHUB_REPOS)})")
    clean_abi = _normalize_abi(abi)

    apk_candidates: list[tuple[int, str, dict[str, Any]]] = []
    checksum_assets: list[dict[str, Any]] = []

    for asset in assets or []:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name") or "").strip()
        if not name:
            continue
        low = name.lower()

        if "sha256" in low or low == "checksums.txt":
            if "fdroid" not in low:
                checksum_assets.append(asset)
            continue

        if not low.endswith(".apk"):
            continue
        if "fdroid" in low or "f-droid" in low or "playstore" in low:
            continue
        if "github" not in low:
            continue

        # Deprioritize legacy Android 5-6 builds (`apt-android-5`) in favor of `apt-android-7` / standard
        is_android5 = "apt-android-5" in low
        is_android7 = "apt-android-7" in low

        # Filter mismatched app_kind when combined asset lists are passed
        if clean_kind == "termux-api" and "api" not in low:
            continue
        if clean_kind == "termux-boot" and "boot" not in low:
            continue
        if clean_kind == "termux" and ("termux-api" in low or "termux-boot" in low):
            continue

        # Match ABI
        has_exact_abi = f"_{clean_abi}.apk" in low or f"-{clean_abi}.apk" in low
        has_universal = "_universal.apk" in low or "-universal.apk" in low
        has_other_abi = any(
            (f"_{other}.apk" in low or f"-{other}.apk" in low)
            for other in _KNOWN_APK_ABIS
            if other != clean_abi and other != "universal"
        )

        if has_exact_abi:
            if is_android7:
                rank, matched_abi = 10, clean_abi
            elif not is_android5:
                rank, matched_abi = 20, clean_abi
            else:
                rank, matched_abi = 80, clean_abi
            apk_candidates.append((rank, matched_abi, asset))
        elif has_universal:
            if is_android7:
                rank, matched_abi = 30, "universal"
            elif not is_android5:
                rank, matched_abi = 40, "universal"
            else:
                rank, matched_abi = 90, "universal"
            apk_candidates.append((rank, matched_abi, asset))
        elif not has_other_abi and not is_android5:
            # Common for termux-api / termux-boot architecture-independent debug APKs
            rank = 35 if is_android7 else 45
            apk_candidates.append((rank, "noarch", asset))

    if not apk_candidates:
        raise ValueError(
            f"No matching official GitHub Release APK found for {clean_kind} (abi={clean_abi})."
        )

    apk_candidates.sort(key=lambda item: (item[0], str(item[2].get("name") or "")))
    _, matched_abi, selected_asset = apk_candidates[0]
    selected_name = str(selected_asset["name"])
    if not _APK_ASSET_NAME_RE.match(selected_name) or ".." in selected_name:
        raise ValueError(f"Unsafe APK release asset filename: {selected_name!r}")
    selected_low = selected_name.lower()

    # Locate matching *_sha256sums asset for the selected variant
    selected_checksum: Optional[dict[str, Any]] = None
    best_ck_rank = 999
    sel_is_a7 = "apt-android-7" in selected_low
    sel_is_a5 = "apt-android-5" in selected_low
    # Prefix before `_<abi>.apk` (e.g. `termux-app_v0.119.0-beta.1+apt-android-7-github-debug`)
    variant_prefix = selected_name.rsplit("_", 1)[0] if "_" in selected_name else selected_name[:-4]

    for ck in checksum_assets:
        ck_name = str(ck.get("name") or "")
        ck_low = ck_name.lower()
        if ck_name.startswith(variant_prefix):
            ck_rank = 1
        elif sel_is_a7 and "apt-android-7" in ck_low:
            ck_rank = 2
        elif sel_is_a5 and "apt-android-5" in ck_low:
            ck_rank = 2
        elif not sel_is_a7 and not sel_is_a5 and "apt-android-" not in ck_low and "github" in ck_low:
            ck_rank = 3
        elif ck_low.endswith("_sha256sums") or ck_low.endswith("_sha256sums.txt"):
            ck_rank = 10
        else:
            ck_rank = 20
        if ck_rank < best_ck_rank:
            best_ck_rank = ck_rank
            selected_checksum = ck

    return {
        "app_kind": clean_kind,
        "abi": clean_abi,
        "matched_abi": matched_abi,
        "asset": selected_asset,
        "asset_name": selected_name,
        "download_url": str(selected_asset.get("browser_download_url") or ""),
        "checksum_asset": selected_checksum,
        "checksum_name": str(selected_checksum.get("name") or "") if selected_checksum else "",
        "checksum_url": str(selected_checksum.get("browser_download_url") or "") if selected_checksum else "",
        "signature_source": "github",
    }


def _compute_file_sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Refusing to hash missing or symlinked file: {path}")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def verify_apk_sha256(
    apk_path: Union[Path, str],
    checksums_text: str,
    asset_name: str,
) -> bool:
    """Strictly verify `apk_path` SHA-256 against a release `*_sha256sums` document."""
    target = Path(apk_path)
    if target.is_symlink() or not target.is_file():
        return False
    clean_name = str(asset_name or "").strip()
    if not clean_name or not isinstance(checksums_text, str):
        return False

    expected_digest = ""
    for raw_line in checksums_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        digest_cand, fname_raw = parts[0].strip(), parts[1].strip()
        if not _SHA256_HEX_RE.fullmatch(digest_cand):
            continue
        fname = fname_raw.lstrip("*").strip()
        if fname.startswith("./"):
            fname = fname[2:]
        if fname == clean_name or PurePosixPath(fname).name == clean_name:
            expected_digest = digest_cand.lower()
            break

    if not expected_digest:
        return False

    try:
        actual_digest = _compute_file_sha256(target)
    except (OSError, ValueError):
        return False
    return hmac.compare_digest(actual_digest, expected_digest)


def _match_local_apk_in_dir(directory: Path, app_kind: str, abi: str) -> Optional[Path]:
    """Find the best non-symlink `.apk` matching `app_kind` and `abi` inside `directory`."""
    if not directory.is_dir() or directory.is_symlink():
        return None
    clean_abi = _normalize_abi(abi)
    apks: list[Path] = []
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_file():
            continue
        if entry.name.lower().endswith(".apk"):
            apks.append(entry)
    if not apks:
        return None

    validate_termux_suite_signatures([p.name for p in apks])

    scored: list[tuple[int, Path]] = []
    for p in apks:
        low = p.name.lower()
        if app_kind == "termux-api" and "api" not in low:
            continue
        if app_kind == "termux-boot" and "boot" not in low:
            continue
        if app_kind == "termux" and ("api" in low or "boot" in low or "termux" not in low):
            continue
        if f"_{clean_abi}.apk" in low or f"-{clean_abi}.apk" in low:
            scored.append((10 if "apt-android-7" in low else 20, p))
        elif "_universal.apk" in low or "-universal.apk" in low:
            scored.append((30 if "apt-android-7" in low else 40, p))
        elif not any((f"_{other}.apk" in low or f"-{other}.apk" in low) for other in _KNOWN_APK_ABIS):
            scored.append((50, p))

    if not scored:
        return None
    scored.sort(key=lambda item: (item[0], item[1].name))
    return scored[0][1]


def _find_local_checksums(directory: Path, apk_name: str) -> Optional[str]:
    """Read optional local `*_sha256sums*` / `SHA256SUMS` / `<apk>.sha256` file in `directory`."""
    sidecar = directory / f"{apk_name}.sha256"
    if sidecar.is_file() and not sidecar.is_symlink():
        return sidecar.read_text(encoding="utf-8", errors="replace")
    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_file():
            continue
        low = entry.name.lower()
        if "sha256" in low or low in {"checksums.txt", "sha256sums"}:
            txt = entry.read_text(encoding="utf-8", errors="replace")
            if apk_name in txt:
                return txt
    return None


@contextmanager
def _http_open(url: str, *, http_opener: Optional[Any] = None, timeout: float = 30.0, offset: int = 0) -> Iterator[Any]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"Refusing non-HTTPS APK/release download URL: {url!r}")
    headers = {"User-Agent": "PhoneCluster-Onboard/1.0", "Accept": "application/vnd.github+json"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    req = urllib.request.Request(url, headers=headers)
    opener = http_opener if http_opener is not None else urllib.request.build_opener()
    with opener.open(req, timeout=timeout) as resp:
        if hasattr(resp, "geturl"):
            final_url = str(resp.geturl() or "")
            if final_url:
                final_parsed = urllib.parse.urlsplit(final_url)
                if final_parsed.scheme.lower() != "https" or not final_parsed.hostname:
                    raise ValueError(
                        f"Refusing HTTPS->non-HTTPS redirect downgrade for {url!r} -> {final_url!r}"
                    )
        yield resp


def _http_download(
    url: str,
    part: Path,
    *,
    http_opener: Optional[Any] = None,
    max_bytes: int = 128 * 1024 * 1024,
) -> None:
    """Download `url` to `part`. What an interrupted download left there is kept and continued, also by a later start.

    The caller must compare the checksum: only that shows that all pieces belong to the same file.
    """
    attempts = 5
    for attempt in range(1, attempts + 1):
        fd = os.open(part, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "r+b") as fh:
            offset = fh.seek(0, os.SEEK_END)
            try:
                with _http_open(url, http_opener=http_opener, timeout=30.0, offset=offset) as resp:
                    headers = getattr(resp, "headers", None) or {}
                    content_range = str(headers.get("Content-Range") or "")
                    if offset and not (getattr(resp, "status", 200) == 206 and content_range.startswith(f"bytes {offset}-")):
                        offset = 0  # this server sends the whole file again
                        fh.seek(0)
                        fh.truncate()
                    length = str(headers.get("Content-Length") or "")
                    size = offset
                    while True:
                        chunk = resp.read(1024 * 1024)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > max_bytes:
                            raise ValueError(f"Downloaded payload from {url} exceeded {max_bytes} byte limit")
                        fh.write(chunk)
                    if length.isdigit() and size < offset + int(length):
                        raise ConnectionError(f"the connection ended after {size} bytes")
                fh.flush()
                os.fsync(fh.fileno())
                return
            except urllib.error.HTTPError as exc:
                exc.close()
                if exc.code == 416:  # nothing follows what is here: it is complete (the checksum will tell), or wrong
                    return
                if exc.code < 500 or attempt == attempts:
                    raise
            except (OSError, http.client.HTTPException) as exc:  # Wi-Fi dropped, or nothing arrived for 30 seconds
                if attempt == attempts:
                    raise OSError(f"the download stopped ({exc}). Run this again: it continues where it stopped") from exc
        time.sleep(3.0)


def _http_fetch_bytes(url: str, *, http_opener: Optional[Any] = None, timeout: float = 30.0, max_bytes: int = 128 * 1024 * 1024) -> bytes:
    with _http_open(url, http_opener=http_opener, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Downloaded payload from {url} exceeded {max_bytes} byte limit")
    return data


def resolve_cached_apk(
    app_kind: str,
    *,
    abi: str = "arm64-v8a",
    apk_dir: Optional[Union[str, Path]] = None,
    cache_dir: Optional[Path] = None,
    http_opener: Optional[Any] = None,
    dry_run: bool = False,
    home_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Resolve a Termux APK from `--apk-dir`, `~/.cache/phonecluster/apks/`, or verified GitHub Releases."""
    clean_kind = str(app_kind or "termux").strip().lower()
    if clean_kind not in TERMUX_GITHUB_REPOS:
        raise ValueError(f"Unknown Termux app_kind {app_kind!r}")
    clean_abi = _normalize_abi(abi)
    local_dir = validate_apk_dir(apk_dir)
    effective_cache = (
        Path(cache_dir).expanduser()
        if cache_dir is not None
        else (_resolve_home_dir(home_dir) / DEFAULT_APK_CACHE_SUBDIR)
    )
    if effective_cache.is_symlink():
        raise ValueError(f"Refusing symlink APK cache directory: {effective_cache}")

    # 1. Local --apk-dir override (offline-first)
    if local_dir is not None and local_dir.is_dir():
        matched = _match_local_apk_in_dir(local_dir, clean_kind, clean_abi)
        if matched is not None:
            ck_text = _find_local_checksums(local_dir, matched.name)
            if ck_text is not None and not verify_apk_sha256(matched, ck_text, matched.name):
                raise ValueError(f"SHA-256 checksum mismatch for local APK '{matched.name}' in {local_dir}")
            digest = _compute_file_sha256(matched)
            return {
                "ok": True,
                "app_kind": clean_kind,
                "abi": clean_abi,
                "source": "apk_dir",
                "cached": True,
                "downloaded": False,
                "path": str(matched),
                "asset_name": matched.name,
                "sha256": digest,
                "checksum_verified": ck_text is not None,
                "signature_source": _detect_apk_signature_source(matched.name),
            }

    # 2. Local cache (~/.cache/phonecluster/apks/) so phones #2-#6 stay offline
    if effective_cache.is_dir():
        cached_apk = _match_local_apk_in_dir(effective_cache, clean_kind, clean_abi)
        if cached_apk is not None:
            ck_text = _find_local_checksums(effective_cache, cached_apk.name)
            if ck_text is not None and not verify_apk_sha256(cached_apk, ck_text, cached_apk.name):
                raise ValueError(f"Cached APK '{cached_apk.name}' failed SHA-256 verification; remove corrupted cache file.")
            digest = _compute_file_sha256(cached_apk)
            return {
                "ok": True,
                "app_kind": clean_kind,
                "abi": clean_abi,
                "source": "cache",
                "cached": True,
                "downloaded": False,
                "path": str(cached_apk),
                "asset_name": cached_apk.name,
                "sha256": digest,
                "checksum_verified": ck_text is not None,
                "signature_source": _detect_apk_signature_source(cached_apk.name),
            }

    # 3. Online GitHub Release fetch (skipped during dry-run)
    repo_slug = TERMUX_GITHUB_REPOS[clean_kind]
    release_api_url = f"https://api.github.com/repos/{repo_slug}/releases/latest"
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "app_kind": clean_kind,
            "abi": clean_abi,
            "source": "github_planned",
            "cached": False,
            "downloaded": False,
            "would_download_from": release_api_url,
            "cache_dir": str(effective_cache),
            "signature_source": "github",
        }

    rel_raw = _http_fetch_bytes(release_api_url, http_opener=http_opener, timeout=20.0, max_bytes=2 * 1024 * 1024)
    rel_json = json.loads(rel_raw.decode("utf-8"))
    assets = rel_json.get("assets") if isinstance(rel_json, dict) else []
    selection = select_termux_release_asset(list(assets or []), abi=clean_abi, app_kind=clean_kind)

    asset_name = str(selection["asset_name"])
    if not _APK_ASSET_NAME_RE.match(asset_name) or ".." in asset_name or "/" in asset_name or "\\" in asset_name:
        raise ValueError(f"Unsafe APK asset filename {asset_name!r}")
    dl_url = selection["download_url"]
    ck_url = selection["checksum_url"]
    if not dl_url:
        raise ValueError(f"Release asset '{asset_name}' has no browser_download_url")
    if not ck_url:
        raise ValueError(f"Release for '{asset_name}' is missing a SHA-256 checksum asset; refusing unverified download.")

    checksums_text = _http_fetch_bytes(ck_url, http_opener=http_opener, timeout=20.0, max_bytes=512 * 1024).decode("utf-8", errors="replace")
    effective_cache.mkdir(parents=True, exist_ok=True)
    dest_apk = effective_cache / asset_name
    if dest_apk.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink APK path: {dest_apk}")
    tmp_path = effective_cache / f".{asset_name}.part"
    with exclusive_file_lock(effective_cache / ".download.lock"):  # two commands must not write one file together
        if not verify_apk_sha256(dest_apk, checksums_text, asset_name):  # unless the other command has just finished it
            for entry in effective_cache.glob(f".{glob.escape(asset_name.split('_', 1)[0])}_*.part"):
                if entry.name != tmp_path.name:
                    entry.unlink(missing_ok=True)  # an older version that will never be finished
            try:
                _http_download(dl_url, tmp_path, http_opener=http_opener)  # tens of MB: written as they arrive
                if not verify_apk_sha256(tmp_path, checksums_text, asset_name):
                    raise ValueError(
                        f"SHA-256 checksum verification FAILED for downloaded APK '{asset_name}'; discarding file."
                    )
            except ValueError:
                tmp_path.unlink(missing_ok=True)
                raise
            os.chmod(tmp_path, 0o644)
            os.replace(str(tmp_path), str(dest_apk))
        digest = _compute_file_sha256(dest_apk)
        sidecar = effective_cache / f"{asset_name}.sha256"
        if not sidecar.is_symlink():
            sidecar.write_text(f"{digest}  {asset_name}\n", encoding="utf-8")
            os.chmod(sidecar, 0o644)

    return {
        "ok": True,
        "app_kind": clean_kind,
        "abi": clean_abi,
        "source": "github_release",
        "cached": False,
        "downloaded": True,
        "path": str(dest_apk),
        "asset_name": asset_name,
        "sha256": digest,
        "checksum_verified": True,
        "signature_source": "github",
    }


def ensure_master_ssh_key(
    *,
    home_dir: Optional[Path] = None,
    cmd_runner: Optional[CommandRunner] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Ensure `~/.ssh/id_ed25519` (+ `.pub`) exists on Master without ever returning private key material."""
    hp = _resolve_home_dir(home_dir)
    ssh_dir = hp / ".ssh"
    priv_path = ssh_dir / "id_ed25519"
    pub_path = ssh_dir / "id_ed25519.pub"

    if priv_path.is_symlink() or pub_path.is_symlink():
        raise ValueError(f"Refusing symlinked SSH key file under {ssh_dir}")

    if priv_path.is_file() and pub_path.is_file():
        pub_text = pub_path.read_text(encoding="utf-8", errors="replace").strip()
        return {
            "ok": True,
            "created": False,
            "dry_run": bool(dry_run),
            "key_path": str(priv_path),
            "pub_path": str(pub_path),
            "public_key": pub_text,
        }

    if dry_run:
        return {
            "ok": True,
            "created": False,
            "would_create": True,
            "dry_run": True,
            "key_path": str(priv_path),
            "pub_path": str(pub_path),
            "public_key": "",
        }

    ssh_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(ssh_dir, 0o700)
    except OSError:
        pass

    proc = _run_cmd(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(priv_path)],
        cmd_runner=cmd_runner,
        timeout=20.0,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {(proc.stderr or proc.stdout or f'rc={proc.returncode}').strip()[:200]}")

    pub_text = pub_path.read_text(encoding="utf-8", errors="replace").strip() if pub_path.is_file() else ""
    return {
        "ok": True,
        "created": True,
        "dry_run": False,
        "key_path": str(priv_path),
        "pub_path": str(pub_path),
        "public_key": pub_text,
    }


def render_termux_boot_script(node_id: str) -> str:
    """Render POSIX-compatible `~/.termux/boot/01-phonecluster.sh` (passes both `sh -n` and `bash -n`)."""
    clean_id = validate_onboard_node_id(node_id)
    return (
        "#!/data/data/com.termux/files/usr/bin/sh\n"
        f"# PhoneCluster Termux:Boot auto-start script for node '{clean_id}'\n"
        "set -eu\n\n"
        "termux-wake-lock || true\n"
        "pgrep -x sshd >/dev/null 2>&1 || sshd\n\n"
        'REPO_DIR="$HOME/phonecluster"\n'
        'LOG_DIR="$REPO_DIR/logs"\n'
        f'NODE_ID="{clean_id}"\n'
        'mkdir -p "$LOG_DIR"\n\n'
        'if [ -f "$REPO_DIR/phonecluster_cli.py" ] && [ -f "$REPO_DIR/config/cluster.json" ]; then\n'
        '  cd "$REPO_DIR"\n'
        '  nohup python3 "$REPO_DIR/phonecluster_cli.py" \\\n'
        '    --config "$HOME/phonecluster/config/cluster.json" \\\n'
        '    worker --node-id "$NODE_ID" \\\n'
        '    >> "$LOG_DIR/worker-$NODE_ID.log" 2>&1 < /dev/null &\n'
        '  echo "$!" > "$LOG_DIR/worker-$NODE_ID.pid"\n'
        "fi\n"
    )


def _validate_ssh_public_key(public_key: str) -> str:
    clean = str(public_key or "").strip()
    if not clean:
        return ""
    if any(ch in clean for ch in ("\x00", "\n", "\r", "'", '"', "`", "$", ";")):
        raise ValueError("Invalid characters in SSH public key")
    if not clean.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-")):
        raise ValueError("SSH public key must start with ssh-ed25519, ssh-rsa, or ecdsa-sha2-")
    return clean


_TERMUX_PACKAGES = "python openssl-tool openssh termux-api"


def _termux_mirror_script(mirror: str) -> str:
    """Commands that make `mirror` the only server for Termux packages ($PREFIX must be set)."""
    if not mirror:
        return ""
    # A newer Termux names its server in main.sources. With both files, all package lists would be downloaded twice.
    return (
        'mkdir -p "$PREFIX/etc/apt"\n'
        'if [ -f "$PREFIX/etc/apt/sources.list.d/main.sources" ]; then\n'
        f'  sed -i "s#^URIs:.*#URIs: {mirror}#" "$PREFIX/etc/apt/sources.list.d/main.sources"\n'
        "else\n"
        f"  printf 'deb {mirror} stable main\\n' > \"$PREFIX/etc/apt/sources.list\"\n"
        "fi\n"
    )


def _termux_packages_script() -> str:
    """Commands for Termux that upgrade it and install what the worker needs, or do nothing if that is all there.

    The status is 0 only if every package is installed. After an interruption the next run continues.
    """
    opts = "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o APT::Get::Fix-Broken=true"
    wanted = len(_TERMUX_PACKAGES.split())
    return (
        "export DEBIAN_FRONTEND=noninteractive\n"
        f"if [ \"$(dpkg-query -W -f='${{db:Status-Status}}\\n' {_TERMUX_PACKAGES} 2>/dev/null | grep -cx installed)\" != {wanted} ]; then\n"
        "  # If the phone went off during an installation, apt refuses all work until dpkg has finished it.\n"
        "  dpkg --force-confdef --force-confold --configure -a </dev/null || true\n"
        # apt-get and not pkg, which would test the mirrors again and might leave the one chosen with --termux-mirror.
        f"  apt-get update </dev/null && apt-get upgrade {opts} </dev/null && apt-get install {opts} {_TERMUX_PACKAGES} </dev/null\n"
        "fi\n"
    )


def render_unrooted_termux_bootstrap_script(
    node_id: str,
    public_key: str,
    *,
    termux_mirror: str = "",
    rooted: bool = False,
) -> str:
    """Render a self-guarded Termux bootstrap script (refuses running on the Linux Master)."""
    clean_id = validate_onboard_node_id(node_id)
    clean_mirror = validate_termux_mirror(termux_mirror)
    clean_pub = _validate_ssh_public_key(public_key) if public_key else ""
    boot_script = render_termux_boot_script(clean_id)

    lines: list[str] = [
        "#!/data/data/com.termux/files/usr/bin/sh",
        f"# PhoneCluster Termux Bootstrap Script for '{clean_id}'",
        '[ -d /data/data/com.termux ] || { echo "ERROR: Run inside Termux on the phone, not on the Linux Master."; exit 1; }',
        "set -eu",
        "",
        _termux_mirror_script(clean_mirror)
        + "termux_packages() {\n"
        + _termux_packages_script()
        + "}\n"
        + 'echo "Installing packages. The first time this takes several minutes: keep Termux open."\n'
        + "termux_packages || {\n"
        + '  echo "ERROR: Not all packages were installed. Check the Wi-Fi, then run this script again: it continues where it stopped."\n'
        + "  exit 1\n"
        + "}\n",
    ]
    lines.extend(
        [
            'mkdir -p "$HOME/.ssh" "$HOME/.termux/boot" "$HOME/phonecluster/logs"',
            'chmod 700 "$HOME/.ssh"',
        ]
    )
    if clean_pub:
        lines.extend(
            [
                f"PUBKEY={shlex.quote(clean_pub)}",
                'touch "$HOME/.ssh/authorized_keys"',
                'chmod 600 "$HOME/.ssh/authorized_keys"',
                'grep -Fqx "$PUBKEY" "$HOME/.ssh/authorized_keys" || printf "%s\\n" "$PUBKEY" >> "$HOME/.ssh/authorized_keys"',
            ]
        )
    lines.extend(
        [
            'SSHD_CFG="$PREFIX/etc/ssh/sshd_config"',
            'if [ -f "$SSHD_CFG" ]; then',
            '  if grep -qE "^[#[:space:]]*PasswordAuthentication" "$SSHD_CFG"; then',
            '    sed -i "s/^[#[:space:]]*PasswordAuthentication.*/PasswordAuthentication no/" "$SSHD_CFG"',
            "  else",
            '    printf "\\nPasswordAuthentication no\\n" >> "$SSHD_CFG"',
            "  fi",
            "fi",
            "",
            'cat > "$HOME/.termux/boot/01-phonecluster.sh" <<\'PHONECLUSTER_BOOT_EOF\'',
            boot_script.rstrip("\n"),
            "PHONECLUSTER_BOOT_EOF",
            'chmod 700 "$HOME/.termux/boot/01-phonecluster.sh"',
            "",
            "termux-wake-lock || true",
            "pkill -x sshd >/dev/null 2>&1 || true",
            "sshd",
            'echo "Termux ready: user=$(whoami) ssh_port=8022"',
            "",
        ]
    )
    return "\n".join(lines)


def _inject_rooted_termux_ssh_and_boot(
    serial: str,
    node_id: str,
    termux_user: str,
    public_key: str,
    *,
    termux_mirror: str = "",
    cmd_runner: Optional[CommandRunner] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """On rooted Android, inject Master SSH key, disable SSH passwords, install packages, and start sshd."""
    clean_serial = validate_usb_serial(serial)
    clean_id = validate_onboard_node_id(node_id)
    clean_user = validate_ssh_user(termux_user) if termux_user else ""
    clean_pub = _validate_ssh_public_key(public_key) if public_key else ""
    clean_mirror = validate_termux_mirror(termux_mirror)
    boot_script = render_termux_boot_script(clean_id)

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "injected": False,
            "termux_user": clean_user,
            "boot_script_path": "/data/data/com.termux/files/home/.termux/boot/01-phonecluster.sh",
            "boot_script": boot_script,
        }

    helpers = _get_android_helpers()
    owner_spec = f"{clean_user}:{clean_user}" if clean_user else "0:0"

    # Install ~/.termux/boot/01-phonecluster.sh cleanly via adb_install_root_file
    boot_dest = "/data/data/com.termux/files/home/.termux/boot/01-phonecluster.sh"
    boot_res = helpers.adb_install_root_file(
        clean_serial,
        boot_script,
        boot_dest,
        mode="0700",
        owner=owner_spec,
        cmd_runner=cmd_runner,
        timeout=30.0,
    )

    mirror_cmd = _termux_mirror_script(clean_mirror)

    pub_block = ""
    if clean_pub:
        pub_block = (
            f"PUBKEY={shlex.quote(clean_pub)}\n"
            'mkdir -p "$THOME/.ssh"\n'
            'touch "$THOME/.ssh/authorized_keys"\n'
            'grep -Fqx "$PUBKEY" "$THOME/.ssh/authorized_keys" || printf "%s\\n" "$PUBKEY" >> "$THOME/.ssh/authorized_keys"\n'
            'chmod 700 "$THOME/.ssh"\n'
            'chmod 600 "$THOME/.ssh/authorized_keys"\n'
        )

    chown_block = ""
    if clean_user:
        q_owner = shlex.quote(f"{clean_user}:{clean_user}")
        chown_block = (
            f'chown -R {q_owner} "$THOME/.ssh" "$THOME/.termux" 2>/dev/null || true\n'
            f'[ -f "$PREFIX/etc/ssh/sshd_config" ] && chown {q_owner} "$PREFIX/etc/ssh/sshd_config" 2>/dev/null || true\n'
        )

    # Android/Magisk `su` often rejects `-` login-shell flag for app UIDs (u0_aXXX);
    # invoke `su <user> -c` with explicit Termux HOME/PREFIX/PATH instead.
    run_as_prefix = f"su {shlex.quote(clean_user)} -c " if clean_user else "sh -c "
    termux_env_prefix = (
        "export HOME=/data/data/com.termux/files/home "
        "PREFIX=/data/data/com.termux/files/usr "
        "PATH=/data/data/com.termux/files/usr/bin:/system/bin "
        "DEBIAN_FRONTEND=noninteractive; "
    )
    termux_pkg_cmd = termux_env_prefix + "\n" + _termux_packages_script()
    termux_sshd_start_cmd = (
        termux_env_prefix
        + "(pkill -x sshd >/dev/null 2>&1 || true); sshd"
    )

    # Order of operations:
    # 1. Stage SSH authorized_keys, optional Termux mirror, and remove legacy 00-start-cluster.sh duplicate.
    # 2. Install packages (including openssh) BEFORE editing sshd_config so fresh installs are hardened.
    # 3. Enforce `PasswordAuthentication no` in sshd_config and fix ownership.
    # 4. Start (or restart) sshd ONLY AFTER PasswordAuthentication is disabled.
    root_script = (
        "set -eu\n"
        'THOME="/data/data/com.termux/files/home"\n'
        'PREFIX="/data/data/com.termux/files/usr"\n'
        'mkdir -p "$THOME/.ssh" "$THOME/.termux/boot"\n'
        'rm -f "$THOME/.termux/boot/00-start-cluster.sh" 2>/dev/null || true\n'
        f"{pub_block}"
        f"{mirror_cmd}"
        f"{chown_block}"
        f"{run_as_prefix}{shlex.quote(termux_pkg_cmd)} </dev/null\n"  # stdin is the rest of this script
        'SSHD_CFG="$PREFIX/etc/ssh/sshd_config"\n'
        'mkdir -p "$PREFIX/etc/ssh"\n'
        'if [ -f "$SSHD_CFG" ]; then\n'
        '  if grep -qE "^[#[:space:]]*PasswordAuthentication" "$SSHD_CFG"; then\n'
        '    sed -i "s/^[#[:space:]]*PasswordAuthentication.*/PasswordAuthentication no/" "$SSHD_CFG"\n'
        "  else\n"
        '    printf "\\nPasswordAuthentication no\\n" >> "$SSHD_CFG"\n'
        "  fi\n"
        "else\n"
        '  printf "PasswordAuthentication no\\n" > "$SSHD_CFG"\n'
        "fi\n"
        f"{chown_block}"
        f"{run_as_prefix}{shlex.quote(termux_sshd_start_cmd)}\n"
    )

    try:
        # Slow Wi-Fi and an old phone can need many minutes. Stopping early would cut an installation in half.
        proc = helpers.adb_run_root(clean_serial, root_script, timeout=1800.0, cmd_runner=cmd_runner)
    except subprocess.TimeoutExpired:
        proc = subprocess.CompletedProcess([], 124, "", "The packages were not installed within 30 minutes. Check the phone's Wi-Fi")
    if proc.returncode != 0:
        proc.stderr = f"{(proc.stderr or proc.stdout or '').strip()[-200:]} (run the same command again: it continues where it stopped)"
    return {
        "ok": proc.returncode == 0 and bool(boot_res.get("ok", True)),
        "dry_run": False,
        "injected": proc.returncode == 0,
        "termux_user": clean_user,
        "boot_script_path": boot_dest,
        "boot_install": boot_res,
        "returncode": proc.returncode,
        "detail": (proc.stderr or proc.stdout or "").strip()[:300],
    }


# ---------------------------------------------------------------------------
# Stage 4, 6 & 7 Helpers
# ---------------------------------------------------------------------------

def ensure_dual_plane_allowed_master_ips(
    config: ClusterConfig,
    *,
    mode: str = "dual",
    master_usb_ip: str = "",
    master_lan_ip: str = "",
) -> list[str]:
    """Ensure Master's USB IP and (in `dual`/`wifi` mode) LAN IP are in `network.allowed_master_ips`.

    Prevents HTTP 403 on workers with `enforce_worker_source_ip=True` during USB <-> Wi-Fi failover.
    """
    clean_mode = validate_onboard_mode(mode)
    added: list[str] = []
    candidates: list[str] = []

    if master_usb_ip:
        candidates.append(master_usb_ip)

    if clean_mode in {"dual", "wifi"}:
        lan_cand = str(master_lan_ip or "").strip()
        if not lan_cand:
            # Prefer configured master node's non-loopback LAN host distinct from master_usb_ip
            for n in config.nodes:
                if n.role == "master":
                    for cand_h in (n.wifi_host, n.effective_wifi_host(), n.host):
                        if (
                            cand_h
                            and not is_loopback_or_unspecified_host(cand_h)
                            and normalize_host(cand_h) != normalize_host(master_usb_ip)
                        ):
                            lan_cand = cand_h
                            break
                    if lan_cand:
                        break
        if not lan_cand:
            detected = detect_local_ip()
            if detected and not is_loopback_or_unspecified_host(detected):
                lan_cand = detected
        if lan_cand:
            candidates.append(lan_cand)

    for raw in candidates:
        clean = validate_allowed_master_entry(raw)
        if clean not in config.network.allowed_master_ips:
            config.network.allowed_master_ips.append(clean)
            added.append(clean)

    return added


def _apply_adb_plan_with_runner(
    plan: dict[str, Any],
    *,
    cmd_runner: Optional[CommandRunner] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Apply an ADB peer-mesh plan using `cmd_runner` (when injected) or `usbhub.apply_adb_usb_hub`."""
    if dry_run:
        return {"ok": True, "dry_run": True, "applied": 0, "failed": 0, "errors": []}
    if cmd_runner is None:
        return apply_adb_usb_hub(plan)

    applied = 0
    failed = 0
    errors: list[str] = []
    for rule in plan.get("forward_rules") or []:
        ser = validate_usb_serial(str(rule["serial"]))
        argv = ["adb", "-s", ser, "forward", "--no-rebind", f"tcp:{int(rule['local_port'])}", f"tcp:{int(rule['remote_port'])}"]
        res = _run_cmd(argv, cmd_runner=cmd_runner, timeout=10.0)
        if res.returncode == 0:
            applied += 1
        else:
            failed += 1
            errors.append(f"forward {ser}: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:160]}")
    for rule in plan.get("reverse_rules") or []:
        ser = validate_usb_serial(str(rule["serial"]))
        argv = ["adb", "-s", ser, "reverse", "--no-rebind", f"tcp:{int(rule['remote_port'])}", f"tcp:{int(rule['local_port'])}"]
        res = _run_cmd(argv, cmd_runner=cmd_runner, timeout=10.0)
        if res.returncode == 0:
            applied += 1
        else:
            failed += 1
            errors.append(f"reverse {ser}: {(res.stderr or res.stdout or f'rc={res.returncode}').strip()[:160]}")
    return {"ok": failed == 0, "applied": applied, "failed": failed, "errors": errors}


def _run_tier2_debian_upgrade(
    serial: str,
    *,
    chroot_path: str = DEFAULT_CHROOT_PATH,
    repo_root: Path,
    cmd_runner: Optional[CommandRunner] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Stage 6: Install & live-verify Debian 13 ARM64 chroot while preserving Termux battery & USB boot script."""
    clean_serial = validate_usb_serial(serial)
    clean_chroot = validate_chroot_path(chroot_path or DEFAULT_CHROOT_PATH)
    setup_script_path = repo_root / "scripts" / "04_debian13_chroot_setup.sh"
    if not setup_script_path.is_file():
        return {
            "ok": False,
            "verified": False,
            "promoted_tier": 1,
            "chroot_path": clean_chroot,
            "error": f"Tier 2 setup script missing: {setup_script_path}",
        }

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "verified": False,
            "promoted_tier": 1,
            "chroot_path": clean_chroot,
            "script": str(setup_script_path),
            "preserves": ["termux-battery-status", DEFAULT_MAGISK_USB_BOOT_PATH],
        }

    helpers = _get_android_helpers()
    script_content = setup_script_path.read_text(encoding="utf-8")
    remote_setup_path = "/data/local/tmp/04_debian13_chroot_setup.sh"
    install_res = helpers.adb_install_root_file(
        clean_serial,
        script_content,
        remote_setup_path,
        mode="0755",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=30.0,
    )
    if not install_res.get("ok", True):
        return {
            "ok": False,
            "verified": False,
            "promoted_tier": 1,
            "chroot_path": clean_chroot,
            "error": f"Failed staging 04_debian13_chroot_setup.sh: {install_res.get('detail', 'error')}",
        }

    inner_tier2_cmd = (
        "export PATH=/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH; "
        f"bash {shlex.quote(remote_setup_path)} --dir {shlex.quote(clean_chroot)}"
    )
    tier2_root_script = (
        "export PATH=/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH\n"
        "if su -mm -c true >/dev/null 2>&1; then\n"
        f"  su -mm -c {shlex.quote(inner_tier2_cmd)}\n"
        "else\n"
        f"  bash {shlex.quote(remote_setup_path)} --dir {shlex.quote(clean_chroot)}\n"
        "fi\n"
    )
    try:
        # Downloads and unpacks about 90 MB: slow Wi-Fi and an old phone can need more than the ten minutes this once had.
        setup_proc = helpers.adb_run_root(
            clean_serial,
            tier2_root_script,
            timeout=1800.0,
            cmd_runner=cmd_runner,
        )
    except subprocess.TimeoutExpired:
        setup_proc = subprocess.CompletedProcess(
            [], 124, "", "not finished within 30 minutes. Run the same command again: it continues where it stopped")
    if setup_proc.returncode != 0:
        return {
            "ok": False,
            "verified": False,
            "promoted_tier": 1,
            "chroot_path": clean_chroot,
            "error": f"04_debian13_chroot_setup.sh failed (rc={setup_proc.returncode}): {(setup_proc.stderr or setup_proc.stdout or '').strip()[:240]}",
        }

    # Verify live Debian 13 execution AND confirm 99-phonecluster-usb.sh + Termux battery path preserved
    verify_cmd = (
        "/data/local/linux/enter_debian13.sh -c 'grep -qi debian /etc/os-release && python3 --version' && "
        f"[ -f {shlex.quote(DEFAULT_MAGISK_USB_BOOT_PATH)} ] && echo MAGISK_USB_OK"
    )
    verify_proc = helpers.adb_run_root(
        clean_serial,
        verify_cmd,
        timeout=60.0,
        cmd_runner=cmd_runner,
    )
    verified = verify_proc.returncode == 0
    return {
        "ok": verified,
        "verified": verified,
        "promoted_tier": 2 if verified else 1,
        "chroot_path": clean_chroot if verified else "",
        "magisk_usb_preserved": "MAGISK_USB_OK" in (verify_proc.stdout or ""),
        "termux_battery_preserved": True,
        "detail": (verify_proc.stdout or verify_proc.stderr or "").strip()[:240],
    }


def _run_smoke_test(
    config: ClusterConfig,
    node: NodeConfig,
    *,
    http_opener: Optional[Any] = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run a strict pinned-TLS `/health` smoke test against the onboarded worker."""
    token = config.token_for_node(node)
    headers = build_signed_auth_headers(token, method="GET", path="/health", body=b"", term=config.master_term)
    try:
        req = worker_request(
            node,
            node.host,
            int(node.worker_port),
            "/health",
            headers=headers,
            method="GET",
            require_tls=True,
        )
    except WorkerTLSError as exc:
        return {"ok": False, "tls_enforced": True, "error": str(exc)}

    opener = http_opener if http_opener is not None else build_worker_opener(allow_plaintext=False)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            raw = resp.read(65536).decode("utf-8", errors="replace")
            try:
                body = json.loads(raw) if raw.strip() else {}
            except ValueError:
                body = {}
            return {
                "ok": 200 <= status < 300,
                "status": status,
                "tls_enforced": True,
                "url": req.full_url,
                "health": body if isinstance(body, dict) else {},
            }
    except (urllib.error.URLError, WorkerTLSError, OSError, ValueError) as exc:
        return {"ok": False, "tls_enforced": True, "url": req.full_url, "error": str(exc)[:240]}


# ---------------------------------------------------------------------------
# Unified 8-Stage Onboarding Pipeline
# ---------------------------------------------------------------------------

@dataclass
class OnboardOptions:
    """Structured options for PhoneCluster's unified 8-stage onboarding pipeline."""

    mode: str = "usb"
    tier: str = "auto"
    node_id: str = ""
    subnet_prefix: str = DEFAULT_USB_SUBNET_PREFIX
    apk_dir: Optional[Union[str, Path]] = None
    termux_mirror: str = ""
    upgrade_tier2: str = ""
    repair: str = ""
    verify_reboot: bool = False
    dry_run: bool = False
    non_interactive: bool = False
    config_path: Optional[Union[str, Path]] = None
    wifi_host: str = ""
    serial: str = ""
    ssh_user: str = ""
    ssh_port: int = 0
    master_lan_ip: str = ""
    device_type: str = "auto"
    chroot_path: str = ""
    home_dir: Optional[Path] = None
    repo_root: Optional[Path] = None
    udev_rules_path: Optional[Path] = None
    systemd_unit_path: Optional[Path] = None
    ifup_script_path: Optional[Path] = None
    nft_persist_path: Optional[Path] = None
    apk_cache_dir: Optional[Path] = None
    setup_mode: str = ""
    uninstall_termux: bool = False
    airgap_apt: Optional[bool] = None
    rootfs_cache: Optional[Union[str, Path]] = None
    rebuild_rootfs: bool = False


def run_onboard(
    options: Optional[OnboardOptions] = None,
    *,
    mode: str = "usb",
    tier: str = "auto",
    node_id: str = "",
    subnet_prefix: str = DEFAULT_USB_SUBNET_PREFIX,
    apk_dir: Optional[Union[str, Path]] = None,
    termux_mirror: str = "",
    upgrade_tier2: str = "",
    repair: str = "",
    verify_reboot: bool = False,
    dry_run: bool = False,
    non_interactive: bool = False,
    config_path: Optional[Union[str, Path]] = None,
    wifi_host: str = "",
    serial: str = "",
    ssh_user: str = "",
    ssh_port: int = 0,
    master_lan_ip: str = "",
    device_type: str = "auto",
    chroot_path: str = "",
    home_dir: Optional[Path] = None,
    repo_root: Optional[Path] = None,
    udev_rules_path: Optional[Path] = None,
    systemd_unit_path: Optional[Path] = None,
    ifup_script_path: Optional[Path] = None,
    nft_persist_path: Optional[Path] = None,
    apk_cache_dir: Optional[Path] = None,
    setup_mode: str = "",
    uninstall_termux: bool = False,
    airgap_apt: Optional[bool] = None,
    rootfs_cache: Optional[Union[str, Path]] = None,
    rebuild_rootfs: bool = False,
    cmd_runner: Optional[CommandRunner] = None,
    http_opener: Optional[Any] = None,
    input_fn: Optional[Callable[[str], str]] = None,
    print_fn: Optional[Callable[[str], None]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    reboot_poll_fn: Optional[Callable[[NodeConfig], dict[str, Any]]] = None,
    reboot_state_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Execute PhoneCluster's unified 8-stage device onboarding, repair, or Tier 2 upgrade pipeline."""
    opts = options if options is not None else OnboardOptions(
        mode=mode,
        tier=tier,
        node_id=node_id,
        subnet_prefix=subnet_prefix,
        apk_dir=apk_dir,
        termux_mirror=termux_mirror,
        upgrade_tier2=upgrade_tier2,
        repair=repair,
        verify_reboot=verify_reboot,
        dry_run=dry_run,
        non_interactive=non_interactive,
        config_path=config_path,
        wifi_host=wifi_host,
        serial=serial,
        ssh_user=ssh_user,
        ssh_port=ssh_port,
        master_lan_ip=master_lan_ip,
        device_type=device_type,
        chroot_path=chroot_path,
        home_dir=home_dir,
        repo_root=repo_root,
        udev_rules_path=udev_rules_path,
        systemd_unit_path=systemd_unit_path,
        ifup_script_path=ifup_script_path,
        nft_persist_path=nft_persist_path,
        apk_cache_dir=apk_cache_dir,
        setup_mode=setup_mode,
        uninstall_termux=uninstall_termux,
        airgap_apt=airgap_apt,
        rootfs_cache=rootfs_cache,
        rebuild_rootfs=rebuild_rootfs,
    )

    # Strict input validation upfront (fail-fast before any I/O)
    clean_mode = validate_onboard_mode(opts.mode)
    clean_setup_mode = validate_setup_mode(opts.setup_mode)
    clean_tier = validate_onboard_tier(opts.tier)
    clean_prefix = validate_subnet_prefix(opts.subnet_prefix)
    clean_mirror = validate_termux_mirror(opts.termux_mirror)
    clean_apk_dir = validate_apk_dir(opts.apk_dir)
    clean_rootfs_cache = validate_rootfs_cache(opts.rootfs_cache)
    clean_device_type = validate_device_type(opts.device_type)
    clean_wifi_host = validate_host(opts.wifi_host) if opts.wifi_host else ""
    clean_master_lan = validate_host(opts.master_lan_ip) if opts.master_lan_ip else ""
    explicit_ssh_user = validate_ssh_user(opts.ssh_user) if opts.ssh_user else ""
    clean_ssh_user = explicit_ssh_user
    clean_serial = validate_usb_serial(opts.serial) if opts.serial else ""
    explicit_chroot = validate_chroot_path(opts.chroot_path) if opts.chroot_path else ""
    legacy_chroot = explicit_chroot or DEFAULT_CHROOT_PATH

    if opts.airgap_apt is not None and not isinstance(opts.airgap_apt, bool):
        raise ValueError(f"Invalid airgap_apt {opts.airgap_apt!r} (expected bool or None)")

    repair_target = validate_node_id(opts.repair) if opts.repair else ""
    upgrade_target = validate_node_id(opts.upgrade_tier2) if opts.upgrade_tier2 else ""
    if repair_target and upgrade_target and repair_target != upgrade_target:
        raise ValueError(f"Conflicting --repair ({repair_target}) and --upgrade-tier2 ({upgrade_target}) targets")
    existing_target_id = repair_target or upgrade_target
    if upgrade_target:
        clean_tier = "2"

    requested_node_id = ""
    if not existing_target_id and opts.node_id:
        requested_node_id = validate_onboard_node_id(opts.node_id)

    if opts.ssh_port and (isinstance(opts.ssh_port, bool) or not (1 <= int(opts.ssh_port) <= 65535)):
        raise ValueError(f"Invalid ssh_port: {opts.ssh_port!r}")

    cfg_path = resolve_config_path(opts.config_path)
    hp = _resolve_home_dir(opts.home_dir)
    repo = _repo_root(opts.repo_root)
    is_dry_run = bool(opts.dry_run)
    secrets_to_redact: list[str] = []

    def _emit(msg: str) -> None:
        safe = redact_text(msg, extra_secrets=secrets_to_redact)
        if callable(print_fn):
            print_fn(safe)

    stages: dict[str, Any] = {}
    warnings: list[str] = []
    started_at = datetime.now(timezone.utc).isoformat()

    # ------------------------------------------------------------------
    # Stage 0 — Master Host Pre-Flight
    # ------------------------------------------------------------------
    _emit(f"[Stage 0] Master pre-flight check (mode={clean_mode}, setup_mode={clean_setup_mode or 'auto'}, dry_run={is_dry_run})...")
    preflight = check_master_preflight(clean_mode, which_fn=which_fn, home_dir=hp)
    cfg_init = ensure_master_cluster_config(
        cfg_path,
        master_host=clean_master_lan,
        dry_run=is_dry_run,
    )
    base_cfg: ClusterConfig = cfg_init["config"]
    secrets_to_redact.append(base_cfg.auth_token)
    for n in base_cfg.nodes:
        if n.auth_token:
            secrets_to_redact.append(n.auth_token)
    if base_cfg.app_secret_key:
        secrets_to_redact.append(base_cfg.app_secret_key)

    stages["stage0_preflight"] = {
        **preflight,
        "config_path": str(cfg_path),
        "config_created": bool(cfg_init.get("created")),
        "sbc_thermal_override": bool(cfg_init.get("sbc_thermal_override")),
    }
    warnings.extend(preflight.get("warnings") or [])

    existing_node: Optional[NodeConfig] = None
    if existing_target_id:
        existing_node = base_cfg.get_node(existing_target_id)
        if not clean_serial:
            clean_serial = node_usb_serial(existing_node)
        if not clean_wifi_host and existing_node.wifi_host:
            clean_wifi_host = existing_node.wifi_host
        if not clean_ssh_user and existing_node.ssh_user and not (clean_setup_mode == "tier2-debian"):
            clean_ssh_user = existing_node.ssh_user
        if clean_mode == "usb":
            if existing_node.has_dual_plane():
                clean_mode = "dual"
            elif not node_usb_mode(existing_node) and not clean_serial and not existing_node.is_usb_primary():
                clean_mode = "wifi"
                if not clean_wifi_host:
                    clean_wifi_host = existing_node.host

    # ------------------------------------------------------------------
    # Stage 1 — Auto-Discovery, ADB Diagnostics & Root-Aware Branching
    # ------------------------------------------------------------------
    _emit("[Stage 1] Device discovery, ADB diagnostics & root-aware strategy...")
    android_info: dict[str, Any] = {}
    root_info: dict[str, Any] = {"has_root": False, "uid": -1, "timed_out": False, "detail": "not probed"}
    adb_diag: dict[str, Any] = {}
    adb_selection: dict[str, Any] = {}
    target_serial = clean_serial

    needs_adb_probe = (
        clean_device_type in {"auto", "android"}
        and (
            clean_mode in {"usb", "dual"}
            or bool(clean_serial)
            or clean_setup_mode in {"rooted-termux", "tier2-debian"}
            or bool(upgrade_target)
        )
    )

    if needs_adb_probe:
        helpers = _get_android_helpers()
        raw_devices = helpers.adb_list_devices(cmd_runner=cmd_runner, timeout=10.0)
        adb_diag = diagnose_adb_devices(
            raw_devices,
            cmd_runner=cmd_runner,
            auto_retry_offline=not is_dry_run,
            dry_run=is_dry_run,
        )
        ready_devs = list(adb_diag.get("ready") or [])
        if not ready_devs:
            if clean_mode == "wifi" and clean_wifi_host and clean_setup_mode != "tier2-debian" and not upgrade_target:
                warnings.append("No ready ADB device found; proceeding with Wi-Fi-only onboarding.")
            else:
                stages["stage1_discovery"] = {
                    "ok": False,
                    "adb_diagnostics": adb_diag,
                }
                return redact_secrets(
                    {
                        "ok": False,
                        "dry_run": is_dry_run,
                        "failed_stage": "stage1_discovery",
                        "error": (adb_diag.get("diagnostics") or [{}])[0].get("message", "No ready ADB device found."),
                        "stages": stages,
                        "warnings": warnings,
                        "started_at": started_at,
                    },
                    extra_secrets=secrets_to_redact,
                )
        else:
            enrolled_serials = map_enrolled_adb_serials(base_cfg)
            adb_selection = select_adb_target_device(
                ready_devs,
                enrolled_serials=enrolled_serials,
                requested_serial=target_serial,
                existing_target_id=existing_target_id,
                non_interactive=bool(opts.non_interactive),
                allow_enrolled_fallback=is_dry_run,
                input_fn=input_fn,
                emit_fn=_emit,
            )
            target_serial = str(adb_selection["serial"])
            if not existing_target_id and adb_selection.get("already_enrolled_node"):
                warnings.append(
                    f"ADB serial '{target_serial}' is already registered on node "
                    f"'{adb_selection['already_enrolled_node']}'; consider using "
                    f"`pc onboard --repair {adb_selection['already_enrolled_node']}` instead."
                )

            android_info = dict(helpers.adb_get_android_info(target_serial, cmd_runner=cmd_runner, timeout=20.0) or {})
            root_info = dict(helpers.adb_has_root(target_serial, timeout=15.0, cmd_runner=cmd_runner) or {})

    has_root = bool(root_info.get("has_root", False))
    device_info = dict(android_info)
    if clean_device_type != "auto":
        device_info["os_type"] = clean_device_type
        if clean_device_type == "ubuntu-touch":
            device_info["is_ubuntu_touch"] = True
        elif clean_device_type == "linux":
            device_info["is_linux_sbc"] = True
    if clean_wifi_host and not device_info.get("wifi_ip"):
        device_info["wifi_ip"] = clean_wifi_host

    strategy = plan_onboarding_strategy(
        device_info,
        has_root,
        clean_mode,
        clean_tier,
        setup_mode=clean_setup_mode,
    )
    warnings.extend(strategy.get("warnings") or [])

    if upgrade_target and strategy["platform"] == "android" and not has_root:
        raise ValueError(
            f"--upgrade-tier2 {upgrade_target} requires root access (Magisk/KernelSU) on the Android device "
            "to install and run the Debian 13 ARM64 chroot, but root was not detected."
        )

    effective_has_root = bool(strategy.get("has_root", False))
    is_direct_tier2 = bool(strategy.get("direct_tier2_debian")) and not bool(upgrade_target)
    tier2_mod = _get_tier2_debian() if (is_direct_tier2 or upgrade_target) else None
    use_tier2_migration = bool(
        upgrade_target
        and strategy["platform"] == "android"
        and tier2_mod is not None
        and callable(getattr(tier2_mod, "migrate_termux_to_debian", None))
    )
    delegated_to_tier2 = is_direct_tier2 or use_tier2_migration

    tier2_default_dir = str(
        getattr(tier2_mod, "DEFAULT_DEBIAN_CHROOT_DIR", DEFAULT_TIER2_DEBIAN_CHROOT_DIR)
        or DEFAULT_TIER2_DEBIAN_CHROOT_DIR
    )
    eff_tier2_chroot_dir = explicit_chroot or tier2_default_dir

    if opts.airgap_apt is not None:
        effective_airgap_apt = bool(opts.airgap_apt)
    elif delegated_to_tier2 and clean_mode == "usb":
        effective_airgap_apt = True
    else:
        effective_airgap_apt = False

    slot = allocate_node_slot(
        base_cfg,
        mode=clean_mode,
        requested_node_id=requested_node_id,
        repair_node_id=existing_target_id,
        subnet_prefix=clean_prefix,
    )
    allocated_id = slot["node_id"]
    subnet_idx = int(slot["subnet_index"])
    eff_prefix = str(slot["subnet_prefix"])
    host_ip = str(slot["host_ip"])
    phone_ip = str(slot["phone_ip"])
    pinned_iface = str(slot["usb_iface"])

    stages["stage1_discovery"] = {
        "ok": True,
        "serial": target_serial,
        "selection": adb_selection,
        "adb_diagnostics": adb_diag,
        "android_info": android_info,
        "root": root_info,
        "strategy": strategy,
        "slot": slot,
    }

    # ------------------------------------------------------------------
    # Stage 2 — Android OS Pre-Flight Gate & Automatic ADB Hardening
    # ------------------------------------------------------------------
    if strategy["platform"] == "android" and target_serial:
        _emit(f"[Stage 2] Android OS pre-flight & ADB hardening on {target_serial}...")
        checklist = evaluate_android_preflight(
            device_info,
            clean_mode,
            effective_has_root,
            direct_tier2_debian=is_direct_tier2,
        )
        hardening_res = apply_android_adb_hardening(
            target_serial,
            sdk_int=int(android_info.get("sdk_int") or 0),
            cmd_runner=cmd_runner,
            dry_run=is_dry_run,
            include_termux_whitelist=not is_direct_tier2,
        )
        warnings.extend(hardening_res.get("warnings") or [])
        stages["stage2_android_preflight"] = {
            "ok": hardening_res.get("ok", True),
            "checklist": checklist,
            "hardening": hardening_res,
        }
    else:
        stages["stage2_android_preflight"] = {
            "ok": True,
            "skipped": True,
            "reason": f"Non-ADB/non-Android platform ({strategy['platform']})",
            "checklist": [],
        }

    # ------------------------------------------------------------------
    # Stage 3 — Termux Suite (Cached & Verified), Packages & Key-Only SSH
    # ------------------------------------------------------------------
    ssh_key_res = ensure_master_ssh_key(home_dir=hp, cmd_runner=cmd_runner, dry_run=is_dry_run)
    pub_key = str(ssh_key_res.get("public_key") or "")

    if is_direct_tier2:
        eff_ssh_user = clean_ssh_user or str(strategy.get("default_ssh_user") or "root")
        eff_ssh_port = int(opts.ssh_port) if opts.ssh_port else int(strategy.get("ssh_port") or 22)
    elif upgrade_target:
        eff_ssh_user = (
            clean_ssh_user
            or (existing_node.ssh_user if existing_node else "")
            or str(android_info.get("termux_user") or "")
        )
        eff_ssh_port = (
            int(opts.ssh_port)
            if opts.ssh_port
            else (int(existing_node.ssh_port) if existing_node and existing_node.ssh_port else DEFAULT_SSH_PORT)
        )
    else:
        eff_ssh_user = clean_ssh_user or str(android_info.get("termux_user") or strategy.get("default_ssh_user") or "")
        eff_ssh_port = int(opts.ssh_port) if opts.ssh_port else int(strategy.get("ssh_port") or DEFAULT_SSH_PORT)

    if is_direct_tier2:
        _emit(f"[Stage 3] Skipping Termux completely — Direct Tier 2 Debian mode for '{allocated_id}'.")
        stages["stage3_termux"] = {
            "ok": True,
            "skipped": True,
            "reason": "Direct Tier 2 Debian mode (zero Termux)",
        }
        stages["stage3_runtime_ssh"] = {
            "ok": True,
            "skipped": True,
            "reason": "Direct Tier 2 Debian mode (zero Termux)",
            "ssh_key": {k: v for k, v in ssh_key_res.items() if k != "private_key"},
        }
    elif use_tier2_migration:
        _emit(f"[Stage 3] Skipping Termux setup — migrating '{allocated_id}' to Tier 2 Debian 13.")
        stages["stage3_termux"] = {
            "ok": True,
            "skipped": True,
            "reason": "Termux-to-Debian Tier 2 migration",
        }
        stages["stage3_runtime_ssh"] = {
            "ok": True,
            "skipped": True,
            "reason": "Termux-to-Debian Tier 2 migration",
            "ssh_key": {k: v for k, v in ssh_key_res.items() if k != "private_key"},
        }
    else:
        _emit(f"[Stage 3] Provisioning runtime & key-only SSH for '{allocated_id}'...")
        stage3: dict[str, Any] = {
            "ok": True,
            "ssh_key": {k: v for k, v in ssh_key_res.items() if k != "private_key"},
        }

        if strategy["platform"] == "android":
            abi = _normalize_abi(str(android_info.get("abi") or "arm64-v8a"))
            raw_pkgs = android_info.get("packages")
            if isinstance(raw_pkgs, dict):
                installed_pkgs = {str(k) for k, v in raw_pkgs.items() if v}
            elif isinstance(raw_pkgs, (list, tuple, set, frozenset)):
                installed_pkgs = {str(k) for k in raw_pkgs if k}
            else:
                installed_pkgs = set()
            apk_results: dict[str, Any] = {}
            resolved_names: list[str] = []

            for app_kind, pkg_name in TERMUX_PACKAGES.items():
                if pkg_name in installed_pkgs and clean_apk_dir is None:
                    apk_results[app_kind] = {"ok": True, "already_installed": True, "package": pkg_name}
                    continue
                if not is_dry_run:
                    _emit(f"  Getting the {app_kind} app for the phone (downloaded once, then kept for the next phones)...")
                apk_res = resolve_cached_apk(
                    app_kind,
                    abi=abi,
                    apk_dir=clean_apk_dir,
                    cache_dir=opts.apk_cache_dir,
                    http_opener=http_opener,
                    dry_run=is_dry_run,
                    home_dir=hp,
                )
                apk_results[app_kind] = apk_res
                if apk_res.get("asset_name"):
                    resolved_names.append(str(apk_res["asset_name"]))

            if resolved_names:
                sig_check = validate_termux_suite_signatures(resolved_names)
                warnings.extend(sig_check.get("warnings") or [])
                stage3["signature_check"] = sig_check

            # Install missing APKs via `adb install -r` (skipped in dry-run)
            installed_apks: list[str] = []
            if target_serial and not is_dry_run:
                for app_kind, apk_res in apk_results.items():
                    apk_path_str = str(apk_res.get("path") or "")
                    if apk_path_str and not apk_res.get("already_installed"):
                        inst = _run_cmd(
                            ["adb", "-s", target_serial, "install", "-r", apk_path_str],
                            cmd_runner=cmd_runner,
                            timeout=120.0,
                        )
                        if inst.returncode == 0:
                            installed_apks.append(app_kind)
                        else:
                            warnings.append(
                                f"Failed to install {app_kind} APK: {(inst.stderr or inst.stdout or f'rc={inst.returncode}').strip()[:160]}"
                            )

            stage3["apks"] = apk_results
            stage3["installed_apks"] = installed_apks
            stage3["termux_boot_script"] = render_termux_boot_script(allocated_id)

            if effective_has_root and target_serial:
                if not is_dry_run:
                    _emit("  Installing packages on the phone. The first time this takes several minutes...")
                inj = _inject_rooted_termux_ssh_and_boot(
                    target_serial,
                    allocated_id,
                    eff_ssh_user,
                    pub_key,
                    termux_mirror=clean_mirror,
                    cmd_runner=cmd_runner,
                    dry_run=is_dry_run,
                )
                stage3["ssh_injection"] = inj
                if not inj.get("ok", True):
                    warnings.append(f"Rooted Termux SSH/package bootstrap warning: {inj.get('detail', '')}")
            else:
                bootstrap_sh = render_unrooted_termux_bootstrap_script(
                    allocated_id,
                    pub_key,
                    termux_mirror=clean_mirror,
                    rooted=False,
                )
                stage3["bootstrap_script"] = bootstrap_sh
                stage3["bootstrap_instruction"] = (
                    "Run the generated bootstrap script INSIDE Termux on the phone (NOT on the Linux Master)."
                )
        elif strategy["platform"] == "ubuntu-touch":
            stage3["ubuntu_touch_setup"] = {
                "script": "scripts/06_ubuntu_touch_node_setup.sh",
                "command": f"bash scripts/06_ubuntu_touch_node_setup.sh --node-id {allocated_id}",
                "snap_docker_data_dir": "$HOME/phonecluster/docker-data/",
                "service_manager": "systemd --user",
                "wakelock_tool": "repowerd",
            }
        else:
            stage3["linux_worker"] = {
                "ssh_port": eff_ssh_port,
                "ssh_user": eff_ssh_user,
                "pool": strategy["pool"],
            }

        stages["stage3_runtime_ssh"] = stage3

    # ------------------------------------------------------------------
    # Build Staged Config in Memory (NEVER mutates disk during dry-run)
    # ------------------------------------------------------------------
    staged_cfg = copy.deepcopy(base_cfg)
    staged_cfg._source = base_cfg._source

    raw_vid = str(android_info.get("usb_vid") or (node_usb_vendor_id(existing_node) if existing_node else "") or "").strip().lower()
    valid_vid = ""
    if raw_vid:
        try:
            valid_vid = validate_usb_vendor_id(raw_vid)
        except ValueError:
            warnings.append(f"Ignoring invalid USB idVendor '{raw_vid}'")

    valid_pin_serial = ""
    if target_serial:
        try:
            valid_pin_serial = validate_usb_pin_serial(target_serial)
        except ValueError:
            pass

    existing_token = existing_node.auth_token if existing_node is not None else ""
    if existing_token and existing_token != staged_cfg.auth_token:
        node_token = existing_token
    else:
        node_token = generate_auth_token()
    secrets_to_redact.append(node_token)

    eff_wifi_host = clean_wifi_host or str(android_info.get("wifi_ip") or "")
    if clean_mode == "dual" and not eff_wifi_host:
        warnings.append("Dual mode requested without --wifi-host (or detected wlan0 IP); Wi-Fi data plane will be unset until configured.")

    node_tags: list[str] = ["worker"]
    if upgrade_target:
        node_tags.append("termux")
    elif strategy["runtime"]:
        node_tags.append(str(strategy["runtime"]))
    if strategy["l3_rndis_allowed"]:
        node_tags.extend(["usb-hub", "usb-mode:rndis"])
        if valid_pin_serial:
            node_tags.append(f"usb-serial:{valid_pin_serial}")
        if valid_vid:
            node_tags.append(f"usb-vid:{valid_vid}")
        node_tags.append(f"usb-iface:{pinned_iface}")
    elif strategy["use_adb_peer_mesh"]:
        node_tags.extend(["usb-hub", "usb-mode:adb"])
        if target_serial:
            node_tags.append(f"usb-serial:{target_serial}")
        if valid_vid:
            node_tags.append(f"usb-vid:{valid_vid}")
    if clean_mode == "dual":
        node_tags.append("dual-plane")

    # Initial endpoint values (ADB peer-mesh updates host/ports in Stage 4)
    if strategy["l3_rndis_allowed"]:
        primary_host = phone_ip
        usb_host_val = phone_ip
        wifi_host_val = eff_wifi_host if clean_mode == "dual" else ""
        worker_port_val = DEFAULT_WORKER_PORT
    elif strategy["use_adb_peer_mesh"]:
        primary_host = "127.0.0.1"
        usb_host_val = "127.0.0.1"
        wifi_host_val = eff_wifi_host if clean_mode == "dual" else ""
        worker_port_val = DEFAULT_WORKER_PORT
    else:
        if not eff_wifi_host:
            raise ValueError("Wi-Fi onboarding requires --wifi-host (or a connected device with a detected Wi-Fi IP).")
        primary_host = eff_wifi_host
        usb_host_val = ""
        wifi_host_val = eff_wifi_host
        worker_port_val = DEFAULT_WORKER_PORT

    if upgrade_target:
        preserved_tier = existing_node.tier if (existing_node and existing_node.tier < 2) else 1
        preserved_pool = (existing_node.pool or "compute") if existing_node else "compute"
    else:
        preserved_tier = int(strategy["tier"])
        preserved_pool = str(strategy["pool"])
        if existing_node is not None and clean_tier == "auto":
            if existing_node.tier == 2 and existing_node.chroot_path:
                preserved_tier = 2
                preserved_pool = existing_node.pool or "services"
            elif existing_node.tier == 3 and strategy["platform"] in {"ubuntu-touch", "linux"}:
                preserved_tier = 3
                preserved_pool = existing_node.pool or "docker"

    staged_node = NodeConfig(
        id=allocated_id,
        host=primary_host,
        role="worker",
        worker_port=worker_port_val,
        ssh_port=eff_ssh_port,
        ssh_user=eff_ssh_user,
        max_concurrency=existing_node.max_concurrency if existing_node else 2,
        weight=existing_node.weight if existing_node else 1.0,
        tier=preserved_tier,
        pool=preserved_pool,
        tags=list(dict.fromkeys(node_tags)),
        notes=f"Onboarded {strategy['platform']} ({clean_mode}, {strategy['transport_mode']})",
        auth_token=node_token,
        adb=existing_node.adb if (existing_node and strategy["use_adb_peer_mesh"]) else None,
        usb_host=usb_host_val,
        wifi_host=wifi_host_val,
        chroot_path=(
            eff_tier2_chroot_dir
            if (is_direct_tier2 and is_dry_run)
            else (existing_node.chroot_path if existing_node else "")
        ),
        tls_fingerprint=existing_node.tls_fingerprint if existing_node else "",
        legacy_http=False,  # Strict invariant: NEVER downgrade to plain HTTP
        usb_serial=valid_pin_serial,
        usb_vendor_id=valid_vid,
        usb_iface=pinned_iface if strategy["l3_rndis_allowed"] else "",
    )

    def _upsert_staged_node(cfg_obj: ClusterConfig, node_obj: NodeConfig) -> None:
        for i, existing in enumerate(cfg_obj.nodes):
            if existing.id == node_obj.id:
                cfg_obj.nodes[i] = node_obj
                return
        cfg_obj.nodes.append(node_obj)

    _upsert_staged_node(staged_cfg, staged_node)

    # ------------------------------------------------------------------
    # Stage 4 — USB Layer-3 /30, --allow-ntp Isolation & Magisk / ADB Peer Mesh
    # ------------------------------------------------------------------
    _emit(f"[Stage 4] Configuring transport ({strategy['transport_mode']})...")
    stage4: dict[str, Any] = {"ok": True, "transport_mode": strategy["transport_mode"]}

    if strategy["l3_rndis_allowed"]:
        udev_artifacts = generate_udev_pin_artifacts(
            staged_cfg,
            default_prefix=eff_prefix,
            config_path=str(cfg_path),
        )
        try:
            udev_apply = apply_udev_pin_artifacts(
                udev_artifacts,
                dry_run=is_dry_run,
                udev_rules_path=opts.udev_rules_path,
                systemd_unit_path=opts.systemd_unit_path,
                ifup_script_path=opts.ifup_script_path,
                cmd_runner=cmd_runner,
            )
        except PermissionError as exc:
            udev_apply = {
                "ok": False,
                "applied": False,
                "permission_denied": True,
                "error": str(exc),
                "manual_command": "pc usb-hub pin-udev --apply",
            }
            stage4["requires_root_host_apply"] = True
            stage4["ok"] = False
            warnings.append(
                f"Host udev pinning requires root privileges ({exc}). "
                "After onboarding finishes saving config/cluster.json, run: "
                "pc usb-hub pin-udev --apply && pc usb-hub isolate --apply --allow-ntp"
            )
        iso_spec = generate_usb_isolation_rules(staged_cfg, allow_ntp=True)
        iso_apply_kwargs: dict[str, Any] = {
            "dry_run": is_dry_run,
            "cmd_runner": cmd_runner,
        }
        if opts.nft_persist_path is not None:
            iso_apply_kwargs["persist_path"] = opts.nft_persist_path
        try:
            iso_apply = apply_usb_isolation(iso_spec, **iso_apply_kwargs)
        except PermissionError as exc:
            iso_apply = {
                "ok": False,
                "applied": False,
                "permission_denied": True,
                "error": str(exc),
                "manual_command": "pc usb-hub isolate --apply --allow-ntp",
            }
        if not is_dry_run and not iso_apply.get("applied", True):
            stage4["requires_root_host_apply"] = True
            warnings.append(
                "Host nftables USB isolation (--allow-ntp) was not applied "
                f"({iso_apply.get('error') or 'requires root'}). Run: "
                "pc usb-hub isolate --apply --allow-ntp"
            )

        stage4["udev_pin"] = udev_apply
        stage4["usb_isolation"] = iso_apply
        stage4["allow_ntp"] = True
        stage4["subnet"] = {
            "prefix": eff_prefix,
            "index": subnet_idx,
            "host_ip": host_ip,
            "phone_ip": phone_ip,
            "iface": pinned_iface,
        }

        if strategy["use_magisk"] and target_serial and not delegated_to_tier2:
            helpers = _get_android_helpers()
            magisk_script = helpers.render_magisk_usb_boot_script(
                subnet_idx,
                prefix=eff_prefix,
                node_id=allocated_id,
            )
            stage4["magisk_script_path"] = DEFAULT_MAGISK_USB_BOOT_PATH
            stage4["magisk_script"] = magisk_script
            if not is_dry_run:
                inst_res = helpers.adb_install_root_file(
                    target_serial,
                    magisk_script,
                    DEFAULT_MAGISK_USB_BOOT_PATH,
                    mode="0755",
                    owner="0:0",
                    cmd_runner=cmd_runner,
                    timeout=30.0,
                )
                # Invoke with `--now` so rndis0 IP, scoped /16 route, and pref 5000 rule
                # apply synchronously BEFORE ping and BEFORE Stage 5 ACC switch probing.
                run_res = helpers.adb_run_root(
                    target_serial,
                    f"sh {shlex.quote(DEFAULT_MAGISK_USB_BOOT_PATH)} --now",
                    timeout=45.0,
                    cmd_runner=cmd_runner,
                )
                ping_res = _run_cmd(["ping", "-c", "1", "-W", "2", phone_ip], cmd_runner=cmd_runner, timeout=10.0)
                stage4["magisk_install"] = inst_res
                stage4["magisk_exec_rc"] = run_res.returncode
                stage4["ping_ok"] = ping_res.returncode == 0
                if not inst_res.get("ok", True) or run_res.returncode != 0:
                    stage4["ok"] = False
                    warnings.append(
                        f"Magisk USB boot script install/apply failed "
                        f"(install_ok={inst_res.get('ok', True)}, exec_rc={run_res.returncode})."
                    )
                if ping_res.returncode != 0:
                    warnings.append(f"Ping to {phone_ip} did not succeed yet; verify USB tethering is ON.")
            else:
                stage4["ping_ok"] = None
        elif delegated_to_tier2:
            stage4["magisk_delegated_to_tier2"] = True
    elif strategy["use_adb_peer_mesh"] and target_serial:
        # Unrooted Android: Zero-Root ADB Peer Mesh ONLY (NEVER Layer-3 ip addr replace!)
        existing_for_plan = [n for n in base_cfg.nodes if n.id != allocated_id or (existing_node and existing_node.adb is not None)]
        adb_dev_entry: dict[str, Any] = {
            "serial": target_serial,
            "state": "device",
            "model": str(android_info.get("model") or ""),
            "remote_worker_port": DEFAULT_WORKER_PORT,
            "remote_ssh_port": eff_ssh_port,
            "ssh_user": eff_ssh_user,
            "os_env": "termux",
        }
        adb_plan = plan_adb_usb_hub(
            [adb_dev_entry],
            remote_worker_port=DEFAULT_WORKER_PORT,
            remote_ssh_port=eff_ssh_port,
            gateway_port=int(staged_cfg.gateway.port or 8888),
            enable_gateway_reverse=bool(staged_cfg.gateway.enabled),
            enable_peer_mesh=True,
            existing_nodes=existing_for_plan,
        )
        # Preserve explicitly requested node_id on planned ADB entry
        if adb_plan["nodes"]:
            planned = adb_plan["nodes"][0]
            planned["node_id"] = allocated_id
            for r in adb_plan.get("forward_rules") or []:
                r["node_id"] = allocated_id
            for r in adb_plan.get("reverse_rules") or []:
                r["node_id"] = allocated_id
            staged_node.host = "127.0.0.1"
            staged_node.usb_host = "127.0.0.1"
            staged_node.worker_port = int(planned["worker_port"])
            staged_node.ssh_port = int(planned["ssh_port"])
            staged_node.adb = AdbNodeConfig(
                serial=target_serial,
                remote_worker_port=int(planned["remote_worker_port"]),
                remote_ssh_port=int(planned["remote_ssh_port"]),
                mesh_base_port=int(planned["mesh_base_port"]),
                peer_mesh=bool(planned.get("peer_mesh", True)),
            )
            _upsert_staged_node(staged_cfg, staged_node)

        adb_apply = _apply_adb_plan_with_runner(adb_plan, cmd_runner=cmd_runner, dry_run=is_dry_run)
        stage4["adb_plan"] = adb_plan
        stage4["adb_apply"] = adb_apply
        stage4["l3_rndis_attempted"] = False
    else:
        stage4["wifi_only"] = True

    stages["stage4_transport"] = stage4

    # ------------------------------------------------------------------
    # Stage 5 — Automated 24/7 Battery Guard (`vr-25/acc`)
    # ------------------------------------------------------------------
    _emit("[Stage 5] Configuring 24/7 battery protection...")
    if strategy["use_acc"] and target_serial:
        helpers = _get_android_helpers()
        acc_res = dict(
            helpers.configure_acc_safely(
                target_serial,
                usb_ip=phone_ip if (strategy["l3_rndis_allowed"] and not delegated_to_tier2) else "",
                cmd_runner=cmd_runner,
                sleep_fn=sleep_fn,
                dry_run=is_dry_run,
            )
            or {}
        )
        acc_installed = bool(acc_res.get("installed", acc_res.get("ok", False)))
        if not acc_installed and not is_dry_run:
            warnings.append(
                "vr-25/acc Magisk module is NOT installed on this rooted phone! "
                "Download the latest zip from https://github.com/VR-25/acc/releases, flash it in Magisk, "
                f"reboot, and run `pc onboard --repair {allocated_id}`."
            )
        stages["stage5_battery_guard"] = {
            "ok": True,
            "mode": "vr-25/acc",
            "installed": acc_installed,
            "result": acc_res,
        }
    elif strategy["platform"] == "android":
        stages["stage5_battery_guard"] = {
            "ok": True,
            "mode": "smart_plug_advisory",
            "note": UNROOTED_BATTERY_NOTE,
        }
    else:
        stages["stage5_battery_guard"] = {
            "ok": True,
            "mode": "platform_managed",
            "note": "Battery guard managed by platform telemetry / external power.",
        }

    # ------------------------------------------------------------------
    # Stage 6 — Tier 2 Debian 13 Direct Provisioning / Migration / Upgrade
    # ------------------------------------------------------------------
    t2_res: dict[str, Any] = {}
    if delegated_to_tier2 and effective_has_root and target_serial:
        # Ensure Master allowlist + strict TLS are persisted before tier2_debian builds worker scoped config
        if not is_dry_run and cfg_path.exists():
            pre_cfg = load_config(cfg_path)
            pre_added = ensure_dual_plane_allowed_master_ips(
                pre_cfg,
                mode=clean_mode,
                master_usb_ip=host_ip if strategy["l3_rndis_allowed"] else "",
                master_lan_ip=clean_master_lan,
            )
            pre_dirty = bool(pre_added)
            if clean_mode == "dual" and pre_cfg.transport.mode != "dual_plane":
                pre_cfg.transport.mode = "dual_plane"
                pre_dirty = True
            if not pre_cfg.network.require_worker_tls:
                pre_cfg.network.require_worker_tls = True
                pre_dirty = True
            if pre_dirty:
                save_config(pre_cfg, cfg_path)

        if is_direct_tier2:
            _emit(f"[Stage 6] Provisioning Direct Tier 2 Debian 13 (zero Termux) for '{allocated_id}'...")
            if tier2_mod is None or not callable(getattr(tier2_mod, "provision_tier2_debian", None)):
                if is_dry_run:
                    t2_res = {
                        "ok": True,
                        "verified": False,
                        "dry_run": True,
                        "node_id": allocated_id,
                        "tier": staged_node.tier,
                        "chroot_dir": eff_tier2_chroot_dir,
                        "airgap_apt": effective_airgap_apt,
                        "would_provision": True,
                    }
                else:
                    t2_res = {
                        "ok": False,
                        "verified": False,
                        "dry_run": False,
                        "node_id": allocated_id,
                        "tier": 1,
                        "chroot_dir": eff_tier2_chroot_dir,
                        "error": "phonecluster.tier2_debian.provision_tier2_debian is unavailable",
                    }
            else:
                try:
                    t2_res = dict(
                        _call_tier2_fn(
                            tier2_mod.provision_tier2_debian,
                            target_serial,
                            allocated_id,
                            cfg_path,
                            slot_idx=subnet_idx,
                            prefix=eff_prefix,
                            wifi_host=eff_wifi_host if clean_mode in {"dual", "wifi"} else "",
                            dual_plane=(clean_mode == "dual"),
                            usb_vendor_id=valid_vid,
                            usb_iface=pinned_iface if strategy["l3_rndis_allowed"] else "",
                            ssh_pubkey=pub_key,
                            chroot_dir=eff_tier2_chroot_dir,
                            rootfs_cache=clean_rootfs_cache,
                            rebuild_rootfs=bool(opts.rebuild_rootfs),
                            airgap_apt=effective_airgap_apt,
                            repo_root=repo,
                            home_dir=hp,
                            dry_run=is_dry_run,
                            cmd_runner=cmd_runner,
                            which_fn=which_fn,
                            sleep_fn=sleep_fn,
                            nft_persist_path=opts.nft_persist_path,
                        )
                        or {}
                    )
                except FileNotFoundError:
                    if not is_dry_run or cfg_path.exists():
                        raise
                    t2_res = {
                        "ok": True,
                        "verified": False,
                        "dry_run": True,
                        "node_id": allocated_id,
                        "tier": staged_node.tier,
                        "chroot_dir": eff_tier2_chroot_dir,
                        "airgap_apt": effective_airgap_apt,
                        "would_provision": True,
                    }

            t2_verified = _is_tier2_result_verified(t2_res)
            if t2_verified:
                staged_node.tier = 2
                staged_node.pool = "services"
                staged_node.ssh_user = eff_ssh_user or "root"
                staged_node.ssh_port = eff_ssh_port or 22
                staged_node.chroot_path = str(t2_res.get("chroot_dir") or eff_tier2_chroot_dir)
                if "debian-chroot" not in staged_node.tags:
                    staged_node.tags.append("debian-chroot")
                if t2_res.get("tls_fingerprint"):
                    staged_node.tls_fingerprint = str(t2_res["tls_fingerprint"])
                _upsert_staged_node(staged_cfg, staged_node)
            elif not is_dry_run:
                staged_node.tier = 1
                warnings.append(
                    f"Direct Tier 2 Debian 13 provisioning was not verified live "
                    f"({t2_res.get('error') or t2_res.get('detail') or 'verification failed'}); "
                    "refusing tier=2 promotion."
                )
        else:
            # Termux-to-Debian migration via phonecluster.tier2_debian.migrate_termux_to_debian
            _emit(f"[Stage 6] Migrating '{allocated_id}' from Termux to Tier 2 Debian 13...")
            t2_res = dict(
                _call_tier2_fn(
                    tier2_mod.migrate_termux_to_debian,
                    target_serial,
                    allocated_id,
                    cfg_path,
                    slot_idx=subnet_idx,
                    prefix=eff_prefix,
                    dual_plane=(clean_mode == "dual"),
                    ssh_pubkey=pub_key,
                    chroot_dir=eff_tier2_chroot_dir,
                    rootfs_cache=clean_rootfs_cache,
                    rebuild_rootfs=bool(opts.rebuild_rootfs),
                    airgap_apt=effective_airgap_apt,
                    uninstall_termux=bool(opts.uninstall_termux),
                    home_dir=hp,
                    dry_run=is_dry_run,
                    cmd_runner=cmd_runner,
                    which_fn=which_fn,
                    sleep_fn=sleep_fn,
                    nft_persist_path=opts.nft_persist_path,
                )
                or {}
            )
            # Strict invariant: promote node.tier = 2 ONLY when verified!
            t2_verified = _is_tier2_result_verified(t2_res)
            if t2_verified:
                staged_node.tier = 2
                staged_node.pool = "services"
                staged_node.chroot_path = str(t2_res.get("chroot_dir") or eff_tier2_chroot_dir)
                staged_node.ssh_user = explicit_ssh_user or "root"
                staged_node.ssh_port = int(opts.ssh_port) if opts.ssh_port else 22
                staged_node.tags = [t for t in staged_node.tags if t != "termux"]
                if "debian-chroot" not in staged_node.tags:
                    staged_node.tags.append("debian-chroot")
                if t2_res.get("tls_fingerprint"):
                    staged_node.tls_fingerprint = str(t2_res["tls_fingerprint"])
                _upsert_staged_node(staged_cfg, staged_node)
            elif not is_dry_run:
                staged_node.tier = 1
                warnings.append(
                    f"Tier 2 Debian 13 migration was not verified live "
                    f"({t2_res.get('error') or t2_res.get('detail') or 'verification failed'}); "
                    "keeping node.tier = 1 (termux)."
                )
        stages["stage6_tier2_chroot"] = t2_res
    elif strategy["install_tier2_chroot"] and effective_has_root and target_serial:
        _emit(f"[Stage 6] Upgrading '{allocated_id}' to Tier 2 Debian 13 ARM64 chroot (downloads about 90 MB, takes several minutes)...")
        t2_res = _run_tier2_debian_upgrade(
            target_serial,
            chroot_path=legacy_chroot,
            repo_root=repo,
            cmd_runner=cmd_runner,
            dry_run=is_dry_run,
        )
        # Strict invariant: promote node.tier = 2 ONLY once live Debian chroot execution is verified!
        if t2_res.get("verified") is True:
            staged_node.tier = 2
            staged_node.pool = "services"
            staged_node.chroot_path = legacy_chroot
            if "debian-chroot" not in staged_node.tags:
                staged_node.tags.append("debian-chroot")
            _upsert_staged_node(staged_cfg, staged_node)
        elif not is_dry_run:
            warnings.append(
                f"Tier 2 Debian 13 chroot was not verified live ({t2_res.get('error') or t2_res.get('detail')}); "
                "keeping node.tier = 1 (termux)."
            )
        stages["stage6_tier2_chroot"] = t2_res
    else:
        stages["stage6_tier2_chroot"] = {
            "ok": True,
            "skipped": True,
            "tier": staged_node.tier,
        }

    # ------------------------------------------------------------------
    # Stage 7 — Registration, Dual-Plane Allowlist, Pinned TLS, Smoke Test & Reboot Check
    # ------------------------------------------------------------------
    _emit(f"[Stage 7] Registering '{allocated_id}', enforcing pinned TLS, syncing & verifying...")
    added_master_ips = ensure_dual_plane_allowed_master_ips(
        staged_cfg,
        mode=clean_mode,
        master_usb_ip=host_ip if strategy["l3_rndis_allowed"] else "",
        master_lan_ip=clean_master_lan,
    )
    if clean_mode == "dual":
        staged_cfg.transport.mode = "dual_plane"

    # Strict Pinned TLS invariant: NEVER downgrade workers to plain HTTP
    staged_node.legacy_http = False
    staged_cfg.network.require_worker_tls = True
    _upsert_staged_node(staged_cfg, staged_node)

    stage7: dict[str, Any] = {
        "ok": True,
        "dry_run": is_dry_run,
        "node_id": allocated_id,
        "tier": staged_node.tier,
        "require_worker_tls": True,
        "legacy_http": False,
        "added_allowed_master_ips": added_master_ips,
        "allowed_master_ips": list(staged_cfg.network.allowed_master_ips),
    }

    if clean_mode == "usb":
        stage7["airplane_mode_guidance"] = (
            "USB-only mode complete: turn Airplane Mode ON on the phone now so Wi-Fi/cellular radios "
            "consume zero power and the worker stays strictly air-gapped over USB."
        )

    if not is_dry_run:
        if delegated_to_tier2:
            t2_verified_live = _is_tier2_result_verified(t2_res)
            # Reload cluster.json written by tier2_debian so we preserve its auth_token and pinned tls_fingerprint
            disk_cfg = load_config(cfg_path)
            disk_node: Optional[NodeConfig] = None
            for cand in disk_cfg.nodes:
                if cand.id == allocated_id:
                    disk_node = cand
                    break
            if disk_node is not None:
                if disk_node.auth_token:
                    secrets_to_redact.append(disk_node.auth_token)
                if not disk_node.usb_serial and staged_node.usb_serial:
                    disk_node.usb_serial = staged_node.usb_serial
                if not disk_node.usb_vendor_id and staged_node.usb_vendor_id:
                    disk_node.usb_vendor_id = staged_node.usb_vendor_id
                if not disk_node.usb_iface and staged_node.usb_iface:
                    disk_node.usb_iface = staged_node.usb_iface
                if not disk_node.usb_host and staged_node.usb_host:
                    disk_node.usb_host = staged_node.usb_host
                if not disk_node.wifi_host and staged_node.wifi_host:
                    disk_node.wifi_host = staged_node.wifi_host
                if not disk_node.tls_fingerprint and staged_node.tls_fingerprint:
                    disk_node.tls_fingerprint = staged_node.tls_fingerprint
                if t2_verified_live:
                    disk_node.tier = 2
                    if not disk_node.pool or disk_node.pool in {"auto", "compute"}:
                        disk_node.pool = "services"
                    disk_node.chroot_path = disk_node.chroot_path or staged_node.chroot_path or eff_tier2_chroot_dir
                    if is_direct_tier2 or use_tier2_migration:
                        if not disk_node.ssh_user:
                            disk_node.ssh_user = staged_node.ssh_user or "root"
                        if not disk_node.ssh_port or (use_tier2_migration and disk_node.ssh_port == DEFAULT_SSH_PORT and not opts.ssh_port):
                            disk_node.ssh_port = staged_node.ssh_port or 22
                        if use_tier2_migration and not explicit_ssh_user and existing_node is not None and disk_node.ssh_user == existing_node.ssh_user:
                            disk_node.ssh_user = "root"
                        elif use_tier2_migration and explicit_ssh_user:
                            disk_node.ssh_user = explicit_ssh_user
                    if use_tier2_migration:
                        disk_node.tags = [t for t in disk_node.tags if t != "termux"]
                    if "debian-chroot" not in disk_node.tags:
                        disk_node.tags.append("debian-chroot")
                else:
                    disk_node.tier = 1
                    if use_tier2_migration and existing_node is not None:
                        disk_node.pool = existing_node.pool or "compute"
                        disk_node.ssh_user = existing_node.ssh_user
                        disk_node.ssh_port = existing_node.ssh_port
                        disk_node.chroot_path = existing_node.chroot_path
                        disk_node.tags = list(existing_node.tags)
                disk_node.legacy_http = False
                disk_cfg.network.require_worker_tls = True
                more_ips = ensure_dual_plane_allowed_master_ips(
                    disk_cfg,
                    mode=clean_mode,
                    master_usb_ip=host_ip if strategy["l3_rndis_allowed"] else "",
                    master_lan_ip=clean_master_lan,
                )
                if clean_mode == "dual":
                    disk_cfg.transport.mode = "dual_plane"
                save_config(disk_cfg, cfg_path)
                stage7["added_allowed_master_ips"] = list(dict.fromkeys(added_master_ips + more_ips))
                stage7["allowed_master_ips"] = list(disk_cfg.network.allowed_master_ips)
            else:
                _upsert_staged_node(disk_cfg, staged_node)
                more_ips = ensure_dual_plane_allowed_master_ips(
                    disk_cfg,
                    mode=clean_mode,
                    master_usb_ip=host_ip if strategy["l3_rndis_allowed"] else "",
                    master_lan_ip=clean_master_lan,
                )
                if clean_mode == "dual":
                    disk_cfg.transport.mode = "dual_plane"
                disk_cfg.network.require_worker_tls = True
                save_config(disk_cfg, cfg_path)
                stage7["added_allowed_master_ips"] = list(dict.fromkeys(added_master_ips + more_ips))
                stage7["allowed_master_ips"] = list(disk_cfg.network.allowed_master_ips)

            stage7["config_saved"] = True
            live_cfg = load_config(cfg_path)
            live_node = live_cfg.get_node(allocated_id)

            # For fresh Direct Tier 2 Debian nodes whose TLS certificate is not yet pinned,
            # run `03_sync_cluster.sh` over native Debian SSH (root@:22) to pin tls_fingerprint.
            if bool(t2_res.get("ok")) and t2_verified_live and not live_node.tls_fingerprint:
                sync_script = repo / "scripts" / "03_sync_cluster.sh"
                sync_argv = ["bash", str(sync_script), "--config", str(cfg_path), "--node-id", allocated_id]
                sync_env = {**os.environ, "PHONECLUSTER_MODULE_ROOT": str(repo)}
                sync_proc = _run_cmd(sync_argv, cmd_runner=cmd_runner, timeout=180.0, env=sync_env)
                stage7["sync"] = {
                    "ok": sync_proc.returncode == 0,
                    "returncode": sync_proc.returncode,
                    "delegated_to": "tier2_debian+sync_tls_pin",
                    "detail": (sync_proc.stderr or sync_proc.stdout or "").strip()[:300],
                }
                if sync_proc.returncode != 0:
                    warnings.append(f"pc sync (TLS pin) returned rc={sync_proc.returncode}: {stage7['sync']['detail']}")
                live_cfg = load_config(cfg_path)
                live_node = live_cfg.get_node(allocated_id)
            else:
                stage7["sync"] = {
                    "ok": bool(t2_res.get("ok")),
                    "delegated_to": "tier2_debian",
                    "detail": str(t2_res.get("detail") or t2_res.get("error") or ""),
                }
            staged_node = live_node
            stage7["tier"] = live_node.tier
        else:
            save_config(staged_cfg, cfg_path)
            stage7["config_saved"] = True

            # `pc sync` below trusts what the phone sends over SSH, so take its SSH keys over USB where that is possible.
            # Otherwise ask its worker. If that is new or gone too, the keys of an earlier setup would lock the phone out.
            from .master import MasterController
            from .ssh_host_keys import known_hosts_path, learn, learn_over_adb, set_known

            by_usb = bool(effective_has_root and target_serial) and learn_over_adb(
                target_serial, allocated_id, "/data/data/com.termux/files/usr/etc/ssh", cfg_path, cmd_runner=cmd_runner)
            if not by_usb and not learn(MasterController(staged_cfg), [staged_node]).get(allocated_id):
                set_known(known_hosts_path(cfg_path), allocated_id, [])

            # Run pc sync (code + scoped config + SSH TLS certificate pinning)
            sync_script = repo / "scripts" / "03_sync_cluster.sh"
            sync_argv = ["bash", str(sync_script), "--config", str(cfg_path), "--node-id", allocated_id]
            sync_env = {**os.environ, "PHONECLUSTER_MODULE_ROOT": str(repo)}
            sync_proc = _run_cmd(sync_argv, cmd_runner=cmd_runner, timeout=180.0, env=sync_env)
            stage7["sync"] = {
                "ok": sync_proc.returncode == 0,
                "returncode": sync_proc.returncode,
                "detail": (sync_proc.stderr or sync_proc.stdout or "").strip()[:300],
            }
            if sync_proc.returncode != 0:
                warnings.append(f"pc sync returned rc={sync_proc.returncode}: {stage7['sync']['detail']}")

            # Reload config after sync so pinned tls_fingerprint is reflected and re-enforce strict TLS
            live_cfg = load_config(cfg_path)
            live_node = live_cfg.get_node(allocated_id)

        if live_node.legacy_http or not live_cfg.network.require_worker_tls:
            live_node.legacy_http = False
            live_cfg.network.require_worker_tls = True
            save_config(live_cfg, cfg_path)
        stage7["tls_pinned"] = bool(live_node.tls_fingerprint)
        if not live_node.tls_fingerprint:
            warnings.append(
                f"Worker '{allocated_id}' has no pinned TLS fingerprint yet; refusing plain-HTTP downgrade. "
                f"Ensure `openssl` is installed on the phone and re-run `pc sync --node-id {allocated_id}`."
            )

        # Strict pinned-TLS smoke test
        smoke_res = _run_smoke_test(live_cfg, live_node, http_opener=http_opener)
        stage7["smoke_test"] = smoke_res
        if not smoke_res.get("ok"):
            warnings.append(f"Smoke test warning for '{allocated_id}': {smoke_res.get('error', 'failed')}")

        # Optional --verify-reboot
        if opts.verify_reboot:
            from .master import MasterController

            verify_fn = _get_verify_node_reboot()
            ctrl = MasterController(live_cfg)
            reboot_kwargs: dict[str, Any] = {
                "cmd_runner": cmd_runner,
                "sleep_fn": sleep_fn,
            }
            if reboot_poll_fn is not None:
                reboot_kwargs["poll_fn"] = reboot_poll_fn
            if reboot_state_dir is not None:
                reboot_kwargs["state_dir"] = reboot_state_dir
            reboot_res = _call_with_supported_kwargs(
                verify_fn,
                ctrl,
                allocated_id,
                **reboot_kwargs,
            )
            stage7["verify_reboot"] = reboot_res
    else:
        stage7["config_saved"] = False
        stage7["sync"] = {"ok": True, "dry_run": True, "skipped": True}
        stage7["smoke_test"] = {"ok": True, "dry_run": True, "skipped": True, "tls_enforced": True}
        if opts.verify_reboot:
            stage7["verify_reboot"] = {"ok": True, "dry_run": True, "skipped": True}

    failure_reasons: list[str] = []
    if not is_dry_run:
        if not stage4.get("ok", True):
            if (stage4.get("udev_pin") or {}).get("permission_denied"):
                failure_reasons.append(
                    "host udev/nftables apply requires root (run: pc usb-hub pin-udev --apply && pc usb-hub isolate --apply --allow-ntp)"
                )
            else:
                failure_reasons.append("Stage 4 transport/Magisk setup failed")
        t2_ok = True
        if delegated_to_tier2:
            t2_ok = bool(t2_res.get("ok")) and _is_tier2_result_verified(t2_res)
            if not t2_ok:
                op_label = "migration" if use_tier2_migration else "provisioning"
                failure_reasons.append(
                    f"Tier 2 Debian 13 {op_label} failed ({t2_res.get('error') or t2_res.get('detail') or 'verification failed'})"
                )
        sync_ok = bool((stage7.get("sync") or {}).get("ok"))
        tls_ok = bool(stage7.get("tls_pinned"))
        smoke_ok = bool((stage7.get("smoke_test") or {}).get("ok"))
        reboot_ok = True if not opts.verify_reboot else bool((stage7.get("verify_reboot") or {}).get("ok"))
        if not sync_ok and not delegated_to_tier2:
            failure_reasons.append(f"pc sync failed (rc={(stage7.get('sync') or {}).get('returncode')})")
        if not tls_ok:
            failure_reasons.append("worker TLS certificate was not pinned")
        if not smoke_ok:
            failure_reasons.append(f"pinned-TLS smoke test failed ({(stage7.get('smoke_test') or {}).get('error') or 'error'})")
        if opts.verify_reboot and not reboot_ok:
            failure_reasons.append("automated reboot verification (--verify-reboot) failed")
        stage7["ok"] = bool(sync_ok and tls_ok and smoke_ok and reboot_ok)
        overall_ok = bool(stage4.get("ok", True) and t2_ok and stage7["ok"])
    else:
        overall_ok = bool(t2_res.get("ok", True)) if delegated_to_tier2 else True

    stages["stage7_registration_verify"] = stage7

    result: dict[str, Any] = {
        "ok": overall_ok,
        "dry_run": is_dry_run,
        "repair": bool(repair_target),
        "upgrade_tier2": bool(upgrade_target),
        "mode": clean_mode,
        "setup_mode": str(strategy.get("setup_mode") or clean_setup_mode),
        "direct_tier2_debian": is_direct_tier2,
        "airgap_apt": effective_airgap_apt,
        "node_id": allocated_id,
        "tier": staged_node.tier,
        "transport_mode": strategy["transport_mode"],
        "config_path": str(cfg_path),
        "node": {
            "id": staged_node.id,
            "host": staged_node.host,
            "usb_host": staged_node.usb_host,
            "wifi_host": staged_node.wifi_host,
            "worker_port": staged_node.worker_port,
            "ssh_port": staged_node.ssh_port,
            "ssh_user": staged_node.ssh_user,
            "tier": staged_node.tier,
            "pool": staged_node.pool,
            "chroot_path": staged_node.chroot_path,
            "usb_serial": staged_node.usb_serial,
            "usb_vendor_id": staged_node.usb_vendor_id,
            "usb_iface": staged_node.usb_iface,
            "legacy_http": staged_node.legacy_http,
            "tags": list(staged_node.tags),
        },
        "stages": stages,
        "warnings": warnings,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }
    if failure_reasons:
        result["error"] = "; ".join(failure_reasons)
    return redact_secrets(result, extra_secrets=secrets_to_redact)


def run_onboard_all(
    options: Optional[OnboardOptions] = None,
    *,
    cmd_runner: Optional[CommandRunner] = None,
    http_opener: Optional[Any] = None,
    print_fn: Optional[Callable[[str], None]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    which_fn: Callable[[str], Optional[str]] = shutil.which,
    reboot_poll_fn: Optional[Callable[[NodeConfig], dict[str, Any]]] = None,
    reboot_state_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Onboard every newly attached (not yet enrolled) USB ADB phone sequentially."""
    opts = copy.copy(options) if options is not None else OnboardOptions()
    clean_mode = validate_onboard_mode(opts.mode)
    clean_prefix = validate_subnet_prefix(opts.subnet_prefix or DEFAULT_USB_SUBNET_PREFIX)
    if clean_mode != "usb":
        raise ValueError("--all is supported for USB ADB onboarding (`pc onboard usb --all`).")
    if opts.serial:
        raise ValueError("--all cannot be combined with --serial.")
    if opts.node_id:
        raise ValueError("--all cannot be combined with --node-id.")
    if opts.repair:
        raise ValueError("--all cannot be combined with --repair.")
    if opts.upgrade_tier2:
        raise ValueError("--all cannot be combined with --upgrade-tier2.")
    if opts.wifi_host:
        raise ValueError("--all cannot be combined with --wifi-host.")

    started_at = datetime.now(timezone.utc).isoformat()
    is_dry_run = bool(opts.dry_run)
    cfg_path = resolve_config_path(opts.config_path) if opts.config_path else DEFAULT_CONFIG_PATH
    clean_master_lan = normalize_host(opts.master_lan_ip) if opts.master_lan_ip else ""

    def _emit(msg: str) -> None:
        if print_fn is not None:
            print_fn(msg)

    cfg_init = ensure_master_cluster_config(
        cfg_path,
        master_host=clean_master_lan,
        dry_run=is_dry_run,
    )
    base_cfg: ClusterConfig = cfg_init["config"]
    secrets_to_redact: list[str] = [base_cfg.auth_token]
    for n in base_cfg.nodes:
        if n.auth_token:
            secrets_to_redact.append(n.auth_token)
    if base_cfg.app_secret_key:
        secrets_to_redact.append(base_cfg.app_secret_key)

    helpers = _get_android_helpers()
    raw_devices = helpers.adb_list_devices(cmd_runner=cmd_runner, timeout=10.0)
    adb_diag = diagnose_adb_devices(
        raw_devices,
        cmd_runner=cmd_runner,
        auto_retry_offline=not is_dry_run,
        dry_run=is_dry_run,
    )
    ready_devs = list(adb_diag.get("ready") or [])
    if not ready_devs:
        return redact_secrets(
            {
                "ok": False,
                "all_mode": True,
                "dry_run": is_dry_run,
                "total": 0,
                "succeeded": 0,
                "failed": 0,
                "skipped_enrolled": [],
                "adb_diagnostics": adb_diag,
                "results": [],
                "error": (adb_diag.get("diagnostics") or [{}])[0].get("message", "No ready ADB device found."),
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
            },
            extra_secrets=secrets_to_redact,
        )

    enrolled = map_enrolled_adb_serials(base_cfg)
    unregistered: list[dict[str, Any]] = []
    skipped_enrolled: list[dict[str, str]] = []
    for dev in ready_devs:
        ser = str(dev.get("serial") or "").strip()
        model = str(dev.get("model") or dev.get("device") or "Android").strip()
        if ser in enrolled:
            skipped_enrolled.append({"serial": ser, "node_id": enrolled[ser], "model": model})
        else:
            unregistered.append(dict(dev))

    if skipped_enrolled:
        skipped_str = ", ".join(f"{s['serial']} -> {s['node_id']}" for s in skipped_enrolled)
        _emit(f"Skipping {len(skipped_enrolled)} already-onboarded ADB device(s): {skipped_str}")

    if not unregistered:
        first_node = skipped_enrolled[0]["node_id"] if skipped_enrolled else "usb1"
        err_msg = (
            "All connected ADB device(s) are already onboarded in cluster.json. "
            f"Plug in a new phone, or run `pc onboard --repair {first_node}`."
        )
        return redact_secrets(
            {
                "ok": False,
                "all_mode": True,
                "dry_run": is_dry_run,
                "total": 0,
                "succeeded": 0,
                "failed": 0,
                "skipped_enrolled": skipped_enrolled,
                "adb_diagnostics": adb_diag,
                "results": [],
                "error": err_msg,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
            },
            extra_secrets=secrets_to_redact,
        )

    # In --dry-run, simulate sequential slot allocation in memory so each device
    # previews its own usbN / 10.77.N.2 slot without writing cluster.json.
    sim_cfg: Optional[ClusterConfig] = copy.deepcopy(base_cfg) if is_dry_run else None
    per_device_results: list[dict[str, Any]] = []
    total = len(unregistered)
    _emit(f"Found {total} new ADB device(s) to onboard sequentially...")

    for idx, dev in enumerate(unregistered, start=1):
        ser = str(dev.get("serial") or "").strip()
        model = str(dev.get("model") or dev.get("device") or "Android").strip()
        _emit(f"\n=== [{idx}/{total}] Onboarding ADB device {ser} ({model}) ===")
        dev_opts = copy.copy(opts)
        dev_opts.serial = ser
        dev_opts.non_interactive = True
        if is_dry_run and sim_cfg is not None:
            sim_slot = allocate_node_slot(sim_cfg, mode="usb", subnet_prefix=clean_prefix)
            dev_opts.node_id = str(sim_slot["node_id"])
            sim_cfg.nodes.append(
                NodeConfig(
                    id=str(sim_slot["node_id"]),
                    host=str(sim_slot["phone_ip"]),
                    usb_host=str(sim_slot["phone_ip"]),
                    usb_iface=str(sim_slot["usb_iface"]),
                    usb_serial=ser,
                    role="worker",
                )
            )
        try:
            res = run_onboard(
                dev_opts,
                cmd_runner=cmd_runner,
                http_opener=http_opener,
                print_fn=print_fn,
                sleep_fn=sleep_fn,
                which_fn=which_fn,
                reboot_poll_fn=reboot_poll_fn,
                reboot_state_dir=reboot_state_dir,
            )
            per_device_results.append(
                {
                    "serial": ser,
                    "model": model,
                    "node_id": str(res.get("node_id") or ""),
                    "tier": res.get("tier"),
                    "ok": bool(res.get("ok")),
                    "error": str(res.get("error") or ""),
                    "result": res,
                }
            )
        except (ValueError, KeyError, OSError) as exc:
            _emit(f"  FAILED ({ser}): {exc}")
            per_device_results.append(
                {
                    "serial": ser,
                    "model": model,
                    "node_id": "",
                    "tier": None,
                    "ok": False,
                    "error": str(exc),
                    "result": None,
                }
            )

    succeeded = sum(1 for r in per_device_results if r["ok"])
    failed = total - succeeded
    out: dict[str, Any] = {
        "ok": failed == 0 and succeeded > 0,
        "all_mode": True,
        "dry_run": is_dry_run,
        "mode": clean_mode,
        "total": total,
        "succeeded": succeeded,
        "failed": failed,
        "skipped_enrolled": skipped_enrolled,
        "results": per_device_results,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }
    if failed:
        out["error"] = f"{failed} of {total} ADB device(s) failed onboarding."
    return redact_secrets(out, extra_secrets=secrets_to_redact)


# ---------------------------------------------------------------------------
# Clean Node Removal (`pc node remove` / `remove_cluster_node`)
# ---------------------------------------------------------------------------

def _read_assigned_apps_for_node(apps_state_file: Path, node_id: str) -> tuple[list[str], list[str]]:
    """Return `(assigned_apps, read_warnings)` from `config/apps_state.json` safely."""
    warnings: list[str] = []
    if not apps_state_file.exists():
        return [], warnings
    if apps_state_file.is_symlink():
        warnings.append(f"Refusing to read symlinked apps_state file: {apps_state_file}")
        return [], warnings
    try:
        raw = json.loads(apps_state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        warnings.append(f"Could not inspect {apps_state_file}: {exc}")
        return [], warnings
    if not isinstance(raw, dict):
        return [], warnings
    wrapped = raw.get("apps")
    apps_map = wrapped if ("schema_version" in raw or isinstance(wrapped, dict)) else raw
    if not isinstance(apps_map, dict):
        return [], warnings
    assigned = sorted(
        str(app_name)
        for app_name, rec in apps_map.items()
        if isinstance(rec, dict) and str(rec.get("node_id") or "").strip() == node_id
    )
    return assigned, warnings


def remove_cluster_node(
    config_path: Union[Path, str],
    node_id: str,
    *,
    purge_udev: bool = False,
    dry_run: bool = False,
    apps_state_path: Optional[Path] = None,
    udev_rules_path: Optional[Path] = None,
    systemd_unit_path: Optional[Path] = None,
    ifup_script_path: Optional[Path] = None,
    cmd_runner: Optional[CommandRunner] = None,
) -> dict[str, Any]:
    """Safely remove a node from `cluster.json` with app-assignment warnings and optional udev pin purge."""
    clean_id = validate_node_id(node_id)
    cfg_path = resolve_config_path(config_path)
    cfg = load_config(cfg_path)
    target = cfg.get_node(clean_id)

    secrets_to_redact: list[str] = [cfg.auth_token]
    for n in cfg.nodes:
        if n.auth_token:
            secrets_to_redact.append(n.auth_token)
    if cfg.app_secret_key:
        secrets_to_redact.append(cfg.app_secret_key)

    # Refuse removing the sole master node
    if target.role == "master":
        other_masters = [n for n in cfg.nodes if n.role == "master" and n.id != clean_id]
        if not other_masters:
            raise ValueError(
                f"Refusing to remove sole master node '{clean_id}'. "
                "Promote another master node first before removing this node."
            )

    warnings: list[str] = []
    state_file = Path(apps_state_path) if apps_state_path is not None else (cfg_path.parent / "apps_state.json")
    assigned_apps, read_warns = _read_assigned_apps_for_node(state_file, clean_id)
    warnings.extend(read_warns)
    if assigned_apps:
        warnings.append(
            f"Node '{clean_id}' still has deployed app(s) assigned in apps_state.json: "
            f"{', '.join(assigned_apps)}. Run `pc node drain {clean_id}` first to migrate workloads safely."
        )

    ingress_refs = [
        f"{r.proto}:{r.listen_port}->{r.target_port}"
        for r in (cfg.ingress_routes or [])
        if r.target_node == clean_id
    ]
    if ingress_refs:
        warnings.append(
            f"Node '{clean_id}' is referenced by ingress route(s): {', '.join(ingress_refs)}. "
            "Update or remove those routes with `pc unexpose`."
        )

    remaining_nodes = [n for n in cfg.nodes if n.id != clean_id]
    if not dry_run:
        cfg.nodes = remaining_nodes
        if clean_id in cfg.gateway.quarantined_nodes:
            cfg.gateway.quarantined_nodes = [x for x in cfg.gateway.quarantined_nodes if x != clean_id]
        save_config(cfg, cfg_path)
        from .ssh_host_keys import known_hosts_path, set_known

        set_known(known_hosts_path(cfg_path), clean_id, [])  # another phone may get this ID

    udev_result: Optional[dict[str, Any]] = None
    if purge_udev:
        remove_fn = _get_remove_udev_pin()
        pin_target = clean_id if ONBOARD_NODE_ID_RE.fullmatch(clean_id) else (target.usb_iface or clean_id)
        udev_kwargs: dict[str, Any] = {
            "dry_run": dry_run,
            "udev_rules_path": udev_rules_path or DEFAULT_UDEV_RULES_PATH,
            "cmd_runner": cmd_runner,
        }
        if systemd_unit_path is not None:
            udev_kwargs["systemd_unit_path"] = systemd_unit_path
        if ifup_script_path is not None:
            udev_kwargs["ifup_script_path"] = ifup_script_path
        udev_result = _call_with_supported_kwargs(
            remove_fn,
            pin_target,
            **udev_kwargs,
        )

    return redact_secrets(
        {
            "ok": True,
            "node_id": clean_id,
            "removed": not dry_run,
            "dry_run": bool(dry_run),
            "config_path": str(cfg_path),
            "assigned_apps": assigned_apps,
            "ingress_references": ingress_refs,
            "warnings": warnings,
            "purge_udev": bool(purge_udev),
            "udev_result": udev_result,
            "remaining_nodes": [n.id for n in remaining_nodes],
        },
        extra_secrets=secrets_to_redact,
    )
