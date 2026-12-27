"""Native Tier 2 Debian 13 (Trixie) ARM64 Chroot Engine & Air-Gapped APT Proxy.

Zero external dependencies (Python 3.9+ stdlib only).

Provides:
- Cross-architecture (native ARM64 + x86_64 QEMU `debootstrap --foreign`) Debian 13
  (Trixie) ARM64 rootfs builder with local caching and all Android Linux 4.14 chroot fixes.
- Unified POSIX `/system/bin/sh` Magisk `service.d` boot script configuring USB RNDIS `/30`,
  scoped `<prefix>.0.0/16` routing (`pref 5000`, never hijacking `wlan0`), Debian chroot
  bind/pseudo-fs mounts, and strict UID-0-only `sshd` + PhoneCluster worker startup.
- Air-gapped Debian APT proxy setup wired into Master's Tab 5 Network Guard (`gateway.py`),
  `table inet phonecluster_usb` with `--allow-ntp`, automatic clock-skew sync, and strict
  credential redaction.
- Direct Tier 2 zero-Termux provisioning (`provision_tier2_debian`) and in-place Termux-to-
  Debian 13 migration (`migrate_termux_to_debian`) preserving pinned TLS certificates and
  performing conditional Termux uninstall strictly after live Debian 13 + UID-0 verification.
"""

from __future__ import annotations

import copy
import gzip
import hashlib
import json
import logging
import os
import platform
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import zlib
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from .android_helpers import (
    DEFAULT_MAGISK_USB_BOOT_PATH,
    DEFAULT_USB_BOOT_LOG_PATH,
    adb_install_root_file,
    adb_run,
    adb_run_root,
    validate_android_path,
)
from .config import (
    DEFAULT_WORKER_PORT,
    ClusterConfig,
    NodeConfig,
    format_host_port,
    generate_auth_token,
    is_loopback_or_unspecified_host,
    load_config,
    normalize_host,
    resolve_config_path,
    save_config,
    validate_allowed_master_entry,
    validate_chroot_path,
    validate_domain_pattern,
    validate_host,
)
from .discovery import detect_local_ip
from .gateway import GATEWAY_PRESETS, derive_proxy_password
from .ssh_host_keys import host_alias, known_hosts_path, learn_over_adb, read_known, set_known, ssh_options
from .usb_hardening import (
    DEFAULT_USB_ISOLATION_PERSIST_PATH,
    CommandRunner,
    apply_usb_isolation,
    generate_usb_isolation_rules,
    node_usb_subnet_info,
    validate_usb_pin_serial,
    validate_usb_vendor_id,
)
from .usbhub import (
    DEFAULT_USB_SUBNET_PREFIX,
    validate_iface_name,
    validate_subnet_prefix,
)

LOG = logging.getLogger("phonecluster.tier2_debian")

DEFAULT_DEBIAN_CHROOT_DIR = "/data/local/debian"
DEFAULT_ROOTFS_CACHE_FILENAME = "debian13-arm64-rootfs.tar.gz"
DEBIAN_REQUIRED_PACKAGES: tuple[str, ...] = (
    "python3",
    "openssh-server",
    "openssl",
    "curl",
    "ca-certificates",
    "procps",
    "iproute2",
    "iputils-ping",
    "bash",
    "tar",
    "gzip",
    "xz-utils",
    "nano",
    "gnupg",
)

DEBIAN_RELEASE_CODENAME = "trixie"
DEBIAN_MIRROR_URL = "http://deb.debian.org/debian"
DEBIAN_APT_DOMAINS: tuple[str, ...] = (
    "deb.debian.org",
    "security.debian.org",
    "ftp.debian.org",
)
TERMUX_PACKAGES: tuple[str, ...] = (
    "com.termux",
    "com.termux.api",
    "com.termux.boot",
)

_VALID_NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_VALID_SSH_PUBKEY_RE = re.compile(
    r"^(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
    r"[ ]+[A-Za-z0-9+/=]{4,}(?:[ ]+[^\x00-\x1f\x7f'\"`$;&|<>\\]+)?$"
)
_URL_CRED_RE = re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{6,})")
_HMAC_SIG_RE = re.compile(r"(?i)(PC-HMAC-SHA256\s+[^\r\n]{6,})")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_REDACTED_KEYS = frozenset(
    {
        "auth_token",
        "app_secret_key",
        "private_key",
        "ssh_private_key",
        "authorization",
        "bearer_token",
        "password",
        "proxy_password",
    }
)
_CODE_TAR_EXCLUDED_NAMES = frozenset(
    {
        ".git",
        "config",
        ".phonecluster",
        "__pycache__",
        "logs",
        ".pytest_cache",
        ".mypy_cache",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
    }
)
_SSHD_DROPIN_CONTENT = (
    "Port 22\n"
    "PermitRootLogin prohibit-password\n"
    "PasswordAuthentication no\n"
    "PubkeyAuthentication yes\n"
    "UsePAM no\n"
)


# ---------------------------------------------------------------------------
# Strict Input Validation & Secret Redaction
# ---------------------------------------------------------------------------

def validate_tier2_node_id(node_id: str) -> str:
    """Validate a Tier 2 node ID strictly against `^[a-z0-9][a-z0-9_-]{0,31}$`."""
    if not isinstance(node_id, str):
        raise ValueError(f"Invalid node_id {node_id!r} (must be a string)")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in node_id) or node_id != node_id.strip():
        raise ValueError(
            f"Invalid node_id {node_id!r} (whitespace and control characters are forbidden)"
        )
    if not _VALID_NODE_ID_RE.fullmatch(node_id):
        raise ValueError(
            f"Invalid node_id {node_id!r} (must match ^[a-z0-9][a-z0-9_-]{{0,31}}$)"
        )
    return node_id


def validate_ssh_pubkey(ssh_pubkey: str) -> str:
    """Validate an optional OpenSSH public key string (blocks newlines and control chars)."""
    if ssh_pubkey == "":
        return ""
    if not isinstance(ssh_pubkey, str):
        raise ValueError("ssh_pubkey must be a string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in ssh_pubkey):
        raise ValueError("Invalid ssh_pubkey (newlines and control characters are forbidden)")
    clean = ssh_pubkey.strip()
    if not clean:
        return ""
    if not _VALID_SSH_PUBKEY_RE.fullmatch(clean):
        raise ValueError(
            "Invalid ssh_pubkey (expected single-line OpenSSH public key, e.g. 'ssh-ed25519 AAAA...')"
        )
    return clean


def validate_tier2_chroot_dir(chroot_dir: str) -> str:
    """Validate an absolute non-root Android chroot path."""
    if not isinstance(chroot_dir, str):
        raise ValueError(f"Invalid chroot_dir {chroot_dir!r} (must be a string)")
    if not chroot_dir or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in chroot_dir):
        raise ValueError(f"Invalid chroot_dir {chroot_dir!r} (empty, whitespace, or control chars forbidden)")
    clean = validate_chroot_path(chroot_dir)
    if not clean:
        raise ValueError("chroot_dir cannot be empty")
    return validate_android_path(clean)


def _validate_slot_idx(slot_idx: int) -> int:
    if isinstance(slot_idx, bool) or not isinstance(slot_idx, int) or not (1 <= slot_idx <= 254):
        raise ValueError(f"slot_idx must be an integer between 1 and 254 (got {slot_idx!r})")
    return slot_idx


def _validate_port(port: int, name: str) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"{name} must be an integer between 1 and 65535 (got {port!r})")
    return port


def _validate_host_path(path: Path | str, label: str = "path") -> Path:
    raw = str(path)
    if not raw.strip() or any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Invalid {label} {path!r} (empty or control characters forbidden)")
    return Path(raw).expanduser()


def _resolve_home_dir(home_dir: Path | None = None) -> Path:
    if home_dir is not None:
        return _validate_host_path(home_dir, "home_dir")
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


def _repo_root(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return _validate_host_path(explicit, "repo_root").resolve()
    return Path(__file__).resolve().parent.parent


def _redact_text(text: str, *, extra_secrets: Sequence[str] = ()) -> str:
    out = str(text)
    out = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", out)
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _HMAC_SIG_RE.sub("PC-HMAC-SHA256 [REDACTED]", out)
    out = _URL_CRED_RE.sub(r"\1[REDACTED]\3", out)
    for sec in extra_secrets:
        if isinstance(sec, str) and len(sec) >= 6 and sec in out:
            out = out.replace(sec, "[REDACTED]")
    return out


def _redact_payload(value: Any, *, extra_secrets: Sequence[str] = ()) -> Any:
    if isinstance(value, str):
        return _redact_text(value, extra_secrets=extra_secrets)
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in value.items():
            k_low = str(k).strip().lower()
            if k_low in _REDACTED_KEYS and isinstance(v, str) and v.strip():
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = _redact_payload(v, extra_secrets=extra_secrets)
        return cleaned
    if isinstance(value, list):
        return [_redact_payload(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_payload(item, extra_secrets=extra_secrets) for item in value)
    return value


def _collect_config_secrets(cfg: ClusterConfig) -> list[str]:
    out: list[str] = []
    if cfg.auth_token:
        out.append(cfg.auth_token)
    if cfg.app_secret_key:
        out.append(cfg.app_secret_key)
    for node in cfg.nodes:
        if node.auth_token:
            out.append(node.auth_token)
    return out


# ---------------------------------------------------------------------------
# Subprocess & Atomic File Primitives
# ---------------------------------------------------------------------------

def _run_host_cmd(
    argv: Sequence[str],
    *,
    cmd_runner: CommandRunner | None = None,
    timeout: float = 120.0,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    if not argv or not isinstance(argv, (list, tuple)):
        raise ValueError("Host subprocess command must be a non-empty argument array")
    clean_argv: list[str] = []
    for arg in argv:
        s = str(arg)
        if "\x00" in s:
            raise ValueError("Subprocess argument must not contain NUL bytes")
        clean_argv.append(s)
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
    return runner(clean_argv, **kwargs)


def _atomic_write_text(dest: Path, content: str, *, mode: int = 0o644) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {dest}")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, mode)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(str(tmp_path), str(dest))
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _compute_file_sha256(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Refusing to hash missing or symlinked file: {path}")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


_SHARED_IDENTITY_RE = re.compile(r"(?:\./)?etc/(?:ssh/ssh_host_[^/]*|machine-id)")


def _remove_shared_identity(image: Path) -> bool:
    """Take the SSH host keys and the machine-id out of an image built by an older version. True if it had any."""
    with image.open("rb") as fh:
        if fh.read(2) != b"\x1f\x8b":
            return False  # not an image at all: unpacking it on the phone will say so
    tmp_path: Path | None = None
    try:
        # gzip.open, since tarfile alone takes a file that was cut off for a complete one.
        with gzip.open(str(image)) as gz, tarfile.open(fileobj=gz, mode="r|") as scan:
            if not any(_SHARED_IDENTITY_RE.fullmatch(m.name) for m in scan):
                return False
        LOG.info("Removing the shared SSH host keys from %s (once, takes a moment)", image)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{image.name}.", suffix=".tmp", dir=str(image.parent))
        os.close(fd)
        tmp_path = Path(tmp_name)
        with gzip.open(str(image)) as gz, tarfile.open(fileobj=gz, mode="r|") as src, \
                tarfile.open(str(tmp_path), "w:gz", format=tarfile.GNU_FORMAT, compresslevel=6) as dst:
            for member in src:
                if not _SHARED_IDENTITY_RE.fullmatch(member.name):
                    dst.addfile(member, src.extractfile(member) if member.isfile() else None)
        os.chmod(str(tmp_path), 0o644)
        os.replace(str(tmp_path), str(image))
        return True
    except (OSError, EOFError, zlib.error, tarfile.TarError) as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise RuntimeError(
            f"The saved Debian image {image} could not be checked for SSH keys that all phones would share, or they "
            f"could not be removed ({exc}). Delete that file and run this again: the image is then built anew."
        ) from exc


def _ensure_master_ssh_pubkey(
    *,
    ssh_pubkey: str,
    home_dir: Path,
    cmd_runner: CommandRunner | None,
    dry_run: bool,
    planned_commands: list[list[str]],
) -> tuple[str, str]:
    """Resolve explicit `ssh_pubkey` or ensure Master `~/.ssh/id_ed25519` + `.pub` exist."""
    clean_pub = validate_ssh_pubkey(ssh_pubkey)
    ssh_dir = home_dir / ".ssh"
    priv_path = ssh_dir / "id_ed25519"
    pub_path = ssh_dir / "id_ed25519.pub"
    if clean_pub:
        return clean_pub, str(priv_path)

    if priv_path.is_symlink() or pub_path.is_symlink():
        raise ValueError(f"Refusing symlinked Master SSH key file under {ssh_dir}")

    if priv_path.is_file() and pub_path.is_file():
        raw_pub = pub_path.read_text(encoding="utf-8", errors="replace").strip()
        return validate_ssh_pubkey(raw_pub), str(priv_path)

    keygen_argv = ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(priv_path)]
    planned_commands.append(keygen_argv)
    if dry_run:
        return "", str(priv_path)

    ssh_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(str(ssh_dir), 0o700)
    except OSError:
        pass

    res = _run_host_cmd(keygen_argv, cmd_runner=cmd_runner, timeout=30.0)
    if res.returncode != 0:
        err = (res.stderr or res.stdout or f"rc={res.returncode}").strip()[:240]
        raise RuntimeError(f"Failed generating Master SSH key ({priv_path}): {err}")

    if pub_path.is_file() and not pub_path.is_symlink():
        raw_pub = pub_path.read_text(encoding="utf-8", errors="replace").strip()
        return (validate_ssh_pubkey(raw_pub) if raw_pub else ""), str(priv_path)
    return "", str(priv_path)


def _is_permission_error_text(text: str) -> bool:
    low = (text or "").lower()
    return any(
        needle in low
        for needle in (
            "permission denied",
            "operation not permitted",
            "must be root",
            "you must be root",
        )
    )


# ---------------------------------------------------------------------------
# 1. Cross-Arch Debian 13 (Trixie) ARM64 Rootfs Builder & Cache
# ---------------------------------------------------------------------------

def build_or_get_debian_rootfs(
    *,
    node_id: str,
    ssh_pubkey: str = "",
    cache_path: Path | str | None = None,
    rebuild: bool = False,
    dry_run: bool = False,
    home_dir: Path | None = None,
    cmd_runner: CommandRunner | None = None,
    arch: str | None = None,
    which_fn: Callable[[str], str | None] | None = None,
) -> dict[str, Any]:
    """Build (or reuse cached) Debian 13 ARM64 rootfs tarball with Android 4.14 chroot fixes.

    - Native ARM64 (`aarch64`/`arm64`): runs single-stage `debootstrap --arch=arm64`.
    - x86_64 (`x86_64`/`amd64`): requires `debootstrap` + `qemu-aarch64-static`, runs
      `--foreign`, stages `qemu-aarch64-static` into `<tmp>/usr/bin/`, and runs
      `chroot <tmp> /debootstrap/debootstrap --second-stage`.
    - Applies all Android 4.14 chroot fixes (`aid_inet`, `APT::Sandbox::User "root"`,
      hostname/hosts/resolv.conf, SSH drop-in, host keys, and Master `authorized_keys`).
    - Packs atomically (`tar --numeric-owner -czf <tmp_tar>` -> `os.replace`, `0644`) and
      ALWAYS removes the temporary build directory in a `finally:` block.
    """
    clean_node_id = validate_tier2_node_id(node_id)
    clean_pub_in = validate_ssh_pubkey(ssh_pubkey)
    resolved_home = _resolve_home_dir(home_dir)

    if cache_path is not None:
        raw_cache = _validate_host_path(cache_path, "cache_path")
    else:
        raw_cache = resolved_home / ".cache" / "phonecluster" / DEFAULT_ROOTFS_CACHE_FILENAME

    if raw_cache.is_symlink():
        raise ValueError(f"Refusing symlink cache target: {raw_cache}")
    if raw_cache.parent.is_symlink():
        raise ValueError(f"Refusing symlink cache directory: {raw_cache.parent}")
    if raw_cache.exists() and raw_cache.is_dir():
        raise ValueError(f"Cache target is a directory, expected tarball file: {raw_cache}")
    if raw_cache.parent.exists():
        resolved_candidate = raw_cache.parent.resolve() / raw_cache.name
        if resolved_candidate.is_symlink():
            raise ValueError(f"Refusing symlink cache target: {resolved_candidate}")

    # Cache hit check
    if raw_cache.is_file() and not rebuild:
        if not dry_run:
            _remove_shared_identity(raw_cache)
        digest = _compute_file_sha256(raw_cache)
        return {
            "ok": True,
            "cached": True,
            "built": False,
            "dry_run": bool(dry_run),
            "node_id": clean_node_id,
            "path": str(raw_cache),
            "sha256": digest,
            "size_bytes": raw_cache.stat().st_size,
            "packages": list(DEBIAN_REQUIRED_PACKAGES),
            "commands": [],
            "fixes": [],
        }

    raw_arch = str(arch if arch is not None else platform.machine()).strip().lower()
    if raw_arch in {"aarch64", "arm64"}:
        is_x86_64 = False
        norm_arch = "arm64"
    elif raw_arch in {"x86_64", "amd64"}:
        is_x86_64 = True
        norm_arch = "x86_64"
    else:
        raise RuntimeError(
            f"Unsupported host architecture '{raw_arch}' for building Debian 13 ARM64 rootfs "
            "(expected aarch64/arm64 or x86_64/amd64)."
        )

    eff_which = which_fn or shutil.which
    debootstrap_bin = eff_which("debootstrap")
    qemu_bin = eff_which("qemu-aarch64-static") if is_x86_64 else None

    missing_tools: list[str] = []
    if not debootstrap_bin:
        missing_tools.append("debootstrap")
    if is_x86_64 and not qemu_bin:
        missing_tools.append("qemu-aarch64-static")

    install_hint = (
        "sudo apt install debootstrap qemu-user-static binfmt-support"
        if is_x86_64
        else "sudo apt install debootstrap"
    )
    if missing_tools and not dry_run:
        raise RuntimeError(
            f"Missing required Debian 13 ARM64 rootfs build tool(s) on {raw_arch}: "
            f"{', '.join(missing_tools)}. Install with: {install_hint}"
        )

    include_csv = ",".join(DEBIAN_REQUIRED_PACKAGES)
    planned_commands: list[list[str]] = []
    fixes_summary: list[str] = [
        "groupadd -f -g 3003 aid_inet && usermod -aG aid_inet _apt || true",
        '/etc/apt/apt.conf.d/99-android-chroot -> APT::Sandbox::User "root";',
        f"/etc/hostname -> {clean_node_id}",
        f"/etc/hosts -> 127.0.0.1 localhost {clean_node_id}",
        "/etc/resolv.conf -> nameserver 1.1.1.1 / 9.9.9.9",
        "dirs: /run/sshd, /root/.ssh (0700), /root/phonecluster/logs, /srv/phonecluster",
        "/etc/ssh/sshd_config.d/99-phonecluster.conf (Port 22, PermitRootLogin prohibit-password, PasswordAuthentication no, PubkeyAuthentication yes, UsePAM no)",
        "no SSH host keys and no machine-id in the image: every phone creates its own on its first start",
        "/root/.ssh/authorized_keys (0600, 0:0)",
    ]

    effective_pubkey, ssh_key_path = _ensure_master_ssh_pubkey(
        ssh_pubkey=clean_pub_in,
        home_dir=resolved_home,
        cmd_runner=cmd_runner,
        dry_run=dry_run,
        planned_commands=planned_commands,
    )

    if dry_run:
        placeholder_dir = str(raw_cache.parent / ".debian13-rootfs-tmp")
        placeholder_tar = f"{raw_cache}.tmp"
        if is_x86_64:
            planned_commands.append(
                [
                    "debootstrap",
                    "--arch=arm64",
                    "--foreign",
                    "--variant=minbase",
                    f"--include={include_csv}",
                    DEBIAN_RELEASE_CODENAME,
                    placeholder_dir,
                    DEBIAN_MIRROR_URL,
                ]
            )
            planned_commands.append(
                [
                    "cp",
                    str(qemu_bin or "/usr/bin/qemu-aarch64-static"),
                    f"{placeholder_dir}/usr/bin/qemu-aarch64-static",
                ]
            )
            planned_commands.append(
                ["chroot", placeholder_dir, "/debootstrap/debootstrap", "--second-stage"]
            )
        else:
            planned_commands.append(
                [
                    "debootstrap",
                    "--arch=arm64",
                    "--variant=minbase",
                    f"--include={include_csv}",
                    DEBIAN_RELEASE_CODENAME,
                    placeholder_dir,
                    DEBIAN_MIRROR_URL,
                ]
            )
        planned_commands.extend(
            [
                ["chroot", placeholder_dir, "groupadd", "-f", "-g", "3003", "aid_inet"],
                ["chroot", placeholder_dir, "usermod", "-aG", "aid_inet", "_apt"],
                ["tar", "--numeric-owner", "-czf", placeholder_tar, "-C", placeholder_dir, "."],
            ]
        )
        return {
            "ok": True,
            "cached": False,
            "built": False,
            "dry_run": True,
            "node_id": clean_node_id,
            "arch": norm_arch,
            "cross_build": is_x86_64,
            "path": str(raw_cache),
            "sha256": "",
            "packages": list(DEBIAN_REQUIRED_PACKAGES),
            "commands": planned_commands,
            "fixes": fixes_summary,
            "ssh_key_path": ssh_key_path,
            "ssh_pubkey_installed": bool(effective_pubkey),
            "missing_tools": missing_tools,
            "install_hint": install_hint if missing_tools else "",
        }

    raw_cache.parent.mkdir(parents=True, exist_ok=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix=".debian13-rootfs-", dir=str(raw_cache.parent)))
    tmp_tar: Path | None = None
    executed_commands: list[list[str]] = list(planned_commands)

    try:
        # Step 1: Run debootstrap (single-stage on ARM64, two-stage + QEMU on x86_64)
        if is_x86_64:
            stage1_cmd = [
                "debootstrap",
                "--arch=arm64",
                "--foreign",
                "--variant=minbase",
                f"--include={include_csv}",
                DEBIAN_RELEASE_CODENAME,
                str(tmp_dir),
                DEBIAN_MIRROR_URL,
            ]
            executed_commands.append(stage1_cmd)
            r1 = _run_host_cmd(stage1_cmd, cmd_runner=cmd_runner, timeout=1200.0)
            if r1.returncode != 0:
                err = (r1.stderr or r1.stdout or f"rc={r1.returncode}").strip()[:300]
                raise RuntimeError(f"debootstrap --foreign failed: {err}")

            dest_qemu = tmp_dir / "usr" / "bin" / "qemu-aarch64-static"
            dest_qemu.parent.mkdir(parents=True, exist_ok=True)
            qemu_src = Path(str(qemu_bin))
            if qemu_src.is_file():
                shutil.copy2(str(qemu_src), str(dest_qemu))
                os.chmod(str(dest_qemu), 0o755)
                executed_commands.append(["cp", str(qemu_src), str(dest_qemu)])
            elif cmd_runner is not None:
                cp_cmd = ["cp", str(qemu_src), str(dest_qemu)]
                executed_commands.append(cp_cmd)
                rcp = _run_host_cmd(cp_cmd, cmd_runner=cmd_runner, timeout=30.0)
                if rcp.returncode != 0:
                    err = (rcp.stderr or rcp.stdout or f"rc={rcp.returncode}").strip()[:240]
                    raise RuntimeError(f"Failed staging qemu-aarch64-static: {err}")
            else:
                raise RuntimeError(
                    f"qemu-aarch64-static binary not found at '{qemu_src}'. "
                    f"Install with: {install_hint}"
                )

            stage2_cmd = ["chroot", str(tmp_dir), "/debootstrap/debootstrap", "--second-stage"]
            executed_commands.append(stage2_cmd)
            r2 = _run_host_cmd(stage2_cmd, cmd_runner=cmd_runner, timeout=1200.0)
            if r2.returncode != 0:
                err = (r2.stderr or r2.stdout or f"rc={r2.returncode}").strip()[:300]
                raise RuntimeError(f"debootstrap --second-stage failed: {err}")
        else:
            deboot_cmd = [
                "debootstrap",
                "--arch=arm64",
                "--variant=minbase",
                f"--include={include_csv}",
                DEBIAN_RELEASE_CODENAME,
                str(tmp_dir),
                DEBIAN_MIRROR_URL,
            ]
            executed_commands.append(deboot_cmd)
            r1 = _run_host_cmd(deboot_cmd, cmd_runner=cmd_runner, timeout=1200.0)
            if r1.returncode != 0:
                err = (r1.stderr or r1.stdout or f"rc={r1.returncode}").strip()[:300]
                raise RuntimeError(f"debootstrap failed: {err}")

        # Step 2: Apply ALL Android Linux 4.14 chroot fixes (CONFIG_ANDROID_PARANOID_NETWORK)
        for gid, gname in (("3003", "aid_inet"), ("3004", "aid_net_raw")):
            grp_cmd = ["chroot", str(tmp_dir), "groupadd", "-f", "-g", gid, gname]
            executed_commands.append(grp_cmd)
            r_grp = _run_host_cmd(grp_cmd, cmd_runner=cmd_runner, timeout=60.0)
            if r_grp.returncode != 0:
                err = (r_grp.stderr or r_grp.stdout or f"rc={r_grp.returncode}").strip()[:240]
                raise RuntimeError(f"Failed creating {gname} group (GID {gid}) in rootfs: {err}")

        # `usermod -aG aid_inet,aid_net_raw _apt || true` (best-effort if _apt user absent in minimal image)
        umod_cmd = ["chroot", str(tmp_dir), "usermod", "-aG", "aid_inet,aid_net_raw", "_apt"]
        executed_commands.append(umod_cmd)
        _run_host_cmd(umod_cmd, cmd_runner=cmd_runner, timeout=60.0)

        # /etc/apt/apt.conf.d/99-android-chroot + /etc/debian_chroot marker (for telemetry.detect_runtime_env)
        _atomic_write_text(
            tmp_dir / "etc" / "apt" / "apt.conf.d" / "99-android-chroot",
            'APT::Sandbox::User "root";\n',
            mode=0o644,
        )
        _atomic_write_text(
            tmp_dir / "etc" / "debian_chroot",
            "debian13-phonecluster\n",
            mode=0o644,
        )

        # /etc/hostname, /etc/hosts, /etc/resolv.conf (unlink symlinked resolv.conf first)
        _atomic_write_text(tmp_dir / "etc" / "hostname", f"{clean_node_id}\n", mode=0o644)
        _atomic_write_text(
            tmp_dir / "etc" / "hosts",
            f"127.0.0.1 localhost {clean_node_id}\n",
            mode=0o644,
        )
        resolv_path = tmp_dir / "etc" / "resolv.conf"
        if resolv_path.is_symlink():
            resolv_path.unlink()
        _atomic_write_text(
            resolv_path,
            "nameserver 1.1.1.1\nnameserver 9.9.9.9\n",
            mode=0o644,
        )

        # Required runtime directories
        for rel_dir, dir_mode in (
            ("run/sshd", 0o755),
            ("root/.ssh", 0o700),
            ("root/phonecluster/logs", 0o755),
            ("srv/phonecluster", 0o755),
        ):
            dpath = tmp_dir / rel_dir
            dpath.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(str(dpath), dir_mode)
            except OSError:
                pass

        # /etc/ssh/sshd_config.d/99-phonecluster.conf
        _atomic_write_text(
            tmp_dir / "etc" / "ssh" / "sshd_config.d" / "99-phonecluster.conf",
            _SSHD_DROPIN_CONTENT,
            mode=0o644,
        )

        # Installing openssh-server and systemd just created host keys and a machine-id. All phones share this image,
        # so with these any phone could pose as any other. The boot script lets each phone create its own.
        for hostkey in (tmp_dir / "etc" / "ssh").glob("ssh_host_*"):
            hostkey.unlink()
        (tmp_dir / "etc" / "machine-id").unlink(missing_ok=True)

        # Write Master SSH authorized_keys (0600, 0:0)
        root_ssh_dir = tmp_dir / "root" / ".ssh"
        auth_keys_path = root_ssh_dir / "authorized_keys"
        auth_content = f"{effective_pubkey}\n" if effective_pubkey else ""
        _atomic_write_text(auth_keys_path, auth_content, mode=0o600)
        try:
            os.chown(str(root_ssh_dir), 0, 0)
            os.chown(str(auth_keys_path), 0, 0)
        except OSError:
            pass

        # Remove x86_64 qemu binary before packing ARM64 tarball
        if is_x86_64:
            staged_qemu = tmp_dir / "usr" / "bin" / "qemu-aarch64-static"
            if staged_qemu.exists() and not staged_qemu.is_symlink():
                staged_qemu.unlink(missing_ok=True)

        # Step 3: Pack atomically via `tar --numeric-owner -czf <tmp_tar> -C <tmp_dir> .` -> os.replace
        fd, tmp_tar_name = tempfile.mkstemp(
            prefix=f".{raw_cache.name}.",
            suffix=".tmp",
            dir=str(raw_cache.parent),
        )
        os.close(fd)
        tmp_tar = Path(tmp_tar_name)

        tar_cmd = ["tar", "--numeric-owner", "-czf", str(tmp_tar), "-C", str(tmp_dir), "."]
        executed_commands.append(tar_cmd)
        r_tar = _run_host_cmd(tar_cmd, cmd_runner=cmd_runner, timeout=600.0)
        if r_tar.returncode != 0:
            err = (r_tar.stderr or r_tar.stdout or f"rc={r_tar.returncode}").strip()[:300]
            raise RuntimeError(f"Failed packing Debian 13 rootfs tarball: {err}")

        if raw_cache.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink cache target: {raw_cache}")
        os.chmod(str(tmp_tar), 0o644)
        os.replace(str(tmp_tar), str(raw_cache))
        tmp_tar = None

        digest = _compute_file_sha256(raw_cache)
        return {
            "ok": True,
            "cached": False,
            "built": True,
            "dry_run": False,
            "node_id": clean_node_id,
            "arch": norm_arch,
            "cross_build": is_x86_64,
            "path": str(raw_cache),
            "sha256": digest,
            "size_bytes": raw_cache.stat().st_size,
            "packages": list(DEBIAN_REQUIRED_PACKAGES),
            "commands": executed_commands,
            "fixes": fixes_summary,
            "ssh_key_path": ssh_key_path,
            "ssh_pubkey_installed": bool(effective_pubkey),
        }
    finally:
        if tmp_tar is not None:
            try:
                tmp_tar.unlink(missing_ok=True)
            except OSError:
                pass
        shutil.rmtree(str(tmp_dir), ignore_errors=True)


# Shell function for the scans of /proc below: sets `_uid` to the owner of the process whose status file is $1, and
# fails for kernel threads (children of PID 2). It starts no process itself. A phone runs hundreds of processes and
# old phones need milliseconds to start one, so asking `grep` about each made a scan take many seconds.
_PROC_OWNER_SH = """\
proc_owner() {
  _uid=""
  while IFS= read -r _line; do
    case "$_line" in
      PPid:*) set -- $_line; [ "${2:-}" != 2 ] || return 1 ;;
      Uid:*) set -- $_line; _uid="${2:-}"; [ -n "$_uid" ]; return ;;
    esac
  done 2>/dev/null < "$1"
  return 1
}"""


# ---------------------------------------------------------------------------
# 2. Unified Tier 2 Magisk Boot Script (`99-phonecluster-usb.sh`)
# ---------------------------------------------------------------------------

def render_tier2_magisk_boot_script(
    slot_idx: int,
    *,
    node_id: str,
    prefix: str = DEFAULT_USB_SUBNET_PREFIX,
    chroot_dir: str = DEFAULT_DEBIAN_CHROOT_DIR,
    dual_plane: bool = False,
) -> str:
    """Render unified POSIX `/system/bin/sh` Magisk `service.d` USB + Debian 13 chroot boot script.

    - Configures `rndis0` `/30` + scoped `<prefix>.0.0/16` route (`pref 5000`, never overrides
      `wlan0` default gateway; uses `metric 200` + `rp_filter=2` + `ip route del default dev rndis0`
      when `dual_plane=True`).
    - Bind-mounts `<chroot_dir>` onto itself with `remount,exec,dev,suid` and mounts `/proc`,
      `/sys`, `/dev`, `/dev/pts`, `/dev/shm` (`tmpfs`, `size=256M`), plus `mkdir -p <chroot_dir>/run/sshd`.
    - Inspects `/proc/[0-9]*/status` (`Uid:\t0`) + `/proc/<pid>/cmdline` so non-root Termux PIDs
      can NEVER spoof Debian `sshd` or PhoneCluster worker liveness.
    - Supports immediate foreground `--now` AND non-blocking background boot startup.
    """
    clean_idx = _validate_slot_idx(slot_idx)
    clean_node_id = validate_tier2_node_id(node_id)
    clean_prefix = validate_subnet_prefix(prefix)
    clean_chroot = validate_tier2_chroot_dir(chroot_dir)

    host_ip = f"{clean_prefix}.{clean_idx}.1"
    phone_ip = f"{clean_prefix}.{clean_idx}.2"
    cluster_cidr = f"{clean_prefix}.0.0/16"

    if dual_plane:
        dual_plane_block = (
            "  sysctl -w net.ipv4.conf.all.rp_filter=2 net.ipv4.conf.rndis0.rp_filter=2 >/dev/null 2>&1 || true\n"
            "  /system/bin/ip route del default dev rndis0 2>/dev/null || true\n"
            f"  /system/bin/ip route replace {cluster_cidr} via {host_ip} dev rndis0 src {phone_ip} metric 200 2>/dev/null || true\n"
        )
    else:
        dual_plane_block = (
            f"  /system/bin/ip route replace {cluster_cidr} via {host_ip} dev rndis0 src {phone_ip} 2>/dev/null || true\n"
        )

    return f"""#!/system/bin/sh
# {DEFAULT_MAGISK_USB_BOOT_PATH}
# PhoneCluster Unified Tier 2 USB RNDIS + Debian 13 Chroot Boot Script
# node={clean_node_id} slot={clean_idx} subnet={clean_prefix}.{clean_idx}.0/30 chroot={clean_chroot} dual_plane={1 if dual_plane else 0}
# Scoped strictly to {cluster_cidr} so wlan0 default gateway stays untouched.
export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH

LOG_FILE="{DEFAULT_USB_BOOT_LOG_PATH}"
CHROOT_DIR="{clean_chroot}"
NODE_ID="{clean_node_id}"

log_step() {{
  ts="$(date '+%Y-%m-%dT%H:%M:%S' 2>/dev/null || echo 'boot')"
  printf '%s [pc-tier2] %s\\n' "$ts" "$1" >> "$LOG_FILE" 2>/dev/null || true
}}

is_mounted() {{
  mountpoint -q "$1" 2>/dev/null && return 0
  grep -Fq " $1 " /proc/mounts 2>/dev/null
}}

{_PROC_OWNER_SH}

has_root_proc() {{
  _pat="$1"
  for _st in /proc/[0-9]*/status; do
    [ -r "$_st" ] || continue
    proc_owner "$_st" && [ "$_uid" = 0 ] || continue
    if tr '\\0' ' ' 2>/dev/null < "${{_st%/status}}/cmdline" | grep -Eq "$_pat" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}}

apply_usb() {{
  pass_label="${{1:-boot}}"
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
  /system/bin/ip addr replace {phone_ip}/30 dev rndis0 2>/dev/null || true
  /system/bin/ip link set rndis0 up 2>/dev/null || true
{dual_plane_block.rstrip()}
  /system/bin/ip rule del to {cluster_cidr} 2>/dev/null || true
  /system/bin/ip rule add to {cluster_cidr} lookup main pref 5000 2>/dev/null || true
  log_step "Pass ${{pass_label}}: rndis0={phone_ip}/30 route={cluster_cidr} via {host_ip} (pref 5000)"
  return 0
}}

mount_debian() {{
  if [ ! -d "$CHROOT_DIR/etc" ]; then
    log_step "Debian chroot rootfs missing at $CHROOT_DIR"
    return 1
  fi
  is_mounted "$CHROOT_DIR" || mount -o bind "$CHROOT_DIR" "$CHROOT_DIR"
  mount -o bind,remount,exec,dev,suid "$CHROOT_DIR" >> "$LOG_FILE" 2>&1 || log_step "WARN: bind,remount,exec,dev,suid on $CHROOT_DIR returned non-zero"
  mkdir -p "$CHROOT_DIR/proc" "$CHROOT_DIR/sys" "$CHROOT_DIR/dev"
  is_mounted "$CHROOT_DIR/proc" || mount -t proc proc "$CHROOT_DIR/proc"
  is_mounted "$CHROOT_DIR/sys" || mount -t sysfs sysfs "$CHROOT_DIR/sys"
  is_mounted "$CHROOT_DIR/dev" || mount -o bind /dev "$CHROOT_DIR/dev"
  mkdir -p "$CHROOT_DIR/dev/pts" "$CHROOT_DIR/dev/shm"
  is_mounted "$CHROOT_DIR/dev/pts" || mount -t devpts devpts "$CHROOT_DIR/dev/pts"
  is_mounted "$CHROOT_DIR/dev/shm" || mount -t tmpfs -o size=256M tmpfs "$CHROOT_DIR/dev/shm"
  mkdir -p "$CHROOT_DIR/run/sshd"
  log_step "Mounted Debian chroot filesystems under $CHROOT_DIR"
  return 0
}}

# The image holds no SSH host keys and no machine-id, because all phones get the same image.
create_own_identity() {{
  if [ ! -s "$CHROOT_DIR/etc/machine-id" ]; then
    tr -d '-' < /proc/sys/kernel/random/uuid > "$CHROOT_DIR/etc/.machine-id.new" \\
      && chmod 444 "$CHROOT_DIR/etc/.machine-id.new" \\
      && mv -f "$CHROOT_DIR/etc/.machine-id.new" "$CHROOT_DIR/etc/machine-id"
  fi
  # Creates the kinds of keys that are missing and leaves the others alone.
  env -i HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
    chroot "$CHROOT_DIR" ssh-keygen -A >> "$LOG_FILE" 2>&1 || log_step "WARN: could not create SSH host keys"
}}

start_debian_services() {{
  if [ ! -d "$CHROOT_DIR/etc" ]; then
    log_step "Cannot start Debian services: $CHROOT_DIR/etc missing"
    return 1
  fi
  if ! has_root_proc '/usr/sbin/sshd'; then
    create_own_identity
    log_step "Starting UID-0 Debian sshd in $CHROOT_DIR"
    env -i HOME=/root USER=root PHONECLUSTER_IN_CHROOT=1 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm-256color \\
      chroot "$CHROOT_DIR" /usr/sbin/sshd >> "$LOG_FILE" 2>&1 || true
  else
    log_step "UID-0 Debian sshd already running"
  fi
  if [ -f "$CHROOT_DIR/root/phonecluster/phonecluster_cli.py" ] && [ -f "$CHROOT_DIR/root/phonecluster/config/cluster.json" ]; then
    if ! has_root_proc 'phonecluster_cli\\.py.*worker'; then
      mkdir -p "$CHROOT_DIR/root/phonecluster/logs"
      log_step "Starting UID-0 Debian PhoneCluster worker ($NODE_ID)"
      env -i HOME=/root USER=root PHONECLUSTER_IN_CHROOT=1 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin TERM=xterm-256color \\
        chroot "$CHROOT_DIR" python3 /root/phonecluster/phonecluster_cli.py \\
        --config /root/phonecluster/config/cluster.json worker --node-id "$NODE_ID" \\
        >> "$CHROOT_DIR/root/phonecluster/logs/worker-$NODE_ID.log" 2>&1 < /dev/null &
    else
      log_step "UID-0 Debian PhoneCluster worker already running"
    fi
  fi
  return 0
}}

if [ "${{1:-}}" = "--now" ]; then
  log_step "Immediate foreground apply requested (--now)"
  rc=0
  apply_usb "immediate" || rc=$?
  mount_debian || rc=$?
  start_debian_services || rc=$?
  exit "$rc"
fi

(
  log_step "Boot script started; waiting for sys.boot_completed=1"
  boot_wait=0
  while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ "$boot_wait" -lt 120 ]; do
    sleep 2
    boot_wait=$((boot_wait + 2))
  done
  log_step "Boot completed (waited ${{boot_wait}}s); sleeping 8s"
  sleep 8
  apply_usb "initial" || true
  mount_debian || true
  start_debian_services || true
  sleep 15
  apply_usb "reapply" || true
  log_step "Boot script complete"
) >/dev/null 2>&1 &
"""


# ---------------------------------------------------------------------------
# 3. Air-Gapped Debian APT Proxy Configuration
# ---------------------------------------------------------------------------

def _sync_phone_clock_if_skewed(
    serial: str,
    *,
    max_skew_sec: int = 60,
    dry_run: bool = False,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Check phone UTC epoch via ADB and sync clock via root if skew exceeds `max_skew_sec`."""
    if dry_run:
        return {"checked": False, "dry_run": True, "skew_sec": None, "synced": False}

    res = adb_run(serial, ["shell", "date", "-u", "+%s"], timeout=15.0, cmd_runner=cmd_runner)
    raw_out = (res.stdout or "").strip()
    m = re.search(r"\b(\d{9,12})\b", raw_out)
    if res.returncode != 0 or not m:
        return {
            "checked": False,
            "skew_sec": None,
            "synced": False,
            "detail": f"Unable to read phone clock via ADB (rc={res.returncode}): {raw_out[:120]}",
        }

    phone_epoch = int(m.group(1))
    master_epoch = int(time.time())
    skew_sec = abs(master_epoch - phone_epoch)
    if skew_sec <= max_skew_sec:
        return {
            "checked": True,
            "phone_epoch": phone_epoch,
            "master_epoch": master_epoch,
            "skew_sec": skew_sec,
            "synced": False,
            "detail": f"Clock within tolerance ({skew_sec}s <= {max_skew_sec}s)",
        }

    dt_utc = datetime.fromtimestamp(master_epoch, tz=timezone.utc)
    toybox_fmt = dt_utc.strftime("%m%d%H%M%Y.%S")
    sync_script = (
        "export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH\n"
        f"date -u -s @{master_epoch} 2>/dev/null || date -u {toybox_fmt}\n"
    )
    sync_res = adb_run_root(serial, sync_script, timeout=15.0, cmd_runner=cmd_runner)
    return {
        "checked": True,
        "phone_epoch": phone_epoch,
        "master_epoch": master_epoch,
        "skew_sec": skew_sec,
        "synced": sync_res.returncode == 0,
        "detail": (
            f"Synced phone clock (was skewed by {skew_sec}s)"
            if sync_res.returncode == 0
            else f"Clock sync failed (rc={sync_res.returncode}): {(sync_res.stderr or sync_res.stdout or '').strip()[:160]}"
        ),
    }


def _trigger_gateway_reload(
    cfg: ClusterConfig,
    *,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Wake a running local Dashboard/systemd unit so Network Guard binds `:8888` before live `apt-get update`."""
    try:
        from .cli import _reload_running_dashboard_gateway

        timeout = 0.25 if cmd_runner is not None else 3.0
        return _reload_running_dashboard_gateway(cfg, timeout_sec=timeout, cmd_runner=cmd_runner)
    except Exception as exc:
        return {
            "reloaded": False,
            "method": "none",
            "gateway_enabled": bool(cfg.gateway.enabled),
            "gateway_port": int(cfg.gateway.port or 8888),
            "gateway_listening": False,
            "error": str(exc)[:160],
        }


def configure_airgap_apt_proxy(
    serial: str,
    node_id: str,
    config_path: Path | str,
    *,
    chroot_dir: str = DEFAULT_DEBIAN_CHROOT_DIR,
    slot_idx: int = 1,
    prefix: str = DEFAULT_USB_SUBNET_PREFIX,
    gateway_port: int = 8888,
    dry_run: bool = False,
    cmd_runner: CommandRunner | None = None,
    verify_apt_update: bool = True,
    host_ip_override: str = "",
    phone_ip_override: str = "",
    nft_persist_path: Path | None = None,
    home_dir: Path | None = None,
    ssh_identity_path: Path | str | None = None,
    _config_override: ClusterConfig | None = None,
) -> dict[str, Any]:
    """Configure air-gapped Debian APT inside chroot to route through Master's Network Guard proxy."""
    clean_serial = validate_usb_pin_serial(serial)
    clean_node_id = validate_tier2_node_id(node_id)
    clean_chroot = validate_tier2_chroot_dir(chroot_dir)
    clean_idx = _validate_slot_idx(slot_idx)
    clean_prefix = validate_subnet_prefix(prefix)
    clean_gw_port = _validate_port(gateway_port, "gateway_port")
    host_ip = validate_host(host_ip_override) if host_ip_override else f"{clean_prefix}.{clean_idx}.1"
    phone_ip = validate_host(phone_ip_override) if phone_ip_override else f"{clean_prefix}.{clean_idx}.2"

    cfg_path = resolve_config_path(config_path)
    cfg = copy.deepcopy(_config_override) if _config_override is not None else load_config(cfg_path)
    if _config_override is not None:
        cfg._source = _config_override._source
    node = cfg.get_node(clean_node_id)

    secrets_to_redact = _collect_config_secrets(cfg)
    warnings: list[str] = []

    # 1. Enable Master Network Guard and ensure Debian APT domains are allowlisted
    cfg.gateway.enabled = True
    cfg.gateway.port = clean_gw_port
    preset = GATEWAY_PRESETS.get("debian_apt") or GATEWAY_PRESETS["termux_debian"]
    candidate_domains: list[str] = []
    if "debian_apt" in GATEWAY_PRESETS:
        candidate_domains.extend(str(d) for d in preset.get("domains", []))
    else:
        for dom in preset.get("domains", []):
            ds = str(dom)
            if ds in DEBIAN_APT_DOMAINS or ds.endswith(".debian.org"):
                candidate_domains.append(ds)
    for required_dom in DEBIAN_APT_DOMAINS:
        if required_dom not in candidate_domains:
            candidate_domains.append(required_dom)

    added_domains: list[str] = []
    for dom in candidate_domains:
        clean_dom = validate_domain_pattern(dom)
        if clean_dom not in cfg.gateway.allowed_domains:
            cfg.gateway.allowed_domains.append(clean_dom)
            added_domains.append(clean_dom)

    config_saved = False
    gateway_reload: dict[str, Any] = {
        "reloaded": False,
        "method": "skipped" if dry_run else "none",
        "gateway_enabled": True,
        "gateway_port": clean_gw_port,
        "gateway_listening": False,
    }
    if not dry_run:
        save_config(cfg, cfg_path)
        config_saved = True
        gateway_reload = _trigger_gateway_reload(cfg, cmd_runner=cmd_runner)
        if not gateway_reload.get("gateway_listening"):
            warnings.append(
                f"Master Network Guard is not confirmed listening on port {clean_gw_port} yet; "
                "ensure `pc dashboard` or `pc gateway --serve` is running."
            )

    # 2. Apply + persist `table inet phonecluster_usb` with `--allow-ntp`
    iso_spec = generate_usb_isolation_rules(cfg, allow_ntp=True)
    persist_dst = nft_persist_path if nft_persist_path is not None else DEFAULT_USB_ISOLATION_PERSIST_PATH
    try:
        iso_result = apply_usb_isolation(
            iso_spec,
            dry_run=dry_run,
            persist_path=persist_dst,
            cmd_runner=cmd_runner,
        )
    except PermissionError as exc:
        iso_result = {
            "applied": False,
            "permission_denied": True,
            "error": str(exc),
            "sudo_note": "Run: pc usb-hub isolate --apply --allow-ntp",
        }
        warnings.append(
            f"Host USB isolation (--allow-ntp) skipped due to permissions ({exc}). "
            "Run: pc usb-hub isolate --apply --allow-ntp"
        )
    else:
        if not dry_run and not iso_result.get("applied", False):
            err_txt = str(iso_result.get("error") or "")
            if _is_permission_error_text(err_txt):
                iso_result["permission_denied"] = True
                iso_result["sudo_note"] = "Run: pc usb-hub isolate --apply --allow-ntp"
            warnings.append(
                f"Host USB isolation (--allow-ntp) was not applied ({err_txt or 'requires root'}). "
                "Run: pc usb-hub isolate --apply --allow-ntp"
            )

    # 3. Check phone clock skew and sync if > 60s
    clock_sync = _sync_phone_clock_if_skewed(
        clean_serial,
        max_skew_sec=60,
        dry_run=dry_run,
        cmd_runner=cmd_runner,
    )

    # 4. Derive per-worker proxy password & write chroot APT proxy drop-in (`0600`, `0:0`)
    node_token = cfg.token_for_node(node)
    proxy_password = derive_proxy_password(node_token, node.id)
    secrets_to_redact.extend([node_token, proxy_password])
    proxy_user = urllib.parse.quote(node.id, safe="")
    host_port = format_host_port(host_ip, clean_gw_port)
    proxy_url_secret = f"http://{proxy_user}:{proxy_password}@{host_port}/"
    proxy_url_redacted = f"http://{proxy_user}:[REDACTED]@{host_port}/"
    proxy_conf_path = f"{clean_chroot}/etc/apt/apt.conf.d/99-phonecluster-proxy"
    apt_proxy_content = (
        f'Acquire::http::Proxy "{proxy_url_secret}";\n'
        f'Acquire::https::Proxy "{proxy_url_secret}";\n'
    )

    if dry_run:
        proxy_install: dict[str, Any] = {
            "ok": True,
            "dry_run": True,
            "dest_path": proxy_conf_path,
            "mode": "0600",
            "owner": "0:0",
        }
    else:
        proxy_install = adb_install_root_file(
            clean_serial,
            apt_proxy_content,
            proxy_conf_path,
            mode="0600",
            owner="0:0",
            cmd_runner=cmd_runner,
            timeout=30.0,
        )

    # 5. Optional live `apt-get update` verification over SSH
    apt_update_result: dict[str, Any]
    if dry_run or not verify_apt_update:
        apt_update_result = {
            "checked": False,
            "verified": False,
            "skipped": True,
            "dry_run": bool(dry_run),
        }
    else:
        resolved_key = _resolve_master_ssh_privkey(home_dir, ssh_identity_path)
        ssh_argv = _build_debian_ssh_base_argv(
            phone_ip, ssh_identity_path=resolved_key,
            host_key_options=ssh_options(clean_node_id, known_hosts_path(cfg_path)),
        ) + [
            "apt-get",
            "update",
        ]
        apt_res = _run_host_cmd(ssh_argv, cmd_runner=cmd_runner, timeout=120.0)
        combined = f"{apt_res.stdout or ''}\n{apt_res.stderr or ''}".strip()
        combined_low = combined.lower()
        has_refused = "connection refused" in combined_low
        has_407 = bool(re.search(r"\b407\b", combined))
        apt_ok = apt_res.returncode == 0 and not has_refused and not has_407
        if has_refused:
            warnings.append(
                f"apt-get update hit Connection refused on proxy port {clean_gw_port}; "
                "start `pc dashboard` (or `pc gateway --serve`) and re-run `pc onboard --repair`."
            )
        apt_update_result = {
            "checked": True,
            "verified": apt_ok,
            "returncode": apt_res.returncode,
            "connection_refused": has_refused,
            "proxy_auth_error_407": has_407,
            "output": _redact_text(combined[:600], extra_secrets=secrets_to_redact),
        }

    overall_ok = bool(proxy_install.get("ok", False))
    if verify_apt_update and not dry_run:
        overall_ok = overall_ok and bool(apt_update_result.get("verified", False))

    result = {
        "ok": overall_ok,
        "dry_run": bool(dry_run),
        "serial": clean_serial,
        "node_id": clean_node_id,
        "config_path": str(cfg_path),
        "config_saved": config_saved,
        "gateway_enabled": True,
        "gateway_reload": gateway_reload,
        "gateway_port": clean_gw_port,
        "added_domains": added_domains,
        "allowed_domains": list(cfg.gateway.allowed_domains),
        "host_ip": host_ip,
        "phone_ip": phone_ip,
        "proxy_url": proxy_url_redacted,
        "proxy_conf_path": proxy_conf_path,
        "proxy_install": proxy_install,
        "usb_isolation": iso_result,
        "clock_sync": clock_sync,
        "apt_update": apt_update_result,
        "warnings": warnings,
    }
    return _redact_payload(result, extra_secrets=secrets_to_redact)


# ---------------------------------------------------------------------------
# Shared Provisioning / Migration Helpers
# ---------------------------------------------------------------------------

def _build_scoped_worker_config(
    cfg: ClusterConfig,
    node: NodeConfig,
    *,
    master_usb_ip: str = "",
) -> dict[str, Any]:
    """Build a least-privilege worker-only `cluster.json` payload (no Master/peer secrets)."""
    node_token = node.auth_token
    if not node_token or node_token == cfg.auth_token:
        raise ValueError(f"Worker '{node.id}' must have a distinct per-node auth_token")

    allowed_masters: list[str] = [
        str(x).strip() for x in (cfg.network.allowed_master_ips or []) if str(x).strip()
    ]
    if master_usb_ip:
        clean_usb = validate_allowed_master_entry(master_usb_ip)
        if clean_usb not in allowed_masters:
            allowed_masters.append(clean_usb)
    master_node = next((n for n in cfg.nodes if n.role == "master"), None)
    if master_node is not None and master_node.host:
        m_host = normalize_host(master_node.host)
        if m_host and not is_loopback_or_unspecified_host(m_host) and m_host not in allowed_masters:
            allowed_masters.append(m_host)

    scoped_node = asdict(node)
    scoped_node["auth_token"] = node_token
    scoped_node["legacy_http"] = False

    scoped = {
        "cluster_name": cfg.cluster_name,
        "auth_token": node_token,
        "safety": asdict(cfg.safety),
        "network": {
            "enforce_worker_source_ip": bool(cfg.network.enforce_worker_source_ip),
            "require_signed_requests": bool(cfg.network.require_signed_requests),
            "require_worker_tls": True,
            "allowed_master_ips": allowed_masters,
        },
        "nodes": [scoped_node],
    }
    # Validate strictly before installing onto worker
    ClusterConfig.from_dict(scoped)
    return scoped


def _ensure_allowed_master_ips(
    cfg: ClusterConfig,
    *,
    master_usb_ip: str,
    dual_plane: bool,
) -> list[str]:
    added: list[str] = []
    candidates: list[str] = []
    if master_usb_ip:
        candidates.append(master_usb_ip)
    if dual_plane:
        lan_cand = ""
        for n in cfg.nodes:
            if n.role == "master":
                for h in (n.wifi_host, n.effective_wifi_host(), n.host):
                    if (
                        h
                        and not is_loopback_or_unspecified_host(h)
                        and normalize_host(h) != normalize_host(master_usb_ip)
                    ):
                        lan_cand = h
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
        if clean not in cfg.network.allowed_master_ips:
            cfg.network.allowed_master_ips.append(clean)
            added.append(clean)
    return added


def _package_repo_code(repo_root: Path, dest_tar: Path) -> list[str]:
    """Create a `.tar.gz` of Master repo code excluding `.git`, `config`, `.phonecluster`, `__pycache__`, `logs`, `apps/custom`."""
    included: list[str] = []
    root_resolved = repo_root.resolve()
    with tarfile.open(str(dest_tar), "w:gz") as tf:
        for dirpath, dirnames, filenames in os.walk(str(root_resolved), followlinks=False):
            cur_dir = Path(dirpath)
            rel_dir = cur_dir.relative_to(root_resolved)
            rel_parts = rel_dir.parts

            # Prune excluded directories in-place
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                child = cur_dir / dname
                if child.is_symlink():
                    continue
                if dname in _CODE_TAR_EXCLUDED_NAMES or dname.endswith(".egg-info"):
                    continue
                if rel_parts == ("apps",) and dname == "custom":
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if fname.endswith((".pyc", ".pyo")) or fname in {".DS_Store", "gh"}:
                    continue
                if not rel_parts and fname.endswith(".zip"):
                    continue
                fpath = cur_dir / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                rel_posix = (rel_dir / fname).as_posix() if rel_parts else fname
                if rel_posix == "apps/custom" or rel_posix.startswith("apps/custom/"):
                    continue
                tf.add(str(fpath), arcname=rel_posix, recursive=False)
                included.append(rel_posix)
    return included


def _push_and_extract_rootfs(
    serial: str,
    local_rootfs_path: str,
    chroot_dir: str,
    *,
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Push cached rootfs tarball to `/data/local/tmp/debian13-phone.tar.gz`, extract, and delete temp tarball."""
    remote_tar = "/data/local/tmp/debian13-phone.tar.gz"
    push_res = adb_run(
        serial,
        ["push", local_rootfs_path, remote_tar],
        timeout=300.0,
        cmd_runner=cmd_runner,
    )
    if push_res.returncode != 0:
        err = (push_res.stderr or push_res.stdout or f"rc={push_res.returncode}").strip()[:240]
        return {"ok": False, "step": "adb_push_rootfs", "detail": f"adb push rootfs failed: {err}"}

    q_chroot = shlex.quote(chroot_dir)
    q_tar = shlex.quote(remote_tar)
    extract_script = (
        "export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH\n"
        "set -eu\n"
        f"CHROOT_DIR={q_chroot}\n"
        f"TMP_TAR={q_tar}\n"
        'trap \'rm -f "$TMP_TAR"\' EXIT\n'
        'mkdir -p "$CHROOT_DIR"\n'
        "if [ -x /data/adb/magisk/busybox ]; then\n"
        '  /data/adb/magisk/busybox tar -xzf "$TMP_TAR" -C "$CHROOT_DIR"\n'
        "else\n"
        '  tar -xzf "$TMP_TAR" -C "$CHROOT_DIR"\n'
        "fi\n"
        'rm -f "$TMP_TAR"\n'
    )
    ext_res = adb_run_root(serial, extract_script, timeout=300.0, cmd_runner=cmd_runner)
    if ext_res.returncode != 0:
        err = (ext_res.stderr or ext_res.stdout or f"rc={ext_res.returncode}").strip()[:240]
        return {"ok": False, "step": "extract_rootfs", "detail": f"Debian rootfs extraction failed: {err}"}
    return {"ok": True, "remote_temp_tar": remote_tar, "chroot_dir": chroot_dir}


def _resolve_master_ssh_privkey(home_dir: Path | None = None, explicit_key: Path | str | None = None) -> Path | None:
    """Resolve the Master's Ed25519 private key path (SUDO_USER-aware) for `ssh -i`."""
    if explicit_key is not None and str(explicit_key).strip():
        cand = _validate_host_path(explicit_key, "ssh_identity_path")
        return cand if cand.is_file() and not cand.is_symlink() else None
    hp = _resolve_home_dir(home_dir)
    cand = hp / ".ssh" / "id_ed25519"
    return cand if cand.is_file() and not cand.is_symlink() else None


def _build_debian_ssh_base_argv(
    phone_ip: str, *, ssh_identity_path: Path | None = None, host_key_options: Sequence[str] = ()
) -> list[str]:
    argv = [
        "ssh",
        "-p",
        "22",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        # The phone's keys as read over USB. Only without them, take what answers on the network.
        *(host_key_options or ("-o", "StrictHostKeyChecking=accept-new")),
    ]
    if ssh_identity_path is not None:
        argv.extend(["-i", str(ssh_identity_path), "-o", "IdentitiesOnly=yes"])
    argv.append(f"root@{phone_ip}")
    return argv


def _sync_node_identity_in_chroot(
    serial: str,
    node_id: str,
    chroot_dir: str,
    *,
    ssh_pubkey: str = "",
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Ensure `/etc/hostname`, `/etc/hosts`, and Master `authorized_keys` match `node_id` after cached rootfs extract."""
    r_host = adb_install_root_file(
        serial,
        f"{node_id}\n",
        f"{chroot_dir}/etc/hostname",
        mode="0644",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=20.0,
    )
    r_hosts = adb_install_root_file(
        serial,
        f"127.0.0.1 localhost {node_id}\n",
        f"{chroot_dir}/etc/hosts",
        mode="0644",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=20.0,
    )
    r_keys: dict[str, Any] = {"ok": True, "skipped": True}
    if ssh_pubkey:
        r_keys = adb_install_root_file(
            serial,
            f"{ssh_pubkey}\n",
            f"{chroot_dir}/root/.ssh/authorized_keys",
            mode="0600",
            owner="0:0",
            cmd_runner=cmd_runner,
            timeout=20.0,
        )
    all_ok = bool(r_host.get("ok", True)) and bool(r_hosts.get("ok", True)) and bool(r_keys.get("ok", True))
    err = ""
    if not r_keys.get("ok", True):
        err = f"Failed writing chroot authorized_keys: {r_keys.get('detail') or 'error'}"
    elif not r_host.get("ok", True):
        err = f"Failed writing chroot hostname: {r_host.get('detail') or 'error'}"
    elif not r_hosts.get("ok", True):
        err = f"Failed writing chroot hosts: {r_hosts.get('detail') or 'error'}"
    return {"ok": all_ok, "error": err, "hostname": r_host, "hosts": r_hosts, "authorized_keys": r_keys}


def _verify_debian_ssh_and_uids(
    serial: str,
    phone_ip: str,
    *,
    ssh_identity_path: Path | None = None,
    host_key_options: Sequence[str] = (),
    cmd_runner: CommandRunner | None = None,
) -> dict[str, Any]:
    """Verify passwordless SSH to Debian 13 (`trixie`) and confirm ONLY UID-0 sshd/worker PIDs run."""
    ssh_argv = _build_debian_ssh_base_argv(
        phone_ip, ssh_identity_path=ssh_identity_path, host_key_options=host_key_options
    ) + [
        "cat",
        "/etc/os-release",
    ]
    ssh_res = _run_host_cmd(ssh_argv, cmd_runner=cmd_runner, timeout=20.0)
    os_release = (ssh_res.stdout or "").strip()
    debian13_ok = (
        ssh_res.returncode == 0
        and ("Debian GNU/Linux 13" in os_release or "trixie" in os_release.lower())
    )

    pid_audit_script = (
        "export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH\n"
        f"{_PROC_OWNER_SH}\n"
        "for _st in /proc/[0-9]*/status; do\n"
        '  [ -r "$_st" ] || continue\n'
        '  _pdir="${_st%/status}"\n'
        '  _pid="${_pdir#/proc/}"\n'
        '  proc_owner "$_st" || continue\n'
        '  _cmd="$(tr \'\\0\' \' \' < "$_pdir/cmdline" 2>/dev/null || true)"\n'
        '  case "$_cmd" in *phonecluster_cli*|*sshd*) ;; *) continue ;; esac\n'
        '  if printf \'%s\\n\' "$_cmd" | grep -Eq \'phonecluster_cli\\.py.*worker\' 2>/dev/null; then\n'
        '    printf \'PROC|worker|%s|%s|%s\\n\' "$_uid" "$_pid" "$_cmd"\n'
        '  elif printf \'%s\\n\' "$_cmd" | grep -Eq \'(^|[[:space:]/:])sshd([[:space:]]|$)\' 2>/dev/null; then\n'
        '    printf \'PROC|sshd|%s|%s|%s\\n\' "$_uid" "$_pid" "$_cmd"\n'
        "  fi\n"
        "done\n"
    )
    pid_res = adb_run_root(serial, pid_audit_script, timeout=20.0, cmd_runner=cmd_runner)

    root_sshd_pids: list[int] = []
    root_worker_pids: list[int] = []
    non_root_procs: list[dict[str, Any]] = []
    for raw_line in (pid_res.stdout or "").splitlines():
        line = raw_line.strip()
        if not line.startswith("PROC|"):
            continue
        parts = line.split("|", 4)
        if len(parts) < 5:
            continue
        _, role, uid_s, pid_s, cmdline = parts
        if not uid_s.isdigit() or not pid_s.isdigit():
            continue
        uid_val = int(uid_s)
        pid_val = int(pid_s)
        if uid_val == 0:
            if role == "sshd":
                root_sshd_pids.append(pid_val)
            elif role == "worker":
                root_worker_pids.append(pid_val)
        else:
            non_root_procs.append(
                {"role": role, "uid": uid_val, "pid": pid_val, "cmdline": cmdline[:160]}
            )

    uid0_only = (
        pid_res.returncode == 0
        and len(root_sshd_pids) >= 1
        and len(root_worker_pids) >= 1
        and len(non_root_procs) == 0
    )
    verified = bool(debian13_ok and uid0_only)
    return {
        "ok": verified,
        "verified": verified,
        "ssh_ok": ssh_res.returncode == 0,
        "debian13_detected": debian13_ok,
        "os_release": os_release[:400],
        "uid0_only": uid0_only,
        "root_sshd_pids": root_sshd_pids,
        "root_worker_pids": root_worker_pids,
        "non_root_procs": non_root_procs,
        "ssh_returncode": ssh_res.returncode,
        "pid_audit_returncode": pid_res.returncode,
    }


# ---------------------------------------------------------------------------
# 4. Direct Tier 2 Provisioning (Zero Termux)
# ---------------------------------------------------------------------------

def provision_tier2_debian(
    serial: str,
    node_id: str,
    config_path: Path | str,
    *,
    slot_idx: int = 1,
    prefix: str = DEFAULT_USB_SUBNET_PREFIX,
    chroot_dir: str = DEFAULT_DEBIAN_CHROOT_DIR,
    wifi_host: str = "",
    dual_plane: bool | None = None,
    usb_vendor_id: str = "",
    usb_iface: str = "",
    ssh_pubkey: str = "",
    cache_path: Path | str | None = None,
    rebuild_rootfs: bool = False,
    airgap_apt: bool = False,
    gateway_port: int = 8888,
    dry_run: bool = False,
    home_dir: Path | None = None,
    repo_root: Path | None = None,
    arch: str | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    cmd_runner: CommandRunner | None = None,
    nft_persist_path: Path | None = None,
) -> dict[str, Any]:
    """Direct Tier 2 Debian 13 ARM64 provisioning over ADB (Zero Termux APKs ever installed)."""
    clean_serial = validate_usb_pin_serial(serial)
    clean_node_id = validate_tier2_node_id(node_id)
    clean_idx = _validate_slot_idx(slot_idx)
    clean_prefix = validate_subnet_prefix(prefix)
    clean_chroot = validate_tier2_chroot_dir(chroot_dir)
    clean_wifi_host = validate_host(wifi_host) if wifi_host else ""
    clean_vid = validate_usb_vendor_id(usb_vendor_id) if usb_vendor_id else ""
    clean_iface = validate_iface_name(usb_iface) if usb_iface else f"pcusb{clean_idx}"
    clean_pub_in = validate_ssh_pubkey(ssh_pubkey)
    clean_gw_port = _validate_port(gateway_port, "gateway_port")

    eff_dual_plane = bool(dual_plane) if dual_plane is not None else bool(clean_wifi_host)
    host_ip = f"{clean_prefix}.{clean_idx}.1"
    phone_ip = f"{clean_prefix}.{clean_idx}.2"

    cfg_path = resolve_config_path(config_path)
    cfg = load_config(cfg_path)
    secrets_to_redact = _collect_config_secrets(cfg)
    hp = _resolve_home_dir(home_dir)
    repo = _repo_root(repo_root)

    existing_node = next((n for n in cfg.nodes if n.id == clean_node_id), None)
    if existing_node is not None and existing_node.auth_token and existing_node.auth_token != cfg.auth_token:
        node_token = existing_node.auth_token
    else:
        node_token = generate_auth_token()
    secrets_to_redact.append(node_token)

    # 1. Build or get cached Debian 13 ARM64 rootfs (ZERO Termux APKs)
    rootfs_res = build_or_get_debian_rootfs(
        node_id=clean_node_id,
        ssh_pubkey=clean_pub_in,
        cache_path=cache_path,
        rebuild=rebuild_rootfs,
        dry_run=dry_run,
        home_dir=hp,
        cmd_runner=cmd_runner,
        arch=arch,
        which_fn=which_fn,
    )

    # Resolve effective SSH pubkey for cached-rootfs identity synchronization
    eff_pubkey = clean_pub_in
    if not eff_pubkey:
        pub_file = hp / ".ssh" / "id_ed25519.pub"
        if pub_file.is_file() and not pub_file.is_symlink():
            raw_pub = pub_file.read_text(encoding="utf-8", errors="replace").strip()
            if raw_pub:
                eff_pubkey = validate_ssh_pubkey(raw_pub)

    # 2. Prepare updated Master cluster.json node entry (strict pinned TLS invariant)
    staged_cfg = copy.deepcopy(cfg)
    staged_cfg._source = cfg._source

    node_tags: list[str] = [
        "worker",
        "debian-chroot",
        "tier2",
        "usb-hub",
        "usb-mode:rndis",
        f"usb-serial:{clean_serial}",
        f"usb-iface:{clean_iface}",
    ]
    if clean_vid:
        node_tags.append(f"usb-vid:{clean_vid}")
    if eff_dual_plane:
        node_tags.append("dual-plane")

    staged_node = NodeConfig(
        id=clean_node_id,
        host=phone_ip,
        role="worker",
        worker_port=existing_node.worker_port if (existing_node and existing_node.worker_port > 0) else DEFAULT_WORKER_PORT,
        ssh_port=22,
        ssh_user="root",
        max_concurrency=existing_node.max_concurrency if existing_node else 2,
        weight=existing_node.weight if existing_node else 1.0,
        tier=2,
        pool="services",
        tags=list(dict.fromkeys(node_tags)),
        notes=f"Tier 2 Native Debian 13 ARM64 chroot (zero-Termux, {clean_chroot})",
        auth_token=node_token,
        usb_host=phone_ip,
        wifi_host=clean_wifi_host,
        chroot_path=clean_chroot,
        tls_fingerprint=existing_node.tls_fingerprint if existing_node else "",
        legacy_http=False,
        usb_serial=clean_serial,
        usb_vendor_id=clean_vid or (existing_node.usb_vendor_id if existing_node else ""),
        usb_iface=clean_iface,
    )

    replaced = False
    for idx_n, existing in enumerate(staged_cfg.nodes):
        if existing.id == clean_node_id:
            staged_cfg.nodes[idx_n] = staged_node
            replaced = True
            break
    if not replaced:
        staged_cfg.nodes.append(staged_node)

    staged_cfg.network.require_worker_tls = True
    if eff_dual_plane:
        staged_cfg.transport.mode = "dual_plane"
    added_master_ips = _ensure_allowed_master_ips(
        staged_cfg,
        master_usb_ip=host_ip,
        dual_plane=eff_dual_plane,
    )

    scoped_cfg_dict = _build_scoped_worker_config(staged_cfg, staged_node, master_usb_ip=host_ip)
    scoped_cfg_json = json.dumps(scoped_cfg_dict, indent=2, allow_nan=False) + "\n"
    boot_script = render_tier2_magisk_boot_script(
        clean_idx,
        node_id=clean_node_id,
        prefix=clean_prefix,
        chroot_dir=clean_chroot,
        dual_plane=eff_dual_plane,
    )

    if dry_run:
        apt_proxy_res: dict[str, Any] | None = None
        if airgap_apt:
            apt_proxy_res = configure_airgap_apt_proxy(
                clean_serial,
                clean_node_id,
                cfg_path,
                chroot_dir=clean_chroot,
                slot_idx=clean_idx,
                prefix=clean_prefix,
                gateway_port=clean_gw_port,
                dry_run=True,
                cmd_runner=cmd_runner,
                verify_apt_update=False,
                host_ip_override=host_ip,
                phone_ip_override=phone_ip,
                nft_persist_path=nft_persist_path,
                _config_override=staged_cfg,
            )
        return _redact_payload(
            {
                "ok": True,
                "dry_run": True,
                "zero_termux": True,
                "termux_apks_installed": [],
                "serial": clean_serial,
                "node_id": clean_node_id,
                "slot_idx": clean_idx,
                "prefix": clean_prefix,
                "host_ip": host_ip,
                "phone_ip": phone_ip,
                "wifi_host": clean_wifi_host,
                "dual_plane": eff_dual_plane,
                "chroot_dir": clean_chroot,
                "tier": 2,
                "pool": "services",
                "ssh_user": "root",
                "ssh_port": 22,
                "legacy_http": False,
                "require_worker_tls": True,
                "added_allowed_master_ips": added_master_ips,
                "rootfs": rootfs_res,
                "magisk_boot_path": DEFAULT_MAGISK_USB_BOOT_PATH,
                "magisk_boot_script": boot_script,
                "scoped_config_path": f"{clean_chroot}/root/phonecluster/config/cluster.json",
                "airgap_apt": apt_proxy_res,
                "verification": {"checked": False, "verified": False, "dry_run": True},
            },
            extra_secrets=secrets_to_redact,
        )

    # 3. Push & extract Debian rootfs on phone
    rootfs_deploy = _push_and_extract_rootfs(
        clean_serial,
        str(rootfs_res["path"]),
        clean_chroot,
        cmd_runner=cmd_runner,
    )
    if not rootfs_deploy.get("ok"):
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "zero_termux": True,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": str(rootfs_deploy.get("detail") or "Rootfs deployment failed"),
                "rootfs": rootfs_res,
                "rootfs_deploy": rootfs_deploy,
            },
            extra_secrets=secrets_to_redact,
        )

    if rootfs_res.get("cached"):
        sync_id_res = _sync_node_identity_in_chroot(
            clean_serial,
            clean_node_id,
            clean_chroot,
            ssh_pubkey=eff_pubkey,
            cmd_runner=cmd_runner,
        )
        if not sync_id_res.get("ok"):
            return _redact_payload(
                {
                    "ok": False,
                    "dry_run": False,
                    "zero_termux": True,
                    "serial": clean_serial,
                    "node_id": clean_node_id,
                    "error": str(sync_id_res.get("error") or "Failed syncing chroot identity/SSH keys"),
                    "rootfs": rootfs_res,
                },
                extra_secrets=secrets_to_redact,
            )

    # 4. Package Master repo code, push to /data/local/tmp/, extract to <chroot>/root/phonecluster, clean up
    code_fd, code_tar_name = tempfile.mkstemp(prefix=".pc-tier2-code-", suffix=".tar.gz")
    os.close(code_fd)
    local_code_tar = Path(code_tar_name)
    remote_code_tar = "/data/local/tmp/phonecluster-code.tar.gz"
    try:
        packaged_files = _package_repo_code(repo, local_code_tar)
        push_code_res = adb_run(
            clean_serial,
            ["push", str(local_code_tar), remote_code_tar],
            timeout=180.0,
            cmd_runner=cmd_runner,
        )
    finally:
        local_code_tar.unlink(missing_ok=True)

    if push_code_res.returncode != 0:
        err = (push_code_res.stderr or push_code_res.stdout or f"rc={push_code_res.returncode}").strip()[:240]
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "zero_termux": True,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": f"adb push code tarball failed: {err}",
                "rootfs": rootfs_res,
            },
            extra_secrets=secrets_to_redact,
        )

    q_chroot = shlex.quote(clean_chroot)
    q_code_tar = shlex.quote(remote_code_tar)
    code_extract_script = (
        "export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH\n"
        "set -eu\n"
        f"CHROOT_DIR={q_chroot}\n"
        f"TMP_TAR={q_code_tar}\n"
        'trap \'rm -f "$TMP_TAR"\' EXIT\n'
        'mkdir -p "$CHROOT_DIR/root/phonecluster/config" "$CHROOT_DIR/root/phonecluster/logs"\n'
        "if [ -x /data/adb/magisk/busybox ]; then\n"
        '  /data/adb/magisk/busybox tar -xzf "$TMP_TAR" -C "$CHROOT_DIR/root/phonecluster"\n'
        "else\n"
        '  tar -xzf "$TMP_TAR" -C "$CHROOT_DIR/root/phonecluster"\n'
        "fi\n"
        'chown -R 0:0 "$CHROOT_DIR/root/phonecluster"\n'
        'rm -f "$TMP_TAR"\n'
    )
    code_ext_res = adb_run_root(clean_serial, code_extract_script, timeout=180.0, cmd_runner=cmd_runner)
    if code_ext_res.returncode != 0:
        err = (code_ext_res.stderr or code_ext_res.stdout or f"rc={code_ext_res.returncode}").strip()[:240]
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "zero_termux": True,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": f"Extracting PhoneCluster code into Debian chroot failed: {err}",
                "rootfs": rootfs_res,
            },
            extra_secrets=secrets_to_redact,
        )

    # 5. Snapshot previous cluster.json before live mutation & install scoped worker config (0600, 0:0)
    prev_cfg_snapshot = load_config(cfg_path)
    ssh_privkey = _resolve_master_ssh_privkey(home_dir)
    scoped_cfg_dest = f"{clean_chroot}/root/phonecluster/config/cluster.json"
    scoped_cfg_install = adb_install_root_file(
        clean_serial,
        scoped_cfg_json,
        scoped_cfg_dest,
        mode="0600",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=30.0,
    )
    if not scoped_cfg_install.get("ok"):
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "zero_termux": True,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": str(scoped_cfg_install.get("detail") or "Failed writing scoped worker config"),
                "scoped_config_install": scoped_cfg_install,
            },
            extra_secrets=secrets_to_redact,
        )

    # 6. Install unified Magisk boot script & invoke `--now` in global mount namespace (`su -mm`)
    boot_install = adb_install_root_file(
        clean_serial,
        boot_script,
        DEFAULT_MAGISK_USB_BOOT_PATH,
        mode="0755",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=30.0,
    )
    if not boot_install.get("ok"):
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "zero_termux": True,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": str(boot_install.get("detail") or "Failed installing Magisk boot script"),
                "boot_install": boot_install,
            },
            extra_secrets=secrets_to_redact,
        )

    boot_exec = adb_run_root(
        clean_serial,
        f"sh {shlex.quote(DEFAULT_MAGISK_USB_BOOT_PATH)} --now\n",
        timeout=180.0,  # the first start creates SSH keys, which takes an old phone a while
        mount_master=True,
        cmd_runner=cmd_runner,
    )

    # Take the phone's SSH keys over the USB cable, so nothing on the network can pose as it, not even the first time.
    known_hosts = known_hosts_path(cfg_path)
    known_before = read_known(known_hosts).get(host_alias(clean_node_id), [])
    if not learn_over_adb(clean_serial, clean_node_id, f"{clean_chroot}/etc/ssh", cfg_path, cmd_runner=cmd_runner):
        set_known(known_hosts, clean_node_id, [])  # those of the system that was there before

    # Persist staged config temporarily if air-gapped APT needs gateway saved, rolling back if verification fails
    save_config(staged_cfg, cfg_path)

    # 7. Optional air-gapped APT proxy setup
    apt_proxy_res = None
    if airgap_apt:
        apt_proxy_res = configure_airgap_apt_proxy(
            clean_serial,
            clean_node_id,
            cfg_path,
            chroot_dir=clean_chroot,
            slot_idx=clean_idx,
            prefix=clean_prefix,
            gateway_port=clean_gw_port,
            dry_run=False,
            cmd_runner=cmd_runner,
            verify_apt_update=True,
            host_ip_override=host_ip,
            phone_ip_override=phone_ip,
            nft_persist_path=nft_persist_path,
            home_dir=home_dir,
            ssh_identity_path=ssh_privkey,
        )

    # 8. Verify passwordless SSH to Debian 13 & UID-0-only PIDs
    verification = _verify_debian_ssh_and_uids(
        clean_serial,
        phone_ip,
        ssh_identity_path=ssh_privkey,
        host_key_options=ssh_options(clean_node_id, known_hosts_path(cfg_path)),
        cmd_runner=cmd_runner,
    )

    overall_ok = (
        boot_exec.returncode == 0
        and bool(verification.get("verified"))
        and (True if apt_proxy_res is None else bool(apt_proxy_res.get("ok")))
    )
    if not overall_ok:
        try:
            prev_cfg_snapshot._source = load_config(cfg_path)._source
        except Exception:
            prev_cfg_snapshot._source = None
        save_config(prev_cfg_snapshot, cfg_path)
        set_known(known_hosts, clean_node_id, known_before)
    result = {
        "ok": overall_ok,
        "dry_run": False,
        "zero_termux": True,
        "termux_apks_installed": [],
        "serial": clean_serial,
        "node_id": clean_node_id,
        "slot_idx": clean_idx,
        "prefix": clean_prefix,
        "host_ip": host_ip,
        "phone_ip": phone_ip,
        "wifi_host": clean_wifi_host,
        "dual_plane": eff_dual_plane,
        "chroot_dir": clean_chroot,
        "tier": 2,
        "pool": "services",
        "ssh_user": "root",
        "ssh_port": 22,
        "legacy_http": False,
        "require_worker_tls": True,
        "config_path": str(cfg_path),
        "added_allowed_master_ips": added_master_ips,
        "rootfs": rootfs_res,
        "code_files_count": len(packaged_files),
        "scoped_config_path": scoped_cfg_dest,
        "scoped_config_install": scoped_cfg_install,
        "magisk_boot_path": DEFAULT_MAGISK_USB_BOOT_PATH,
        "boot_install": boot_install,
        "boot_exec_rc": boot_exec.returncode,
        "airgap_apt": apt_proxy_res,
        "verification": verification,
    }
    if not overall_ok:
        reasons: list[str] = []
        if boot_exec.returncode != 0:
            reasons.append(f"Magisk boot script --now failed (rc={boot_exec.returncode})")
        if not verification.get("debian13_detected"):
            reasons.append("Debian 13 SSH verification failed")
        if not verification.get("uid0_only"):
            reasons.append("UID-0-only sshd/worker verification failed")
        if apt_proxy_res is not None and not apt_proxy_res.get("ok"):
            reasons.append("Air-gapped APT proxy verification failed")
        result["error"] = "; ".join(reasons) or "Tier 2 provisioning verification failed"
    return _redact_payload(result, extra_secrets=secrets_to_redact)


# ---------------------------------------------------------------------------
# 5. Termux -> Debian 13 Migration (`--upgrade-tier2 <node_id>`)
# ---------------------------------------------------------------------------

def migrate_termux_to_debian(
    serial: str,
    node_id: str,
    config_path: Path | str,
    *,
    chroot_dir: str = DEFAULT_DEBIAN_CHROOT_DIR,
    slot_idx: int | None = None,
    prefix: str = "",
    dual_plane: bool | None = None,
    ssh_pubkey: str = "",
    cache_path: Path | str | None = None,
    rebuild_rootfs: bool = False,
    airgap_apt: bool = False,
    gateway_port: int = 8888,
    uninstall_termux: bool = False,
    dry_run: bool = False,
    home_dir: Path | None = None,
    arch: str | None = None,
    which_fn: Callable[[str], str | None] | None = None,
    cmd_runner: CommandRunner | None = None,
    nft_persist_path: Path | None = None,
) -> dict[str, Any]:
    """Migrate an existing Termux Tier 1 worker node to Native Tier 2 Debian 13 ARM64 chroot.

    - Preserves `/root/phonecluster/` and `/root/.phonecluster/` (including pinned TLS cert/key).
    - Kills ONLY non-root (`uid != 0`) `phonecluster_cli` and `sshd` PIDs so port `8765` hands off cleanly.
    - Removes Termux boot scripts (`01-phonecluster.sh`, legacy `00-start-cluster.sh`).
    - Updates Master `cluster.json` preserving `auth_token`, `tls_fingerprint`, `legacy_http=False`,
      and `network.require_worker_tls=True`.
    - Installs unified Magisk boot script & runs `--now`.
    - ONLY AFTER Debian 13 SSH + UID-0-only PID verification succeeds, uninstalls Termux packages
      when `uninstall_termux=True`.
    """
    clean_serial = validate_usb_pin_serial(serial)
    clean_node_id = validate_tier2_node_id(node_id)
    clean_chroot = validate_tier2_chroot_dir(chroot_dir)
    clean_pub_in = validate_ssh_pubkey(ssh_pubkey)
    clean_gw_port = _validate_port(gateway_port, "gateway_port")

    cfg_path = resolve_config_path(config_path)
    cfg = load_config(cfg_path)
    existing_node = cfg.get_node(clean_node_id)
    secrets_to_redact = _collect_config_secrets(cfg)
    hp = _resolve_home_dir(home_dir)

    fallback_idx = _validate_slot_idx(slot_idx) if slot_idx is not None else 1
    default_pfx = validate_subnet_prefix(prefix) if prefix else DEFAULT_USB_SUBNET_PREFIX
    inferred_pfx, inferred_idx, _, _ = node_usb_subnet_info(
        existing_node,
        fallback_index=fallback_idx,
        default_prefix=default_pfx,
    )
    eff_prefix = validate_subnet_prefix(prefix) if prefix else inferred_pfx
    eff_idx = _validate_slot_idx(slot_idx) if slot_idx is not None else inferred_idx
    host_ip = f"{eff_prefix}.{eff_idx}.1"
    phone_ip = f"{eff_prefix}.{eff_idx}.2"
    eff_dual_plane = bool(dual_plane) if dual_plane is not None else existing_node.has_dual_plane()

    # Preserve existing node auth_token & tls_fingerprint intact
    preserved_token = existing_node.auth_token
    preserved_fp = existing_node.tls_fingerprint
    if not preserved_token or preserved_token == cfg.auth_token:
        preserved_token = generate_auth_token()
        secrets_to_redact.append(preserved_token)

    # 1. Build or get cached Debian 13 ARM64 rootfs
    rootfs_res = build_or_get_debian_rootfs(
        node_id=clean_node_id,
        ssh_pubkey=clean_pub_in,
        cache_path=cache_path,
        rebuild=rebuild_rootfs,
        dry_run=dry_run,
        home_dir=hp,
        cmd_runner=cmd_runner,
        arch=arch,
        which_fn=which_fn,
    )

    eff_pubkey = clean_pub_in
    if not eff_pubkey:
        pub_file = hp / ".ssh" / "id_ed25519.pub"
        if pub_file.is_file() and not pub_file.is_symlink():
            raw_pub = pub_file.read_text(encoding="utf-8", errors="replace").strip()
            if raw_pub:
                eff_pubkey = validate_ssh_pubkey(raw_pub)

    # 2. Prepare updated Master cluster.json (preserving auth_token & tls_fingerprint)
    staged_cfg = copy.deepcopy(cfg)
    staged_cfg._source = cfg._source
    staged_node = staged_cfg.get_node(clean_node_id)
    staged_node.tier = 2
    staged_node.pool = "services"
    staged_node.ssh_user = "root"
    staged_node.ssh_port = 22
    staged_node.chroot_path = clean_chroot
    staged_node.auth_token = preserved_token
    staged_node.tls_fingerprint = preserved_fp
    staged_node.legacy_http = False
    if not staged_node.usb_serial:
        staged_node.usb_serial = clean_serial
    updated_tags = [t for t in (staged_node.tags or []) if t != "termux"]
    for tag in ("debian-chroot", "tier2"):
        if tag not in updated_tags:
            updated_tags.append(tag)
    staged_node.tags = updated_tags
    staged_cfg.network.require_worker_tls = True
    added_master_ips = _ensure_allowed_master_ips(
        staged_cfg,
        master_usb_ip=host_ip,
        dual_plane=eff_dual_plane,
    )

    scoped_cfg_dict = _build_scoped_worker_config(staged_cfg, staged_node, master_usb_ip=host_ip)
    scoped_cfg_json = json.dumps(scoped_cfg_dict, indent=2, allow_nan=False) + "\n"
    boot_script = render_tier2_magisk_boot_script(
        eff_idx,
        node_id=clean_node_id,
        prefix=eff_prefix,
        chroot_dir=clean_chroot,
        dual_plane=eff_dual_plane,
    )

    if dry_run:
        apt_proxy_res: dict[str, Any] | None = None
        if airgap_apt:
            apt_proxy_res = configure_airgap_apt_proxy(
                clean_serial,
                clean_node_id,
                cfg_path,
                chroot_dir=clean_chroot,
                slot_idx=eff_idx,
                prefix=eff_prefix,
                gateway_port=clean_gw_port,
                dry_run=True,
                cmd_runner=cmd_runner,
                verify_apt_update=False,
                host_ip_override=host_ip,
                phone_ip_override=phone_ip,
                nft_persist_path=nft_persist_path,
                _config_override=staged_cfg,
            )
        return _redact_payload(
            {
                "ok": True,
                "dry_run": True,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "slot_idx": eff_idx,
                "prefix": eff_prefix,
                "host_ip": host_ip,
                "phone_ip": phone_ip,
                "dual_plane": eff_dual_plane,
                "chroot_dir": clean_chroot,
                "tier": 2,
                "pool": "services",
                "ssh_user": "root",
                "ssh_port": 22,
                "tls_fingerprint_preserved": bool(preserved_fp),
                "legacy_http": False,
                "require_worker_tls": True,
                "added_allowed_master_ips": added_master_ips,
                "rootfs": rootfs_res,
                "magisk_boot_path": DEFAULT_MAGISK_USB_BOOT_PATH,
                "magisk_boot_script": boot_script,
                "airgap_apt": apt_proxy_res,
                "uninstall_termux_requested": bool(uninstall_termux),
                "termux_uninstalled": False,
                "planned_uninstall_packages": list(TERMUX_PACKAGES) if uninstall_termux else [],
                "verification": {"checked": False, "verified": False, "dry_run": True},
            },
            extra_secrets=secrets_to_redact,
        )

    # 3. Push & extract Debian rootfs on phone
    rootfs_deploy = _push_and_extract_rootfs(
        clean_serial,
        str(rootfs_res["path"]),
        clean_chroot,
        cmd_runner=cmd_runner,
    )
    if not rootfs_deploy.get("ok"):
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": str(rootfs_deploy.get("detail") or "Rootfs deployment failed"),
                "termux_uninstalled": False,
                "rootfs": rootfs_res,
                "rootfs_deploy": rootfs_deploy,
            },
            extra_secrets=secrets_to_redact,
        )

    if rootfs_res.get("cached"):
        sync_id_res = _sync_node_identity_in_chroot(
            clean_serial,
            clean_node_id,
            clean_chroot,
            ssh_pubkey=eff_pubkey,
            cmd_runner=cmd_runner,
        )
        if not sync_id_res.get("ok"):
            return _redact_payload(
                {
                    "ok": False,
                    "dry_run": False,
                    "serial": clean_serial,
                    "node_id": clean_node_id,
                    "error": str(sync_id_res.get("error") or "Failed syncing chroot identity/SSH keys"),
                    "termux_uninstalled": False,
                    "rootfs": rootfs_res,
                },
                extra_secrets=secrets_to_redact,
            )

    # 4. Copy Termux phonecluster + .phonecluster (preserving TLS certs/key & identity),
    #    kill ONLY non-root (uid != 0) phonecluster_cli & sshd PIDs, and remove Termux boot scripts.
    q_chroot = shlex.quote(clean_chroot)
    migrate_script = (
        "export PATH=/system/bin:/system/xbin:/vendor/bin:$PATH\n"
        "set -eu\n"
        f"CHROOT_DIR={q_chroot}\n"
        "THOME='/data/data/com.termux/files/home'\n"
        'mkdir -p "$CHROOT_DIR/root"\n'
        f"{_PROC_OWNER_SH}\n"
        # The worker already moved to Debian? Then the Termux copy is an old one, and copying it once more (for example to
        # uninstall Termux afterwards) would delete everything the apps have saved since.
        'moved=""\n'
        'if [ -d "$CHROOT_DIR/root/.phonecluster" ]; then\n'
        "  for _st in /proc/[0-9]*/status; do\n"
        '    _cmd="$(tr \'\\0\' \' \' < "${_st%/status}/cmdline" 2>/dev/null || true)"\n'
        '    case "$_cmd" in *phonecluster_cli.py*worker*) ;; *) continue ;; esac\n'
        '    proc_owner "$_st" || continue\n'
        '    if [ "$_uid" = 0 ]; then moved=1; else moved=""; break; fi\n'
        "  done\n"
        "fi\n"
        'if [ -z "$moved" ] && [ -d "$THOME/phonecluster" ]; then\n'
        '  rm -rf "$CHROOT_DIR/root/phonecluster"\n'
        '  cp -a "$THOME/phonecluster" "$CHROOT_DIR/root/phonecluster" 2>/dev/null || { rm -rf "$CHROOT_DIR/root/phonecluster"; cp -rp "$THOME/phonecluster" "$CHROOT_DIR/root/phonecluster"; }\n'
        '  chown -R 0:0 "$CHROOT_DIR/root/phonecluster"\n'
        '  if [ -f "$CHROOT_DIR/root/phonecluster/config/cluster.json" ]; then\n'
        '    chmod 600 "$CHROOT_DIR/root/phonecluster/config/cluster.json"\n'
        "  fi\n"
        "fi\n"
        'if [ -z "$moved" ] && [ -d "$THOME/.phonecluster" ]; then\n'
        '  rm -rf "$CHROOT_DIR/root/.phonecluster"\n'
        '  cp -a "$THOME/.phonecluster" "$CHROOT_DIR/root/.phonecluster" 2>/dev/null || { rm -rf "$CHROOT_DIR/root/.phonecluster"; cp -rp "$THOME/.phonecluster" "$CHROOT_DIR/root/.phonecluster"; }\n'
        '  chown -R 0:0 "$CHROOT_DIR/root/.phonecluster"\n'
        '  if [ -d "$CHROOT_DIR/root/.phonecluster/tls" ]; then\n'
        '    chmod 700 "$CHROOT_DIR/root/.phonecluster/tls"\n'
        "  fi\n"
        '  for _kf in "$CHROOT_DIR/root/.phonecluster/tls/"*key*.pem; do\n'
        '    if [ -f "$_kf" ]; then\n'
        '      chmod 600 "$_kf"\n'
        "    fi\n"
        "  done\n"
        "fi\n"
        'killed=""\n'
        "for _st in /proc/[0-9]*/status; do\n"
        '  [ -r "$_st" ] || continue\n'
        '  _pdir="${_st%/status}"\n'
        '  _pid="${_pdir#/proc/}"\n'
        '  proc_owner "$_st" || continue\n'
        '  [ "$_uid" = "0" ] && continue\n'
        '  _cmd="$(tr \'\\0\' \' \' < "$_pdir/cmdline" 2>/dev/null || true)"\n'
        '  case "$_cmd" in *phonecluster_cli*|*sshd*) ;; *) continue ;; esac\n'
        '  if printf \'%s\\n\' "$_cmd" | grep -Eq \'(phonecluster_cli|(^|[[:space:]/:])sshd([[:space:]]|$))\' 2>/dev/null; then\n'
        '    kill -TERM "$_pid" 2>/dev/null || true\n'
        '    killed="$killed $_pid"\n'
        "  fi\n"
        "done\n"
        'if [ -n "$killed" ]; then\n'
        "  sleep 1\n"
        "  for _pid in $killed; do\n"
        '    if [ -d "/proc/$_pid" ]; then\n'
        '      kill -KILL "$_pid" 2>/dev/null || true\n'
        "    fi\n"
        "  done\n"
        "fi\n"
        'rm -f "$THOME/.termux/boot/01-phonecluster.sh" "$THOME/.termux/boot/00-start-cluster.sh"\n'
    )
    mig_res = adb_run_root(clean_serial, migrate_script, timeout=180.0, cmd_runner=cmd_runner)
    if mig_res.returncode != 0:
        err = (mig_res.stderr or mig_res.stdout or f"rc={mig_res.returncode}").strip()[:240]
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": f"Termux state copy / non-root PID handoff failed: {err}",
                "termux_uninstalled": False,
            },
            extra_secrets=secrets_to_redact,
        )

    # 5. Snapshot previous cluster.json before live mutation & refresh scoped worker config inside chroot
    prev_cfg_snapshot = load_config(cfg_path)
    ssh_privkey = _resolve_master_ssh_privkey(home_dir)
    scoped_cfg_dest = f"{clean_chroot}/root/phonecluster/config/cluster.json"
    scoped_cfg_install = adb_install_root_file(
        clean_serial,
        scoped_cfg_json,
        scoped_cfg_dest,
        mode="0600",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=30.0,
    )
    if not scoped_cfg_install.get("ok"):
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": str(scoped_cfg_install.get("detail") or "Failed writing scoped worker config"),
                "scoped_config_install": scoped_cfg_install,
                "termux_uninstalled": False,
            },
            extra_secrets=secrets_to_redact,
        )

    # 6. Install unified Magisk boot script & invoke `--now` in global mount namespace (`su -mm`)
    boot_install = adb_install_root_file(
        clean_serial,
        boot_script,
        DEFAULT_MAGISK_USB_BOOT_PATH,
        mode="0755",
        owner="0:0",
        cmd_runner=cmd_runner,
        timeout=30.0,
    )
    if not boot_install.get("ok"):
        return _redact_payload(
            {
                "ok": False,
                "dry_run": False,
                "serial": clean_serial,
                "node_id": clean_node_id,
                "error": str(boot_install.get("detail") or "Failed installing Magisk boot script"),
                "boot_install": boot_install,
                "termux_uninstalled": False,
            },
            extra_secrets=secrets_to_redact,
        )

    boot_exec = adb_run_root(
        clean_serial,
        f"sh {shlex.quote(DEFAULT_MAGISK_USB_BOOT_PATH)} --now\n",
        timeout=180.0,  # the first start creates SSH keys, which takes an old phone a while
        mount_master=True,
        cmd_runner=cmd_runner,
    )

    # Take the phone's SSH keys over the USB cable, so nothing on the network can pose as it, not even the first time.
    known_hosts = known_hosts_path(cfg_path)
    known_before = read_known(known_hosts).get(host_alias(clean_node_id), [])
    if not learn_over_adb(clean_serial, clean_node_id, f"{clean_chroot}/etc/ssh", cfg_path, cmd_runner=cmd_runner):
        set_known(known_hosts, clean_node_id, [])  # those of the system that was there before

    # Persist staged config before optional air-gapped APT proxy verification; roll back if verification fails!
    save_config(staged_cfg, cfg_path)

    # 7. Optional air-gapped APT proxy setup
    apt_proxy_res = None
    if airgap_apt:
        apt_proxy_res = configure_airgap_apt_proxy(
            clean_serial,
            clean_node_id,
            cfg_path,
            chroot_dir=clean_chroot,
            slot_idx=eff_idx,
            prefix=eff_prefix,
            gateway_port=clean_gw_port,
            dry_run=False,
            cmd_runner=cmd_runner,
            verify_apt_update=True,
            host_ip_override=host_ip,
            phone_ip_override=phone_ip,
            nft_persist_path=nft_persist_path,
            home_dir=home_dir,
            ssh_identity_path=ssh_privkey,
        )

    # 8. Verify Debian 13 SSH + UID-0-only PIDs
    verification = _verify_debian_ssh_and_uids(
        clean_serial,
        phone_ip,
        ssh_identity_path=ssh_privkey,
        host_key_options=ssh_options(clean_node_id, known_hosts_path(cfg_path)),
        cmd_runner=cmd_runner,
    )

    overall_ok = (
        boot_exec.returncode == 0
        and bool(scoped_cfg_install.get("ok"))
        and bool(verification.get("verified"))
        and (True if apt_proxy_res is None else bool(apt_proxy_res.get("ok")))
    )
    if not overall_ok:
        try:
            prev_cfg_snapshot._source = load_config(cfg_path)._source
        except Exception:
            prev_cfg_snapshot._source = None
        save_config(prev_cfg_snapshot, cfg_path)
        set_known(known_hosts, clean_node_id, known_before)

    # 9. ONLY AFTER full verification succeeds (`overall_ok`), optionally uninstall Termux packages
    termux_uninstalled = False
    uninstall_results: dict[str, Any] = {}
    uninstall_skipped_reason = ""
    if uninstall_termux:
        if overall_ok:
            all_uninstalled = True
            for pkg in TERMUX_PACKAGES:
                u_res = adb_run(
                    clean_serial,
                    ["uninstall", pkg],
                    timeout=60.0,
                    cmd_runner=cmd_runner,
                )
                uninstall_results[pkg] = {
                    "ok": u_res.returncode == 0,
                    "returncode": u_res.returncode,
                    "detail": (u_res.stdout or u_res.stderr or "").strip()[:160],
                }
                if u_res.returncode != 0:
                    all_uninstalled = False
            termux_uninstalled = all_uninstalled
        else:
            uninstall_skipped_reason = (
                "Debian 13 verification/provisioning did not fully succeed; preserving Termux packages for safe recovery."
            )
    result: dict[str, Any] = {
        "ok": overall_ok,
        "dry_run": False,
        "serial": clean_serial,
        "node_id": clean_node_id,
        "slot_idx": eff_idx,
        "prefix": eff_prefix,
        "host_ip": host_ip,
        "phone_ip": phone_ip,
        "dual_plane": eff_dual_plane,
        "chroot_dir": clean_chroot,
        "tier": 2,
        "pool": "services",
        "ssh_user": "root",
        "ssh_port": 22,
        "tls_fingerprint_preserved": bool(preserved_fp),
        "legacy_http": False,
        "require_worker_tls": True,
        "config_path": str(cfg_path),
        "added_allowed_master_ips": added_master_ips,
        "rootfs": rootfs_res,
        "scoped_config_install": scoped_cfg_install,
        "magisk_boot_path": DEFAULT_MAGISK_USB_BOOT_PATH,
        "boot_install": boot_install,
        "boot_exec_rc": boot_exec.returncode,
        "airgap_apt": apt_proxy_res,
        "verification": verification,
        "uninstall_termux_requested": bool(uninstall_termux),
        "termux_uninstalled": termux_uninstalled,
        "termux_uninstall_results": uninstall_results,
    }
    if uninstall_skipped_reason:
        result["termux_uninstall_skipped_reason"] = uninstall_skipped_reason
    if not overall_ok:
        reasons: list[str] = []
        if boot_exec.returncode != 0:
            reasons.append(f"Magisk boot script --now failed (rc={boot_exec.returncode})")
        if not verification.get("debian13_detected"):
            reasons.append("Debian 13 SSH verification failed")
        if not verification.get("uid0_only"):
            reasons.append("UID-0-only sshd/worker verification failed")
        if apt_proxy_res is not None and not apt_proxy_res.get("ok"):
            reasons.append("Air-gapped APT proxy verification failed")
        result["error"] = "; ".join(reasons) or "Termux-to-Debian 13 migration verification failed"
    return _redact_payload(result, extra_secrets=secrets_to_redact)
