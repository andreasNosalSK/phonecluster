"""Mixed-architecture normalization and mobile/Linux platform detection.

Zero external dependencies (Python 3.9+ stdlib only).
Provides:
- Canonical architecture normalization (`aarch64 -> arm64`, `x86_64 -> amd64`,
  `armv7l/armv8l -> armhf`, `riscv64 -> riscv64`) and mixed-arch manifest
  validation (`normalize_profile_arches`, `is_node_arch_compatible`).
- Hermetic, pure platform detection (`detect_platform_info`) for worker
  `/health` telemetry across:
  - Tier 1: Android Termux (`tier1_termux`)
  - Tier 2: Rooted Debian chroot / ARM Linux (`tier2_debian`)
  - Tier 2b: Android 16 AVF Linux Terminal `crosvm` Debian VM (`tier2b_avf`)
  - Tier 3: Ubuntu Touch (UBports) with Snap Docker (`tier3_ubuntu_touch`)
  - Tier 3p: postmarketOS / Nura / Alpine OpenRC with native Docker (`tier3p_postmarketos`)
  - Mixed-Arch PC / Server: x86_64 Linux (`amd64_linux`)
"""

from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path
from typing import Any, Callable, Mapping

SUPPORTED_ARCHES: tuple[str, ...] = ("arm64", "amd64", "armhf", "riscv64")
DEFAULT_LEGACY_ARCHES: tuple[str, ...] = ("arm64",)
ARCH_ALIASES: dict[str, str] = {
    "aarch64": "arm64",
    "arm64": "arm64",
    "x86_64": "amd64",
    "amd64": "amd64",
    "armv7l": "armhf",
    "armv8l": "armhf",
    "armhf": "armhf",
    "riscv64": "riscv64",
}

_DEFAULT_OS_RELEASE_PATH = Path("/etc/os-release")
_DEFAULT_PROC_CMDLINE_PATH = Path("/proc/cmdline")
_DEFAULT_OPENRC_RUN_DIR = Path("/run/openrc")
_DEFAULT_SYSTEMD_RUN_DIR = Path("/run/systemd/system")
_DEFAULT_RC_CONF_PATH = Path("/etc/rc.conf")
_DEFAULT_UBUNTU_TOUCH_CHANNEL_PATH = Path("/etc/system-image/channel.ini")
_DEFAULT_UBUNTU_TOUCH_BUILD_PATH = Path("/etc/ubuntu-build")
_DEFAULT_SNAP_BIN_DIR = Path("/snap/bin")
_DEFAULT_SNAP_DOCKER_VAR_DIR = Path("/var/snap/docker")
_DEFAULT_DEBIAN_VERSION_PATH = Path("/etc/debian_version")
_DEFAULT_DEV_DIR = Path("/dev")

_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSY_ENV_VALUES = frozenset({"0", "false", "no", "off"})


def normalize_arch(raw: str | None) -> str:
    """Normalize a raw CPU architecture string (e.g. `uname -m`) or return `'unknown'`."""
    if not isinstance(raw, str):
        return "unknown"
    key = raw.strip().lower()
    if not key:
        return "unknown"
    return ARCH_ALIASES.get(key, "unknown")


def normalize_profile_arches(
    raw_arches: Any,
    *,
    legacy_arch: str = "",
) -> list[str]:
    """Validate and normalize a profile's `arches` field with legacy `arch` fallback.

    - When `raw_arches` is `None`:
      - If `legacy_arch` is empty, defaults safely to `["arm64"]` (`DEFAULT_LEGACY_ARCHES`).
      - If `legacy_arch` is `"any"`, returns `list(SUPPORTED_ARCHES)`.
      - Otherwise normalizes `legacy_arch` via `ARCH_ALIASES` (raising `ValueError` if invalid).
    - When `raw_arches` is provided:
      - Requires a non-empty list/tuple (max 16 entries) of known architecture strings in
        `ARCH_ALIASES`, deduplicating while preserving order.
    """
    if raw_arches is None:
        if legacy_arch is not None and not isinstance(legacy_arch, str):
            raise ValueError(f"Legacy profile 'arch' must be a string (got {type(legacy_arch).__name__})")
        la = (legacy_arch or "").strip().lower()
        if not la:
            return list(DEFAULT_LEGACY_ARCHES)
        if la == "any":
            return list(SUPPORTED_ARCHES)
        mapped = ARCH_ALIASES.get(la)
        if mapped is None:
            raise ValueError(
                f"Unsupported architecture {legacy_arch!r} (supported: {', '.join(SUPPORTED_ARCHES)})"
            )
        return [mapped]

    if not isinstance(raw_arches, (list, tuple)) or not raw_arches or len(raw_arches) > 16:
        raise ValueError(
            "Profile 'arches' must be a non-empty list of 1..16 architecture names "
            f"(supported: {', '.join(SUPPORTED_ARCHES)})"
        )

    cleaned: list[str] = []
    for item in raw_arches:
        if not isinstance(item, str):
            raise ValueError(
                f"Profile 'arches' entries must be strings (got {type(item).__name__}: {item!r})"
            )
        key = item.strip().lower()
        mapped = ARCH_ALIASES.get(key)
        if mapped is None:
            raise ValueError(
                f"Unsupported architecture {item!r} in 'arches' "
                f"(supported: {', '.join(SUPPORTED_ARCHES)})"
            )
        if mapped not in cleaned:
            cleaned.append(mapped)
    return cleaned


def is_node_arch_compatible(
    profile_arches: list[str] | tuple[str, ...] | None,
    node_arch: str | None,
) -> bool:
    """Return True if a worker with `node_arch` can run a profile supporting `profile_arches`.

    Degrades gracefully during rolling upgrades when an older worker omits `arch`
    (`None`, `""`, or `"unknown"`): returns `True` when `"arm64"` is in `profile_arches`
    or `profile_arches` is empty, while refusing `amd64`-only workloads on legacy workers.
    """
    if profile_arches is None:
        norm_profile = list(DEFAULT_LEGACY_ARCHES)
    elif len(profile_arches) == 0:
        norm_profile = []
    else:
        norm_profile = normalize_profile_arches(list(profile_arches))

    raw_node = node_arch.strip().lower() if isinstance(node_arch, str) else ""
    if raw_node in ("", "unknown"):
        return (not norm_profile) or ("arm64" in norm_profile)

    norm_node = normalize_arch(raw_node)
    if norm_node == "unknown":
        # Worker explicitly reported an unsupported architecture (e.g. mips64)
        return not norm_profile
    return (not norm_profile) or (norm_node in norm_profile)


def extract_node_arch(health_or_node: Any) -> str:
    """Extract normalized architecture from a worker `/health` dict or node snapshot."""
    health: Any = health_or_node
    if not isinstance(health, Mapping) and hasattr(health_or_node, "health"):
        health = getattr(health_or_node, "health", None)
    if not isinstance(health, Mapping):
        return "unknown"
    plat = health.get("platform")
    if isinstance(plat, Mapping):
        p_arch = normalize_arch(plat.get("arch"))
        if p_arch != "unknown":
            return p_arch
    return normalize_arch(health.get("arch"))


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _parse_os_release(path: Path) -> dict[str, str]:
    text = _read_text_safe(path)
    kv: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        kv[k.strip()] = val
    return kv


def parse_openrc_cgroup_mode(rc_conf_path: Path = _DEFAULT_RC_CONF_PATH) -> str | None:
    """Parse active `rc_cgroup_mode=...` from an OpenRC `rc.conf` file (last active line wins)."""
    text = _read_text_safe(rc_conf_path)
    if not text:
        return None
    result: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not line.startswith("rc_cgroup_mode="):
            continue
        val = line.split("=", 1)[1]
        # Strip inline `# ...` comments safely outside quotes
        if "#" in val:
            val = val.split("#", 1)[0]
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1].strip()
        if val:
            result = val.lower()
    return result


def _has_vport_device(dev_dir: Path) -> bool:
    try:
        if not dev_dir.is_dir():
            return False
        for entry in dev_dir.iterdir():
            if entry.name.startswith("vport"):
                return True
    except OSError:
        return False
    return False


def _detect_docker_flavor(
    which: Callable[[str], str | None],
    *,
    allow_host_snap_probe: bool,
    snap_bin_dir: Path,
    snap_docker_var_dir: Path,
) -> str:
    docker_bin = which("docker")
    if docker_bin:
        norm_bin = str(docker_bin).replace("\\", "/")
        if norm_bin.startswith("/snap/") or norm_bin.startswith("/var/snap/"):
            return "snap"
        if allow_host_snap_probe:
            snap_docker = snap_bin_dir / "docker"
            try:
                if (
                    snap_docker.is_file()
                    and os.access(snap_docker, os.X_OK)
                    and snap_docker_var_dir.exists()
                ):
                    return "snap"
            except OSError:
                pass
        return "native"

    if allow_host_snap_probe:
        snap_docker = snap_bin_dir / "docker"
        try:
            if snap_docker.is_file() and os.access(snap_docker, os.X_OK):
                return "snap"
        except OSError:
            pass
    return "none"


def detect_platform_info(
    *,
    machine: str | None = None,
    os_release_path: Path = _DEFAULT_OS_RELEASE_PATH,
    proc_cmdline_path: Path = _DEFAULT_PROC_CMDLINE_PATH,
    openrc_run_dir: Path = _DEFAULT_OPENRC_RUN_DIR,
    systemd_run_dir: Path = _DEFAULT_SYSTEMD_RUN_DIR,
    rc_conf_path: Path = _DEFAULT_RC_CONF_PATH,
    which_fn: Callable[[str], str | None] | None = None,
    env: Mapping[str, str] | None = None,
    dev_dir: Path | None = None,
    debian_version_path: Path | None = None,
    ubuntu_touch_channel_path: Path | None = None,
    ubuntu_touch_build_path: Path | None = None,
    snap_bin_dir: Path | None = None,
    snap_docker_var_dir: Path | None = None,
) -> dict[str, Any]:
    """Detect architecture, OS family, init system, Docker flavor, and Tier variant.

    100% pure and testable: injecting paths, `which_fn`, or `env` avoids probing
    unrelated live host markers (such as host `/snap/bin/docker` or `/dev/vport*`).
    """
    env_map: Mapping[str, str] = os.environ if env is None else env
    which: Callable[[str], str | None] = shutil.which if which_fn is None else which_fn

    raw_machine = (platform.machine() if machine is None else str(machine)).strip()
    arch = normalize_arch(raw_machine)

    using_default_os_release = os_release_path == _DEFAULT_OS_RELEASE_PATH
    using_default_cmdline = proc_cmdline_path == _DEFAULT_PROC_CMDLINE_PATH

    is_termux = bool(
        str(env_map.get("TERMUX_VERSION") or "").strip()
        or "com.termux" in str(env_map.get("PREFIX") or "")
    )

    os_kv = {} if is_termux else _parse_os_release(os_release_path)
    raw_id = os_kv.get("ID", "").strip().lower()
    id_like_tokens = set(os_kv.get("ID_LIKE", "").strip().lower().split())
    pretty_name = os_kv.get("PRETTY_NAME", "").strip().lower()
    home_url = os_kv.get("HOME_URL", "").strip().lower()
    os_version = os_kv.get("VERSION_ID", "").strip()

    ut_channel = ubuntu_touch_channel_path or (
        _DEFAULT_UBUNTU_TOUCH_CHANNEL_PATH if using_default_os_release else None
    )
    ut_build = ubuntu_touch_build_path or (
        _DEFAULT_UBUNTU_TOUCH_BUILD_PATH if using_default_os_release else None
    )
    ut_file_marker = bool(
        (ut_channel is not None and ut_channel.exists())
        or (ut_build is not None and ut_build.exists())
    )
    is_ubuntu_touch = (not is_termux) and bool(
        str(env_map.get("UBUNTU_TOUCH") or "").strip()
        or str(env_map.get("LOMIRI_SESSION") or "").strip()
        or raw_id in ("ubuntu-touch", "ubports")
        or "ubuntu touch" in pretty_name
        or "ubports" in pretty_name
        or ut_file_marker
        or which("repowerd-cli")
        or which("powerd-cli")
    )

    # Init system detection (runtime dirs take precedence over binary presence)
    if is_termux:
        init_system = "termux"
    elif openrc_run_dir.exists():
        init_system = "openrc"
    elif systemd_run_dir.exists():
        init_system = "systemd"
    elif which("rc-service") or which("rc-update") or which("openrc"):
        init_system = "openrc"
    elif which("systemctl"):
        init_system = "systemd"
    else:
        init_system = "unknown"

    # OS id & family normalization
    if is_termux:
        os_id = "termux"
        os_family = "termux"
    else:
        os_id = raw_id or ("ubuntu-touch" if is_ubuntu_touch else "linux")
        if (
            os_id in ("postmarketos", "pmos", "nura")
            or "postmarketos" in pretty_name
            or "postmarketos" in home_url
            or "nura" in pretty_name
        ):
            os_family = "postmarketos"
        elif os_id == "alpine" or "alpine" in id_like_tokens:
            os_family = "alpine"
        elif is_ubuntu_touch or os_id in ("ubuntu", "ubuntu-touch", "ubports") or "ubuntu" in id_like_tokens:
            os_family = "ubuntu"
        elif os_id == "debian" or "debian" in id_like_tokens:
            os_family = "debian"
        else:
            os_family = os_id or "linux"

    # Android 16 AVF (`com.android.virtualization.terminal` / crosvm Debian VM) detection
    avf_env = str(env_map.get("PHONECLUSTER_AVF") or "").strip().lower()
    cmdline_lower = _read_text_safe(proc_cmdline_path).lower()
    effective_dev_dir = dev_dir if dev_dir is not None else (_DEFAULT_DEV_DIR if using_default_cmdline else None)
    has_vport = _has_vport_device(effective_dev_dir) if effective_dev_dir is not None else False
    eff_deb_ver = debian_version_path if debian_version_path is not None else (
        _DEFAULT_DEBIAN_VERSION_PATH if using_default_os_release else None
    )
    has_debian_marker = (os_family == "debian") or (eff_deb_ver is not None and eff_deb_ver.exists())

    if is_termux:
        is_android16_avf = False
    elif avf_env in _TRUTHY_ENV_VALUES:
        is_android16_avf = True
    elif avf_env in _FALSY_ENV_VALUES:
        is_android16_avf = False
    else:
        strong_avf_cmdline = any(
            marker in cmdline_lower
            for marker in (
                "ferrochrome",
                "crosvm",
                "androidboot.microdroid",
                "androidboot.avf",
                "com.android.virtualization",
            )
        )
        androidboot_vm_cmdline = ("androidboot" in cmdline_lower) and (
            has_vport
            or init_system == "systemd"
            or any(tok in cmdline_lower for tok in ("virtio", "hvc0", "/dev/vda", "root=virtio"))
        )
        is_android16_avf = bool(strong_avf_cmdline or (has_debian_marker and androidboot_vm_cmdline))

    # postmarketOS / Nura / Alpine-OpenRC mobile node detection
    pmos_env = str(env_map.get("PHONECLUSTER_POSTMARKETOS") or "").strip().lower()
    if is_termux or is_android16_avf or is_ubuntu_touch:
        is_postmarketos = False
    elif pmos_env in _TRUTHY_ENV_VALUES:
        is_postmarketos = True
    elif pmos_env in _FALSY_ENV_VALUES:
        is_postmarketos = False
    else:
        explicit_pmos = (
            os_id in ("postmarketos", "pmos", "nura")
            or "postmarketos" in pretty_name
            or "postmarketos" in home_url
            or "nura" in pretty_name
        )
        alpine_mobile_openrc = (
            os_family == "alpine"
            and init_system == "openrc"
            and arch in ("arm64", "armhf", "riscv64")
        )
        is_postmarketos = bool(explicit_pmos or alpine_mobile_openrc)

    # Docker runtime flavor detection (`snap` | `native` | `none`)
    docker_flavor = _detect_docker_flavor(
        which,
        allow_host_snap_probe=(which_fn is None or snap_bin_dir is not None),
        snap_bin_dir=snap_bin_dir or _DEFAULT_SNAP_BIN_DIR,
        snap_docker_var_dir=snap_docker_var_dir or _DEFAULT_SNAP_DOCKER_VAR_DIR,
    )

    openrc_cgroup_mode: str | None = (
        parse_openrc_cgroup_mode(rc_conf_path) if init_system == "openrc" else None
    )

    # Tier variant classification
    if is_termux:
        tier_variant = "tier1_termux"
    elif is_android16_avf:
        tier_variant = "tier2b_avf"
    elif is_ubuntu_touch:
        tier_variant = "tier3_ubuntu_touch"
    elif is_postmarketos:
        tier_variant = "tier3p_postmarketos"
    elif arch == "amd64":
        tier_variant = "amd64_linux"
    else:
        tier_variant = "tier2_debian"

    # Ordered recommended app adapters for this platform
    if tier_variant == "tier1_termux":
        recommended_adapters = ["tier1_termux"]
    elif tier_variant == "tier2b_avf":
        recommended_adapters = (
            ["tier3_docker", "tier2_debian"]
            if docker_flavor == "native"
            else ["tier2_debian"]
        )
    elif tier_variant in ("tier3_ubuntu_touch", "tier3p_postmarketos"):
        recommended_adapters = ["tier3_docker", "tier2_debian"]
    else:
        recommended_adapters = (
            ["tier3_docker", "tier2_debian"]
            if docker_flavor != "none"
            else ["tier2_debian"]
        )

    notes: list[str] = []
    if tier_variant == "tier2b_avf":
        notes.append(
            "Android 16 AVF VM runs behind crosvm NAT: allow TCP :8765 in Terminal Port Control or use Tailscale."
        )
        if docker_flavor == "none":
            notes.append(
                "Defaulting to tier2_debian; Docker-in-AVF requires an optional custom AVF guest kernel."
            )
    if init_system == "openrc" and openrc_cgroup_mode != "unified":
        mode_desc = openrc_cgroup_mode or "unset"
        notes.append(
            f"OpenRC rc_cgroup_mode is {mode_desc!r}; set rc_cgroup_mode=\"unified\" in /etc/rc.conf for cgroup v2 Docker."
        )
    if docker_flavor == "snap":
        notes.append(
            "Snap Docker confinement active: bind mounts must stay under $HOME/phonecluster/docker-data."
        )

    return {
        "arch": arch,
        "raw_machine": raw_machine,
        "os_id": os_id,
        "os_family": os_family,
        "os_version": os_version,
        "is_android16_avf": is_android16_avf,
        "is_postmarketos": is_postmarketos,
        "is_ubuntu_touch": is_ubuntu_touch,
        "is_termux": is_termux,
        "init_system": init_system,
        "docker_flavor": docker_flavor,
        "openrc_cgroup_mode": openrc_cgroup_mode,
        "tier_variant": tier_variant,
        "recommended_adapters": recommended_adapters,
        "notes": notes,
    }


def format_platform_summary(info: Mapping[str, Any]) -> str:
    """Format a compact single-line platform summary for CLI, doctor, or dashboard output."""
    if not isinstance(info, Mapping):
        return "unknown [unknown]"
    tier_variant = str(info.get("tier_variant") or "unknown")
    arch = str(info.get("arch") or "unknown")
    os_id = str(info.get("os_id") or "linux")
    os_ver = str(info.get("os_version") or "").strip()
    os_label = f"{os_id}-{os_ver}" if os_ver else os_id
    init_sys = str(info.get("init_system") or "unknown")
    cgroup = info.get("openrc_cgroup_mode")
    if init_sys == "openrc":
        init_label = f"openrc(cgroup={cgroup or 'unset'})"
    else:
        init_label = init_sys
    docker_flavor = str(info.get("docker_flavor") or "none")
    raw_adapters = info.get("recommended_adapters")
    adapters = (
        ",".join(str(a) for a in raw_adapters)
        if isinstance(raw_adapters, (list, tuple)) and raw_adapters
        else "none"
    )
    return (
        f"{tier_variant} [{arch}] | os={os_label} init={init_label} "
        f"docker={docker_flavor} | adapters={adapters}"
    )


__all__ = [
    "ARCH_ALIASES",
    "DEFAULT_LEGACY_ARCHES",
    "SUPPORTED_ARCHES",
    "detect_platform_info",
    "extract_node_arch",
    "format_platform_summary",
    "is_node_arch_compatible",
    "normalize_arch",
    "normalize_profile_arches",
    "parse_openrc_cgroup_mode",
]
