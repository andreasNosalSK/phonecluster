"""Automated self-diagnostics (`phonecluster doctor`) for local & cluster health."""

from __future__ import annotations

import collections
import concurrent.futures
import copy
import math
import os
import shutil
import socket
import stat
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .apps import AppManager
from .config import ClusterConfig, is_loopback_or_unspecified_host, load_config, normalize_host, resolve_config_path
from .master import MasterController
from .storage_guard import run_storage_audit
from .telemetry import (
    _read_listening_tcp_map,
    detect_capabilities,
    detect_os_environment,
    find_executable,
    is_battery_health_hazardous,
    is_local_port_open,
    is_ubuntu_touch_os,
    read_battery_via_termux,
)
from .tls_rotate import enable_mtls_status
from .usbhub import detect_usb_hub_topology
from .workertls import (
    INSTALL_OPENSSL_HINT,
    MODE_LEGACY_HTTP,
    MODE_LOCAL_HTTP,
    MODE_TLS,
    MODE_UNPINNED,
    TLSIdentityError,
    find_openssl,
    load_worker_identity,
    node_transport_summary,
    short_fingerprint,
)


@dataclass
class CheckResult:
    """Single diagnostic check result with actionable remediation hint."""

    name: str
    status: str  # "ok", "info", "warn", "fail"
    detail: str
    fix_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _release_check(repo_root: Path | None = None) -> CheckResult:
    """Is this device running a verified signed release, or unsigned code such as the tip of main?"""
    from .updater import STATE_INVALID, STATE_NOT_GIT, STATE_SIGNED, UpdateError, release_status

    root = repo_root if repo_root is not None else Path(__file__).resolve().parent.parent
    name = "PhoneCluster Release"
    try:
        status = release_status(root)
    except (UpdateError, OSError) as exc:
        return CheckResult(name, "warn", f"Could not read the release status: {exc}", "Run `pc update status`.")
    if status.state == STATE_NOT_GIT:
        return CheckResult(name, "info", status.headline, status.detail)
    detail = status.headline + ("; signed releases required" if status.require_signed else "")
    if status.state == STATE_SIGNED:
        return CheckResult(name, "ok", detail, status.fix)
    return CheckResult(name, "fail" if status.state == STATE_INVALID else "warn", detail, status.fix)


def _local_tls_check() -> CheckResult:
    """Can a worker on this device serve pinned TLS? (openssl CLI + existing certificate)."""
    try:
        identity = load_worker_identity()
    except TLSIdentityError as exc:
        return CheckResult("Worker TLS Certificate", "fail", str(exc), "Move ~/.phonecluster/tls aside, restart the worker, then run `pc sync` on the Master.")
    if identity is not None:
        return CheckResult(
            "Worker TLS Certificate",
            "ok",
            f"Present (SHA-256 {short_fingerprint(identity.fingerprint)}...); show it in full with `pc tls show`",
        )
    if find_openssl():
        return CheckResult(
            "Worker TLS Certificate",
            "ok",
            "openssl available: a worker started here creates its TLS certificate automatically",
        )
    return CheckResult(
        "Worker TLS Certificate",
        "warn",
        "openssl not found: a worker on this device can only serve plain HTTP",
        INSTALL_OPENSSL_HINT,
    )


def _master_tls_check(cfg: ClusterConfig) -> CheckResult | None:
    """Flag nodes the Master reaches over plain HTTP, or cannot reach because nothing is pinned."""
    if not any(n.role == "master" for n in cfg.nodes):
        return None  # Scoped worker config: pins live on the Master.
    by_mode: dict[str, list[str]] = {MODE_TLS: [], MODE_LEGACY_HTTP: [], MODE_UNPINNED: [], MODE_LOCAL_HTTP: []}
    for n in cfg.nodes:
        by_mode.setdefault(node_transport_summary(n), []).append(n.id)
    legacy, unpinned = by_mode[MODE_LEGACY_HTTP], by_mode[MODE_UNPINNED]
    name = "Master->Worker Encryption (TLS)"
    if unpinned:
        return CheckResult(
            name,
            "fail",
            f"No pinned TLS certificate for: {', '.join(unpinned)} (the Master refuses to send them commands)",
            "Run `pc sync` to pin certificates over SSH, or re-pair (`pc pair` + `pc join`). "
            "Temporary migration fallback: `pc tls allow-http <id>`.",
        )
    if legacy:
        locked = cfg.network.require_worker_tls
        return CheckResult(
            name,
            "fail" if locked else "warn",
            (
                f"network.require_worker_tls is on, so these legacy plain-HTTP nodes refuse the Master: {', '.join(legacy)}"
                if locked
                else f"Plain HTTP (explicit legacy fallback) to: {', '.join(legacy)}. Commands, job output and app "
                "passwords sent to them are readable on shared Wi-Fi"
            ),
            "Install openssl on those phones and run `pc sync`, then `pc tls deny-http --all`. "
            "Phones without openssl: use a WireGuard/Tailscale overlay (docs/SECURITY.md).",
        )
    pinned, local = by_mode[MODE_TLS], by_mode[MODE_LOCAL_HTTP]
    if local and cfg.network.require_worker_tls:
        return CheckResult(
            name,
            "fail",
            f"network.require_worker_tls is on, but the Master reaches these same-host workers over plain HTTP, "
            f"so they refuse it: {', '.join(local)}",
            f"Start and pin this machine's own worker with `pc sync --node {local[0]}` "
            f"(if it already runs, `pc tls pin {local[0]} --local` is enough).",
        )
    parts = [f"{len(pinned)} remote node(s) use pinned TLS"]
    if local:
        parts.append(f"same-host (no network): {', '.join(local)}")
    parts.append("workers refuse plain HTTP" if cfg.network.require_worker_tls else "workers still accept legacy HTTP (`pc tls require on` to stop)")
    return CheckResult(name, "ok", "; ".join(parts))


def _tier2_podman_check(os_env: str, has_docker: bool) -> CheckResult | None:
    """Tier 2 Podman fallback for Docker-only apps (only shown on rooted Debian-chroot phones)."""
    from .container_engine import describe_missing, tier2_podman_status
    from .telemetry import is_debian_chroot_installed

    if has_docker or is_ubuntu_touch_os(os_env):
        return None
    try:
        status = tier2_podman_status(use_cache=False)
    except (OSError, ValueError):
        return None
    from .container_engine import READY_MARKER_REL

    on_phone = (
        is_debian_chroot_installed()
        or Path("/system/build.prop").exists()
        or status["where"] == "chroot"
        or (Path("/") / READY_MARKER_REL).exists()
        or os_env == "termux"
    )
    if not on_phone:
        return None  # an ordinary Linux machine: Docker/Podman there is plain Tier 3
    name = "Tier 2 Containers (Podman)"
    kernel = status["kernel"]
    missing = describe_missing({**kernel, "missing": kernel.get("missing", []), "missing_optional": []})
    if status["ready"]:
        note = "" if kernel.get("overlay") else " (vfs storage: images use several times more space)"
        return CheckResult(name, "ok", "Ready: Docker-only apps can run here when no Tier 3 phone fits" + note)
    if not status["installed"]:
        if kernel.get("checked") and kernel.get("missing"):
            return CheckResult(name, "info", "Not available: this kernel lacks " + ", ".join(kernel["missing"][:6]),
                               "Docker-only apps run on Tier 3 phones; this phone keeps running native Debian apps.")
        return CheckResult(name, "info", "Podman is not installed in the Debian chroot (optional)",
                           "To let this phone run Docker-only apps when no Tier 3 phone fits: "
                           "`su -mm -c 'bash scripts/10_tier2_podman_setup.sh --check-only'`, then without --check-only.")
    fix = "Run `su -mm -c 'bash scripts/10_tier2_podman_setup.sh'` again"
    if missing and kernel.get("checked") and kernel.get("missing"):
        fix += "; the kernel lacks: " + "; ".join(missing[:4])
    return CheckResult(name, "warn", status["reason"], fix)


def _master_storage_check(config_path: Path | None = None) -> CheckResult:
    """Audit Master tmpfs runtime posture, flash mount options, free disk space, and log footprint."""
    audit = run_storage_audit(config_path=config_path if (config_path is not None and config_path.exists()) else None)
    rt_fs = audit.get("runtime_dir_fs") or {}
    st_fs = audit.get("state_dir_fs") or {}
    rt_label = "tmpfs" if audit.get("on_tmpfs") else str(rt_fs.get("fstype") or "unknown")
    st_fstype = str(st_fs.get("fstype") or "unknown")
    detail = (
        f"runtime={audit['runtime_dir']} ({rt_label}); "
        f"state_fs={st_fstype} ({audit['free_mb']:.0f}MB free, {audit['used_pct']:.1f}% used); "
        f"logs={audit['log_mb']:.2f}MB"
    )
    recs = audit.get("recommendations") or []
    return CheckResult(
        "Master Storage & MicroSD Wear Guard",
        str(audit.get("status") or "ok"),
        detail,
        "; ".join(str(r) for r in recs),
    )


def _master_copy_checks(cfg: ClusterConfig) -> list[CheckResult]:
    """Could this Master be rebuilt on new hardware? Reads local files only."""
    from .app_backups import describe_age
    from .attention import settings_copy_problem

    name = "Copy of This Master"
    ctrl = MasterController(cfg)
    if ctrl.mastership.superseded():
        return [CheckResult("This Master", "fail", "Another Master has taken over these phones. This one no longer controls them, "
                            "and its schedules, alerts and offsite copies are paused",
                            "Turn it off. Only if it should be in charge again, run: pc master takeover")]
    try:
        st = ctrl.offsite.status()
    except (OSError, ValueError, RuntimeError) as exc:
        return [CheckResult(name, "warn", f"Cannot be checked: {exc}")]
    if st["policy_error"]:
        return [CheckResult(name, "warn", st["policy_error"], "Then run: pc backup offsite test")]
    if (st.get("settings") or {}).get("phones") and (problem := settings_copy_problem(st)):
        out = [CheckResult(name, "warn", f"{problem[0]}. {problem[1]}", f"Run: {problem[2]}")]
    else:
        out = [CheckResult(name, "ok", f"Encrypted in {st['target']['label']}, made "
                                       f"{describe_age(st['settings']['last_copy_at'], time.time())} (pc master restore)")]
    if st["configured"] and not st["key_saved"]:
        out.append(CheckResult("Backup Key", "warn", "The only copy of the backup key is on this Master. "
                               "Without it nobody can open the offsite copies.", "Run: pc backup offsite key"))
    return out


def _master_mtls_check(cfg: ClusterConfig) -> CheckResult | None:
    """Surface mutual TLS (mTLS) readiness & posture when `network.require_mtls` is enabled."""
    if not getattr(cfg.network, "require_mtls", False):
        return None
    mtls = enable_mtls_status(cfg)
    if mtls["status"] == "active":
        fp = str(mtls.get("master_client_fingerprint") or "")
        fp_txt = f"{short_fingerprint(fp)}..." if fp else "present"
        return CheckResult(
            "Mutual TLS (mTLS)",
            "ok",
            f"Enabled and active (Master client cert {fp_txt}; {len(mtls['pinned_nodes'])} pinned node(s))",
        )
    issues = "; ".join(mtls.get("issues") or ["mTLS prerequisites incomplete"])
    hint = "; ".join(mtls.get("next_steps") or [])
    status = "fail" if (not mtls["master_client_cert_present"] or mtls["unpinned_nodes"]) else "warn"
    return CheckResult("Mutual TLS (mTLS)", status, issues, hint)


def _live_tls_checks(snaps: list[Any]) -> list[CheckResult]:
    """Explain TLS failures seen while polling: pin mismatches, non-TLS workers, unpinned TLS workers."""
    mismatch = [s.node.id for s in snaps if not s.online and "fingerprint mismatch" in (s.error or "")]
    no_tls = [s.node.id for s in snaps if not s.online and "TLS handshake" in (s.error or "")]
    capable: list[str] = []
    for s in snaps:
        h = s.health if (s.online and isinstance(s.health, dict)) else {}
        tls_info = h.get("tls") if isinstance(h.get("tls"), dict) else {}
        if s.node.legacy_http and not s.node.tls_fingerprint and tls_info.get("enabled") and tls_info.get("fingerprint_sha256"):
            capable.append(f"{s.node.id} ({short_fingerprint(str(tls_info['fingerprint_sha256']))}...)")
    out: list[CheckResult] = []
    if mismatch:
        out.append(
            CheckResult(
                "TLS Certificate Pin Mismatch",
                "fail",
                f"Presented a certificate other than the pinned one (refused): {', '.join(mismatch)}",
                "If the phone was reset or reinstalled, run `pc sync` to re-pin it. Otherwise treat it as possible "
                "interception and check the network (`pc tls status --probe`).",
            )
        )
    if no_tls:
        out.append(
            CheckResult(
                "Pinned Worker Not Serving TLS",
                "warn",
                f"TLS handshake failed with: {', '.join(no_tls)}",
                "Update and restart those workers with `pc sync`; check the worker log for TLS errors.",
            )
        )
    if capable:
        out.append(
            CheckResult(
                "Unpinned TLS-Capable Workers",
                "warn",
                f"Still on legacy HTTP although they serve TLS: {', '.join(capable)}",
                "Run `pc sync`, or compare `pc tls show` on the phone and pin it with `pc tls pin <id> <fingerprint>`.",
            )
        )
    return out


def _adb_enrollment_check(cfg: ClusterConfig) -> CheckResult | None:
    """On the Master: phones plugged in over ADB that are not part of the cluster yet."""
    if not any(n.role == "master" for n in cfg.nodes):
        return None
    from .adb_setup import unenrolled_adb_phones

    try:
        phones = unenrolled_adb_phones(cfg)
    except Exception:  # noqa: BLE001 - an adb hiccup must not break the doctor
        return None
    if not phones:
        return None
    blocked = [p for p in phones if p.get("state") != "device"]
    fresh = [p for p in phones if p.get("state") == "device"]
    if blocked:
        names = ", ".join(f"{p['serial']} ({p['state']})" for p in blocked)
        return CheckResult(
            "Phones on ADB",
            "warn",
            f"ADB sees phone(s) it cannot use yet: {names}",
            "Unlock each phone and tap 'Allow USB debugging' (tick Always allow), then run `pc adb setup`.",
        )
    names = ", ".join(f"{p['serial']} ({p.get('model') or p.get('os') or 'phone'})" for p in fresh)
    return CheckResult(
        "Phones on ADB",
        "info",
        f"{len(fresh)} attached phone(s) are not in the cluster yet: {names}",
        "Add them with one command: `pc adb setup` (safe to re-run).",
    )


def _worker_setup_fix(node: Any) -> str:
    tags = set(node.tags or [])
    notes = str(node.notes or "").lower()
    log = f"~/phonecluster/logs/worker-{node.id}.log"
    if "chroot" in notes or node.tier == 2:
        return (
            f"Rooted/Debian phone: check the Magisk hook /data/adb/service.d/99-phonecluster-worker.sh exists, reboot, "
            f"or re-run `pc adb setup` with the phone on USB. Log: /root/phonecluster/logs/worker-{node.id}.log in the chroot."
        )
    if "ubuntu-touch" in notes or "ubuntu" in notes:
        return (
            "Ubuntu Touch: on the phone run `systemctl --user restart phonecluster-worker` "
            f"(or re-run `pc adb setup` over USB). Log: {log}."
        )
    if "adb-setup" in tags or "termux" in notes or "paired" in tags:
        return (
            "Termux phone: open Termux once (or reboot so Termux:Boot starts it), keep it on Wi-Fi, and set Battery to "
            f"Unrestricted for Termux. Still down? Plug it in and run `pc adb setup` again. Log: {log}."
        )
    return f"Start the worker on the phone (`pc worker --node-id {node.id}`) or re-run `pc join`. Log: {log}."


def _worker_setup_checks(cfg: ClusterConfig, snaps: list[Any]) -> list[CheckResult]:
    """One check per offline worker, with a fix that fits how that phone was set up."""
    out: list[CheckResult] = []
    for s in snaps:
        node = s.node
        if s.online or node.role == "master":
            continue
        err = str(s.error or "unreachable")
        if "fingerprint mismatch" in err or "TLS handshake" in err:
            continue  # _live_tls_checks explains these
        out.append(
            CheckResult(
                f"Worker Setup: {node.id}",
                "warn",
                f"{node.id} at {node.host}:{node.worker_port} does not answer ({err[:120]})",
                _worker_setup_fix(node),
            )
        )
    return out


def _host_tuning_checks(snaps: list[Any]) -> list[CheckResult]:
    """Settings of the devices that run containers which make apps fail, slow down or lose data."""
    from .host_tuning import host_advice

    out: list[CheckResult] = []
    for s in snaps:
        health = s.health if s.online and isinstance(s.health, dict) else {}
        tools = health.get("tools") if isinstance(health.get("tools"), dict) else {}
        runs_containers = bool(tools.get("docker") or tools.get("podman"))
        for topic, status, detail, fix in host_advice(health.get("host_facts")):
            if topic == "Power Supply" or runs_containers:
                out.append(CheckResult(f"{topic}: {s.node.id}", status, detail, fix))
    return out


def _ssh_host_key_check(snaps: list[Any]) -> CheckResult | None:
    """Phones that cannot be told apart over SSH, and those that did not finish changing their keys."""
    from .ssh_host_keys import RENEW_COMMAND, SHARED_KEY_TEXT, UNFINISHED_TEXT, key_problems, snapshot_entries

    groups, unfinished = key_problems(snapshot_entries(snaps))
    if groups:
        return CheckResult("SSH Host Keys", "warn", f"{'; '.join(' = '.join(g) for g in groups)}. {SHARED_KEY_TEXT}",
                           f"Run `{RENEW_COMMAND}`: it gives each of them its own key. You can go on using them meanwhile.")
    if unfinished:
        return CheckResult("SSH Host Keys", "warn", f"The change of the SSH keys on {', '.join(unfinished)} is not finished. "
                           f"{UNFINISHED_TEXT}", f"Run `{RENEW_COMMAND}`.")
    return None


def _master_worker_boot_check(cfg: ClusterConfig) -> CheckResult | None:
    """Does the Master's own worker come back after a reboot? Only on the Master itself, and only with systemd."""
    from .autostart import boot_status, linger_note
    from .workertls import is_same_host_endpoint

    master = next((n for n in cfg.nodes if n.role == "master"), None)
    if master is None or not is_same_host_endpoint(master.host):
        return None
    status = boot_status(master.id)
    if status["state"] == "unknown":
        return None
    name = "Master Worker Auto-Start"
    if status["state"] == "ok":
        return CheckResult(name, "ok", f"This computer's own worker ({master.id}) starts again after a reboot")
    if status["state"] == "linger":
        return CheckResult(name, "warn", f"The worker {master.id} only starts after someone logs in", linger_note(status["user"]))
    return CheckResult(
        name,
        "warn",
        f"This computer's own worker ({master.id}) does not start after a reboot, so it would show as offline",
        f"Run `pc sync --node {master.id}` once, without sudo. Skip this if this computer should not run jobs itself.",
    )


class _ReachablePhones:
    """The Master as seen by the container audit, without phones that just missed the health poll."""

    def __init__(self, controller: MasterController, snaps: list[Any]) -> None:
        self._controller = controller
        with controller.config_lock:
            self.config = copy.copy(controller.config)
        self.config.nodes = [s.node for s in snaps if not s.unreachable]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._controller, name)


def _same_phones(controller: MasterController, cfg: ClusterConfig) -> bool:
    with controller.config_lock:
        return controller.config.nodes == cfg.nodes


def run_doctor(
    config_path: str | Path | None = None, check_remote: bool = True, controller: MasterController | None = None
) -> dict[str, Any]:
    """Run local environment, safety, and optional live cluster connectivity checks.

    `controller` is a running Master. It knows which phones were off a few seconds ago, so those get a short
    chance to answer instead of the full timeout. It is only used when it has the phones of `config_path`.
    """
    checks: list[CheckResult] = []
    release_check: CheckResult | None = None
    os_env = detect_os_environment()

    # 1. Python runtime check
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 9):
        checks.append(CheckResult("Python Runtime", "ok", f"Python {py_ver} on {os_env}"))
    else:
        checks.append(
            CheckResult(
                "Python Runtime",
                "fail",
                f"Python {py_ver} is too old (need 3.9+)",
                "Upgrade Python via `pkg upgrade python` (Termux) or `apt install python3` (Debian).",
            )
        )

    # 2. SSH daemon check (uses /proc/net/tcp* when readable to avoid sshd log spam and detect LAN-only ListenAddress)
    lmap_ssh = _read_listening_tcp_map()
    if lmap_ssh is not None:
        ssh_8022 = 8022 in lmap_ssh
        ssh_22 = 22 in lmap_ssh
    else:
        ssh_8022 = is_local_port_open(8022)
        ssh_22 = is_local_port_open(22)
    custom_ssh_port: int | None = None
    if not (ssh_8022 or ssh_22):
        probe_cfg_path = resolve_config_path(config_path)
        if probe_cfg_path.exists():
            try:
                probe_cfg = load_config(probe_cfg_path)
                # Exclude ADB-forwarded worker ports so local `adb forward` tunnels don't masquerade as a local sshd
                cand_ports = sorted({
                    n.ssh_port
                    for n in probe_cfg.nodes
                    if n.ssh_port not in {22, 8022}
                    and n.adb is None
                    and "usb-mode:adb" not in (n.tags or [])
                })
                for cp in cand_ports:
                    if (lmap_ssh is not None and cp in lmap_ssh) or (lmap_ssh is None and is_local_port_open(cp)):
                        custom_ssh_port = cp
                        break
            except Exception:
                pass
    if ssh_8022 or ssh_22 or custom_ssh_port is not None:
        if ssh_8022:
            port_txt = "8022 (Termux)"
        elif ssh_22:
            port_txt = "22 (Linux)"
        else:
            port_txt = f"{custom_ssh_port} (custom)"
        checks.append(CheckResult("SSH Server", "ok", f"Listening on port {port_txt}"))
    else:
        checks.append(
            CheckResult(
                "SSH Server",
                "warn",
                "No local sshd detected on port 8022 or 22",
                "Run `sshd` in Termux (or `systemctl start ssh` in Debian) so nodes can sync cleanly.",
            )
        )

    # 3. Termux-specific checks (Termux:API, Termux:Boot, wake-lock)
    if os_env == "termux":
        if shutil.which("termux-battery-status"):
            bat = read_battery_via_termux(timeout_sec=3.0)
            if bat is not None:
                checks.append(
                    CheckResult(
                        "Termux:API Telemetry",
                        "ok",
                        f"Working ({bat.percentage}%, {bat.temperature_c}C, {bat.status})",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "Termux:API Telemetry",
                        "warn",
                        "termux-battery-status timed out or failed",
                        "Install Termux and Termux:API from the EXACT SAME source (both F-Droid or both GitHub) and disable Battery Optimization.",
                    )
                )
        else:
            checks.append(
                CheckResult(
                    "Termux:API Telemetry",
                    "warn",
                    "termux-api package not installed",
                    "Run `pkg install -y termux-api` and install the Termux:API app from F-Droid.",
                )
            )

        try:
            boot_dir = Path.home() / ".termux" / "boot"
            boot_scripts = list(boot_dir.glob("*.sh")) if boot_dir.exists() else []
        except (OSError, RuntimeError) as exc:
            boot_scripts = []
            checks.append(
                CheckResult(
                    "Termux:Boot Auto-Start",
                    "warn",
                    f"Could not inspect ~/.termux/boot: {exc}",
                    "Ensure HOME is set and ~/.termux/boot is readable.",
                )
            )
            boot_dir = None
        if boot_dir is not None and boot_scripts:
            checks.append(
                CheckResult(
                    "Termux:Boot Auto-Start",
                    "ok",
                    f"Found startup script(s): {', '.join(s.name for s in boot_scripts)}",
                )
            )
        elif boot_dir is not None:
            checks.append(
                CheckResult(
                    "Termux:Boot Auto-Start",
                    "warn",
                    "No ~/.termux/boot/*.sh startup script found",
                    "Run `bash scripts/02_termux_node_setup.sh --node-id <id>` and open the Termux:Boot app once.",
                )
            )

    # 3b. Ubuntu Touch (UBports) persistent service & wake-lock checks
    if is_ubuntu_touch_os(os_env):
        try:
            ut_unit = Path.home() / ".config" / "systemd" / "user" / "phonecluster-worker.service"
            ut_enabled = Path.home() / ".config" / "systemd" / "user" / "default.target.wants" / "phonecluster-worker.service"
            has_ut_unit = ut_unit.exists()
            has_ut_enabled = ut_enabled.exists() or ut_enabled.is_symlink()
        except (OSError, RuntimeError):
            has_ut_unit = False
            has_ut_enabled = False
        if has_ut_unit and has_ut_enabled:
            checks.append(
                CheckResult(
                    "Ubuntu Touch Auto-Start",
                    "ok",
                    "Found & enabled systemd --user service (~/.config/systemd/user/phonecluster-worker.service)",
                )
            )
        elif has_ut_unit:
            checks.append(
                CheckResult(
                    "Ubuntu Touch Auto-Start",
                    "warn",
                    "Found systemd --user unit, but it is not enabled under default.target.wants",
                    "Enable with: `systemctl --user daemon-reload && systemctl --user enable --now phonecluster-worker.service`.",
                )
            )
        else:
            checks.append(
                CheckResult(
                    "Ubuntu Touch Auto-Start",
                    "warn",
                    "No systemd --user worker service configured yet",
                    "Run `bash scripts/06_ubuntu_touch_node_setup.sh --node-id <id>` (safe on read-only rootfs).",
                )
            )
        wl_cli = find_executable("repowerd-cli") or find_executable("powerd-cli")
        if wl_cli:
            checks.append(
                CheckResult(
                    "Ubuntu Touch Wake-Lock",
                    "ok",
                    f"Keep-awake supported via {Path(wl_cli).name} active (auto-acquired by worker daemon)",
                )
            )
        else:
            checks.append(
                CheckResult(
                    "Ubuntu Touch Wake-Lock",
                    "warn",
                    "Neither repowerd-cli nor powerd-cli found — screen-off deep sleep may pause worker Wi-Fi",
                    "Install UT Tweak Tool from OpenStore and enable 'Prevent app suspension', or run on AC power.",
                )
            )

    # 4. Compute capabilities & Docker / Snap Docker runtime check
    caps = detect_capabilities()
    installed_tools = [k for k, v in caps["tools"].items() if v]
    checks.append(
        CheckResult(
            "Local Tools",
            "ok",
            f"Detected: {', '.join(installed_tools) if installed_tools else 'basic shell'}",
        )
    )
    docker_rt = caps.get("docker_runtime") or {}
    if docker_rt.get("installed") or is_ubuntu_touch_os(os_env):
        dk_bin = str(docker_rt.get("docker_bin") or docker_rt.get("podman_bin") or "")
        is_snap_dk = bool(docker_rt.get("is_snap"))
        if not docker_rt.get("installed"):
            checks.append(
                CheckResult(
                    "Docker / Snap Runtime",
                    "warn",
                    "Docker not detected on this Ubuntu Touch device",
                    "Install Docker via Snap (`sudo snap install docker`) and run `bash scripts/06_ubuntu_touch_node_setup.sh`.",
                )
            )
        elif not docker_rt.get("socket_exists"):
            checks.append(
                CheckResult(
                    "Docker / Snap Runtime",
                    "warn",
                    f"Docker binary found ({dk_bin}), but daemon socket is not active",
                    "Start Snap Docker: `sudo snap enable docker && sudo snap start docker` (or `sudo systemctl start docker`).",
                )
            )
        elif not docker_rt.get("socket_accessible"):
            checks.append(
                CheckResult(
                    "Docker / Snap Runtime",
                    "warn",
                    f"Docker socket ({docker_rt.get('socket_path')}) is not accessible by current user",
                    "Grant group access: `sudo addgroup --system docker && sudo adduser $USER docker && sudo snap connect docker:home && sudo snap disable docker && sudo snap enable docker` (then re-login).",
                )
            )
        else:
            snap_notes: list[str] = []
            if is_snap_dk:
                snap_notes.append("Snap-confined")
                try:
                    dk_cfg_dir = Path.home() / ".docker"
                    if dk_cfg_dir.exists() and hasattr(os, "getuid") and os.stat(dk_cfg_dir).st_uid == 0 and os.getuid() != 0:
                        checks.append(
                            CheckResult(
                                "Snap Docker ~/.docker Permissions",
                                "warn",
                                f"{dk_cfg_dir} is owned by root (breaks non-root docker CLI)",
                                f"Fix with: `sudo chown -R $USER:$USER {dk_cfg_dir}`",
                            )
                        )
                except (OSError, RuntimeError):
                    pass
                vol_root = str(docker_rt.get("snap_volume_root") or "")
                if vol_root:
                    snap_notes.append(f"bind-mount root: {vol_root}")
            label = f" ({', '.join(snap_notes)})" if snap_notes else ""
            checks.append(
                CheckResult(
                    "Docker / Snap Runtime",
                    "ok",
                    f"Ready via {dk_bin} -> {docker_rt.get('socket_path')}{label}",
                )
            )

    # 4a. Rooted Tier 2 phone: can it run container apps with Podman?
    tier2_check = _tier2_podman_check(os_env, bool(docker_rt.get("docker_bin")))
    if tier2_check is not None:
        checks.append(tier2_check)

    # 4b. Can a worker on this device serve pinned TLS?
    checks.append(_local_tls_check())

    # 5. Configuration file & security checks
    resolved_cfg = resolve_config_path(config_path)

    # 4c. Master storage, tmpfs runtime & MicroSD wear-guard audit
    checks.append(_master_storage_check(resolved_cfg))
    cfg: ClusterConfig | None = None
    if not resolved_cfg.exists():
        checks.append(
            CheckResult(
                "Cluster Config",
                "fail",
                f"Not found at {resolved_cfg}",
                "Run `phonecluster wizard` or `phonecluster init-config` to create it.",
            )
        )
    else:
        try:
            cfg = load_config(resolved_cfg)
            if "REPLACE_ME" in cfg.auth_token or len(cfg.auth_token) < 16:
                checks.append(
                    CheckResult(
                        "Cluster Auth Token",
                        "fail",
                        "auth_token looks like a placeholder or is too short",
                        f"Run `phonecluster init-config --force --output {resolved_cfg}` to generate a secure random token.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "Cluster Config",
                        "ok",
                        f"Loaded '{cfg.cluster_name}' with {len(cfg.nodes)} node(s) from {resolved_cfg}",
                    )
                )
            has_master = any(n.role == "master" for n in cfg.nodes)
            boot_check = _master_worker_boot_check(cfg)
            if boot_check is not None:
                checks.append(boot_check)
            worker_nodes = [n for n in cfg.nodes if n.role != "master"]
            if worker_nodes and has_master:
                checks += _master_copy_checks(cfg)
            if worker_nodes:
                if not has_master:
                    checks.append(
                        CheckResult(
                            "Per-Node Token Isolation",
                            "ok",
                            "Scoped worker config (isolated per-node token; no Master admin token stored)",
                        )
                    )
                else:
                    tok_counts = collections.Counter(n.auth_token for n in worker_nodes if n.auth_token)
                    shared_master = [n.id for n in worker_nodes if not n.auth_token or n.auth_token == cfg.auth_token]
                    dup_workers = [
                        n.id
                        for n in worker_nodes
                        if n.auth_token and n.auth_token != cfg.auth_token and tok_counts[n.auth_token] > 1
                    ]
                    weak_workers = [
                        n.id
                        for n in worker_nodes
                        if n.auth_token and ("REPLACE_ME" in n.auth_token or len(n.auth_token) < 16)
                    ]
                    if not shared_master and not dup_workers and not weak_workers:
                        checks.append(
                            CheckResult(
                                "Per-Node Token Isolation",
                                "ok",
                                f"All {len(worker_nodes)} worker(s) use unique least-privilege tokens",
                            )
                        )
                    else:
                        issues: list[str] = []
                        if shared_master:
                            issues.append(f"sharing master token: {', '.join(shared_master)}")
                        if dup_workers:
                            issues.append(f"sharing duplicate worker token: {', '.join(dup_workers)}")
                        if weak_workers:
                            issues.append(f"weak/placeholder token: {', '.join(weak_workers)}")
                        checks.append(
                            CheckResult(
                                "Per-Node Token Isolation",
                                "warn",
                                f"Worker(s) {'; '.join(issues)}",
                                "Re-pair workers with `pc pair` + `pc join` so each phone gets its own strong unique token.",
                            )
                        )
            try:
                mode = stat.S_IMODE(os.stat(resolved_cfg).st_mode)
                if mode & 0o077:
                    checks.append(
                        CheckResult(
                            "Config Permissions",
                            "warn",
                            f"{resolved_cfg} is readable by group/others ({oct(mode)})",
                            f"Tighten permissions with: chmod 600 {resolved_cfg}",
                        )
                    )
            except OSError:
                pass

            if cfg.gateway.enabled:
                gw_port = int(cfg.gateway.port or 0)
                if gw_port <= 0:
                    checks.append(
                        CheckResult(
                            "Master Network Guard",
                            "warn",
                            f"Enabled in config (mode={cfg.gateway.mode}, ephemeral port=0) — cannot verify listening port offline",
                            "Set an explicit fixed port (e.g. 8888) in config/cluster.json so doctor and firewall rules can verify it.",
                        )
                    )
                else:
                    lmap = _read_listening_tcp_map()
                    gw_exposed: bool | None = None
                    if lmap is not None:
                        gw_live = gw_port in lmap
                        gw_exposed = lmap.get(gw_port)
                    else:
                        bind_h = normalize_host(cfg.gateway.bind_host)
                        gw_live = False
                        if bind_h and not is_loopback_or_unspecified_host(bind_h):
                            try:
                                with socket.create_connection((bind_h, gw_port), timeout=0.25):
                                    gw_live = True
                                    gw_exposed = True
                            except OSError:
                                gw_live = False
                        else:
                            gw_live = is_local_port_open(gw_port)
                    has_non_loopback_workers = any(
                        n.role != "master" and not is_loopback_or_unspecified_host(n.host)
                        for n in cfg.nodes
                    )
                    if not gw_live:
                        checks.append(
                            CheckResult(
                                "Master Network Guard",
                                "warn",
                                f"Enabled in config (mode={cfg.gateway.mode}, port={gw_port}) but proxy is NOT currently listening on port {gw_port}",
                                "Start Master Dashboard (`pc dashboard`) or standalone proxy (`pc gateway`) so worker jobs can reach allowlisted sites.",
                            )
                        )
                    elif gw_exposed is False and has_non_loopback_workers:
                        checks.append(
                            CheckResult(
                                "Master Network Guard",
                                "warn",
                                f"Listening on port {gw_port}, but bound to loopback only while remote LAN/RNDIS workers exist",
                                "Set `gateway.bind_host` to `0.0.0.0` (or Master's LAN IP) so non-ADB workers can reach the proxy.",
                            )
                        )
                    elif not cfg.gateway.block_private_ips or cfg.gateway.mode == "monitor":
                        checks.append(
                            CheckResult(
                                "Master Network Guard",
                                "warn",
                                f"Listening (mode={cfg.gateway.mode}, port={gw_port}, SSRF guard={'ON' if cfg.gateway.block_private_ips else 'OFF'})",
                                "Use `allowlist` or `block_all` mode and keep `block_private_ips=true` (SSRF guard) enabled.",
                            )
                        )
                    else:
                        checks.append(
                            CheckResult(
                                "Master Network Guard",
                                "ok",
                                f"Enabled & listening (mode={cfg.gateway.mode}, port={gw_port}, SSRF guard=ON)",
                            )
                        )
                # Verify Debian APT domains are allowlisted when air-gapped USB Tier 2 nodes exist
                usb_t2_nodes = [
                    n.id for n in cfg.nodes
                    if n.role != "master" and n.tier == 2 and (bool(n.usb_host) or "usb-mode:rndis" in (n.tags or []) or "usb-hub" in (n.tags or []))
                ]
                if usb_t2_nodes and cfg.gateway.mode == "allowlist":
                    allowed_low = {str(d).strip().lower() for d in (cfg.gateway.allowed_domains or [])}
                    missing_apt = [d for d in ("deb.debian.org", "security.debian.org") if d not in allowed_low]
                    if missing_apt:
                        checks.append(
                            CheckResult(
                                "USB Tier 2 APT Proxy Allowlist",
                                "warn",
                                f"USB Tier 2 node(s) ({', '.join(usb_t2_nodes)}) are configured, but Network Guard allowlist is missing: {', '.join(missing_apt)}",
                                "Run `pc gateway preset debian_apt` so air-gapped Tier 2 Debian nodes can run `apt update` via Master :8888.",
                            )
                        )
            else:
                checks.append(
                    CheckResult(
                        "Master Network Guard",
                        "ok",
                        "Disabled (default direct LAN mode). Optional: enable in Web UI Tab 5 or `pc gateway --enable` to proxy & filter old worker WAN traffic.",
                    )
                )

            # 5b. USB 3.0 Hub diagnostics when USB nodes are configured
            usb_nodes_cfg = [
                n for n in cfg.nodes
                if n.adb is not None or "usb-hub" in (n.tags or []) or "usb-mode:adb" in (n.tags or []) or "usb-mode:rndis" in (n.tags or [])
            ]
            if usb_nodes_cfg:
                adb_cfg_nodes = [n for n in usb_nodes_cfg if n.adb is not None or "usb-mode:adb" in (n.tags or [])]
                rndis_cfg_nodes = [n for n in usb_nodes_cfg if n not in adb_cfg_nodes]
                topo = detect_usb_hub_topology()
                usb_issues: list[str] = []
                if adb_cfg_nodes and not topo.get("adb_installed"):
                    usb_issues.append("`adb` binary not found on PATH")
                unauth_adb = [d for d in (topo.get("adb_devices") or []) if d.get("state") != "device"]
                if unauth_adb:
                    usb_issues.append(f"{len(unauth_adb)} unauthorized/offline ADB phone(s)")
                if len(rndis_cfg_nodes) >= 2 and not topo.get("ipv4_forwarding_enabled"):
                    usb_issues.append("net.ipv4.ip_forward=0 (blocks RNDIS phone-to-phone routing)")
                if topo.get("subnet_collisions"):
                    usb_issues.append("USB tethering subnet collision detected")
                if usb_issues:
                    checks.append(
                        CheckResult(
                            "USB 3.0 Hub",
                            "warn",
                            f"{len(usb_nodes_cfg)} USB node(s) configured — {'; '.join(usb_issues)}",
                            "Run `pc usb-hub verify` (ADB) or `sudo bash scripts/07_usb_hub_router.sh setup-rndis` (RNDIS).",
                        )
                    )
                else:
                    checks.append(
                        CheckResult(
                            "USB 3.0 Hub",
                            "ok",
                            f"{len(usb_nodes_cfg)} USB node(s) configured (ADB ready={topo.get('adb_ready_count', 0)}, USB-Net={topo.get('usb_net_count', 0)})",
                        )
                    )

                # 5b-ii. Mode-Aware USB Security & Link Health Audit
                from .usb_hardening import collect_usb_security_audit

                usb_sec = collect_usb_security_audit(cfg)
                udev_a = usb_sec["udev"]
                if rndis_cfg_nodes:
                    if udev_a.get("present") and udev_a.get("ok"):
                        checks.append(
                            CheckResult(
                                "USB Serial Pinning (75-udev)",
                                "ok",
                                f"75-phonecluster-usb.rules active (NM_UNMANAGED=1, {len(udev_a.get('pinned_serials') or [])} serial(s) pinned)",
                            )
                        )
                    else:
                        u_why = (
                            "uses unsafe %k template"
                            if udev_a.get("uses_bad_kernel_var")
                            else (
                                f"missing Layer-3 node(s): {', '.join(udev_a.get('missing_l3_nodes') or [])}"
                                if udev_a.get("present")
                                else "75-phonecluster-usb.rules not installed"
                            )
                        )
                        checks.append(
                            CheckResult(
                                "USB Serial Pinning (75-udev)",
                                "warn",
                                f"Layer-3 USB nodes not deterministically pinned ({u_why})",
                                "Run `pc usb-hub pin-udev --dry-run` then `pc usb-hub pin-udev --apply`.",
                            )
                        )

                # Driver badge & link error spike telemetry
                drv_summaries = [
                    f"{r.get('node_id', '?')}:{r.get('driver', 'unknown')}@{r.get('speed_mbps') or '?'}M"
                    for r in (usb_sec.get("nodes") or [])
                ]
                if usb_sec.get("error_spike_nodes"):
                    checks.append(
                        CheckResult(
                            "USB Driver & Cable Health",
                            "warn",
                            f"RX/TX link errors or drops detected on {', '.join(usb_sec['error_spike_nodes'])} ({', '.join(drv_summaries)})",
                            "Replace USB cable/port or verify powered USB 3.0 hub PSU (12V/3A+).",
                        )
                    )
                else:
                    checks.append(
                        CheckResult(
                            "USB Driver & Cable Health",
                            "ok",
                            f"Links clean ({', '.join(drv_summaries) or 'no live USB links'})",
                        )
                    )

                # IPv4 + IPv6 nftables isolation check (+ air-gapped NTP warning + non-root info)
                iso_a = usb_sec["isolation"]
                if rndis_cfg_nodes:
                    iso_config_present = bool(
                        iso_a.get("config_present")
                        if "config_present" in iso_a
                        else Path("/etc/phonecluster/usb_isolation.nft").is_file()
                    )
                    if iso_a.get("active") and iso_a.get("ipv6_blocked"):
                        if usb_sec.get("airgapped_l3_without_ntp"):
                            checks.append(
                                CheckResult(
                                    "USB IPv4/IPv6 Isolation",
                                    "warn",
                                    f"{iso_a['backend']} isolation active (IPv6 blocked, Master :8080/:22 protected), "
                                    "but NTP (123/udp) is blocked for air-gapped USB phones — clock drift can break pinned TLS & ±300s HMAC",
                                    "Re-apply with `pc usb-hub isolate --apply --allow-ntp`.",
                                )
                            )
                        else:
                            checks.append(
                                CheckResult(
                                    "USB IPv4/IPv6 Isolation",
                                    "ok",
                                    f"{iso_a['backend']} table '{iso_a['table']}' active (IPv6 blocked, Master :8080/:22 & lateral phone traffic isolated)",
                                )
                            )
                    elif iso_a.get("permission_denied") and iso_config_present:
                        checks.append(
                            CheckResult(
                                "USB IPv4/IPv6 Isolation",
                                "info",
                                "USB isolation config present; root required to inspect live nftables (verify with: sudo nft list table inet phonecluster_usb)",
                            )
                        )
                    else:
                        checks.append(
                            CheckResult(
                                "USB IPv4/IPv6 Isolation",
                                "warn",
                                "Dedicated `table inet phonecluster_usb` IPv4/IPv6 isolation is not active — USB workers may reach Master :8080/:22 or IPv6 fe80::",
                                "Run `pc usb-hub isolate --allow-ntp --dry-run` then `pc usb-hub isolate --apply --allow-ntp`.",
                            )
                        )

                # USBGuard BadUSB policy check
                ug_a = usb_sec["usbguard"]
                if ug_a.get("active") and ug_a.get("precedence_ok"):
                    checks.append(
                        CheckResult(
                            "USBGuard BadUSB Policy",
                            "ok",
                            f"usbguard active with BadUSB HID/Mass-Storage reject rules preceding phone allows ({ug_a.get('rule_count', 0)} rules)",
                        )
                    )
                else:
                    checks.append(
                        CheckResult(
                            "USBGuard BadUSB Policy",
                            "warn",
                            "USBGuard is not active or missing top-priority HID (03:*:*) / Mass-Storage (08:*:*) BadUSB reject rules",
                            "Generate & test safely: `pc usb-hub usbguard generate --dry-run` then `pc usb-hub usbguard generate --apply --test-seconds 60`. "
                            "Enroll all phones and pass `pc usb-hub verify-reboot <node>` before disabling ADB or applying USBGuard (always test USBGuard with `--test-seconds 60`).",
                        )
                    )

                # ~/.android/adbkey 0600 check + mode-aware ADB advice
                adbkey_a = usb_sec["adbkey"]
                if adbkey_a.get("present") and not adbkey_a.get("ok"):
                    checks.append(
                        CheckResult(
                            "ADB Private Key Permissions",
                            "warn",
                            f"{adbkey_a['path']} has loose permissions ({adbkey_a['mode_octal']})",
                            f"Tighten permissions: `chmod 600 {adbkey_a['path']}`.",
                        )
                    )
                if usb_sec.get("l3_with_adb_enabled"):
                    checks.append(
                        CheckResult(
                            "USB Mode-Aware ADB Posture",
                            "warn",
                            f"Layer-3 /30 node(s) still expose ADB (ff:42:01): {', '.join(usb_sec['l3_with_adb_enabled'])}",
                            "Disable USB debugging in production on Layer-3 phones (deploy persistent /30 reconciler via `pc usb-hub persist-phone <node>` first). "
                            "Enroll all phones and pass `pc usb-hub verify-reboot <node>` before disabling ADB or applying USBGuard (always test USBGuard with `--test-seconds 60`).",
                        )
                    )
                elif adb_cfg_nodes:
                    checks.append(
                        CheckResult(
                            "USB Mode-Aware ADB Posture",
                            "ok",
                            f"ADB Peer Mesh enabled cleanly for {len(adb_cfg_nodes)} adb-mode node(s).",
                        )
                    )
            # 5c. Dual-Plane Transport diagnostics
            dp_nodes_cfg = [n for n in cfg.nodes if n.has_dual_plane()]
            if dp_nodes_cfg or cfg.transport.mode != "auto":
                if dp_nodes_cfg:
                    checks.append(
                        CheckResult(
                            "Dual-Plane Transport",
                            "ok",
                            f"Mode={cfg.transport.mode} · {len(dp_nodes_cfg)} dual-plane node(s) "
                            f"(failover={cfg.transport.failover_threshold}, recovery={cfg.transport.recovery_threshold}, "
                            f"interval={cfg.transport.probe_interval_sec}s)",
                        )
                    )
                else:
                    checks.append(
                        CheckResult(
                            "Dual-Plane Transport",
                            "warn",
                            f"Transport mode is '{cfg.transport.mode}', but 0 nodes have both usb_host and wifi_host configured",
                            "Pair dual-plane endpoints with `pc transport set-node <id> --usb-host <ip> --wifi-host <ip>` or switch mode to `auto`.",
                        )
                    )
            # 5d. Master -> Worker encryption (pinned TLS vs. legacy plain HTTP) & optional mTLS
            tls_check = _master_tls_check(cfg)
            if tls_check is not None:
                checks.append(tls_check)
            mtls_check = _master_mtls_check(cfg)
            if mtls_check is not None:
                checks.append(mtls_check)
            # 5e. Cordoned nodes, Alerts engine & Encrypted Profile Vault keyfile audit
            cordoned_ids = [n.id for n in cfg.nodes if getattr(n, "cordoned", False)]
            if cordoned_ids:
                checks.append(
                    CheckResult(
                        "Cordoned Nodes",
                        "warn",
                        f"{len(cordoned_ids)} node(s) currently cordoned (skipped by scheduler/apps): {', '.join(cordoned_ids)}",
                        "Run `pc node uncordon <node_id>` when maintenance or battery inspection is complete.",
                    )
                )
            if cfg.auto_update.encrypt_backups:
                from .state_vault import validate_vault_keyfile

                try:
                    validate_vault_keyfile(cfg.auto_update.backup_key_file)
                    checks.append(
                        CheckResult(
                            "Encrypted Profile Vault",
                            "ok",
                            f"Encrypt-then-MAC backups enabled with valid external 0600 keyfile ({cfg.auto_update.backup_key_file})",
                        )
                    )
                except ValueError as kexc:
                    checks.append(
                        CheckResult(
                            "Encrypted Profile Vault",
                            "fail",
                            f"Encrypted backups enabled, but backup_key_file is invalid: {kexc}",
                            "Generate a 0600 external keyfile via `pc auto-update backups init-key ~/.config/phonecluster/vault.key`.",
                        )
                    )
            if cfg.alerts.enabled:
                from .alerts import validate_alert_url

                bad_urls: list[str] = []
                for ch_name, raw_u in (
                    ("ntfy", cfg.alerts.ntfy_url),
                    ("discord", cfg.alerts.discord_webhook_url),
                    ("webhook", cfg.alerts.webhook_url),
                    ("deadman", cfg.alerts.deadman_ping_url),
                ):
                    if raw_u:
                        try:
                            validate_alert_url(raw_u, channel=ch_name, config=cfg)
                        except ValueError as uexc:
                            bad_urls.append(f"{ch_name}: {uexc}")
                if bad_urls:
                    checks.append(
                        CheckResult(
                            "Alerting Engine",
                            "warn",
                            f"Invalid or SSRF-blocked alert channel URL(s): {'; '.join(bad_urls)}",
                            "Update alert channel URLs in cluster.json or Tab 6 -> Alerts & Dead-Man's Switch.",
                        )
                    )
                else:
                    checks.append(
                        CheckResult(
                            "Alerting Engine",
                            "ok",
                            f"Enabled (min_severity={cfg.alerts.min_severity}, cooldown={cfg.alerts.cooldown_sec}s)",
                        )
                    )
        except Exception as exc:
            checks.append(
                CheckResult(
                    "Cluster Config",
                    "fail",
                    f"Invalid config at {resolved_cfg}: {exc}",
                    "Fix JSON syntax or regenerate with `phonecluster wizard`.",
                )
            )

    # 6. Live cluster connectivity & 24/7 battery safety audit
    if cfg is not None and check_remote:
        if controller is not None and _same_phones(controller, cfg):
            ctrl, poll = controller, lambda: controller._poll_for_dispatch()[0]
        else:
            ctrl = MasterController(cfg)
            poll = ctrl.poll_health
        # adb and git take a while and need nothing from the phones, so they run during the poll.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            adb_future = pool.submit(_adb_enrollment_check, cfg)
            release_future = pool.submit(_release_check)
            snaps = poll()
            adb_check, release_check = adb_future.result(), release_future.result()
        quarantined = set(cfg.gateway.quarantined_nodes)
        online = [s for s in snaps if s.online]
        ready = [s for s in snaps if s.ready_for_jobs and s.node.id not in quarantined]
        q_online = [s.node.id for s in online if s.node.id in quarantined]
        q_suffix = f"; quarantined: {', '.join(q_online)}" if q_online else ""
        if not online:
            has_usb_any = any(n.adb is not None or "usb-hub" in (n.tags or []) for n in cfg.nodes)
            hint = (
                "Check USB cables/powered hub, run `pc usb-hub verify`, and ensure worker daemons are running (`pc sync`)."
                if has_usb_any
                else "Ensure worker daemons are started (`./scripts/03_sync_cluster.sh`) and IPs in cluster.json match your phones."
            )
            checks.append(
                CheckResult(
                    "Cluster Nodes",
                    "fail",
                    f"0/{len(snaps)} nodes reachable",
                    hint,
                )
            )
        elif len(online) < len(snaps):
            offline_snaps = [s for s in snaps if not s.online]
            offline_ids = [s.node.id for s in offline_snaps]
            offline_usb = [s.node.id for s in offline_snaps if s.node.adb is not None or "usb-hub" in (s.node.tags or [])]
            hint = (
                "Check USB hub cable/ADB tunnels (`pc usb-hub verify`) and start worker on offline phone(s)."
                if offline_usb and len(offline_usb) == len(offline_snaps)
                else "Check Wi-Fi/USB connection and start worker on offline phone(s)."
            )
            checks.append(
                CheckResult(
                    "Cluster Nodes",
                    "warn",
                    f"{len(online)}/{len(snaps)} online ({len(ready)} ready{q_suffix}); offline: {', '.join(offline_ids)}",
                    hint,
                )
            )
        elif len(ready) == 0:
            checks.append(
                CheckResult(
                    "Cluster Nodes",
                    "warn",
                    f"All {len(snaps)}/{len(snaps)} nodes online, but 0 ready for jobs{q_suffix}",
                    "Inspect thermal/RAM/quarantine status (`pc status` or Dashboard Tab 6).",
                )
            )
        else:
            checks.append(
                CheckResult(
                    "Cluster Nodes",
                    "ok",
                    f"All {len(snaps)}/{len(snaps)} nodes online ({len(ready)} ready for jobs{q_suffix})",
                )
            )
        checks.extend(_live_tls_checks(snaps))
        checks.extend(_worker_setup_checks(cfg, snaps))
        checks.extend(_host_tuning_checks(snaps))
        key_check = _ssh_host_key_check(snaps)
        if key_check is not None:
            checks.append(key_check)
        if adb_check is not None:
            checks.append(adb_check)

        if cfg.nodes and any(n.has_dual_plane() for n in cfg.nodes):
            t_stat = ctrl.transport.probe_all(dual_plane_only=True)
            fo_nodes = [r["node_id"] for r in (t_stat.get("nodes") or []) if r.get("failover_active")]
            off_dp = [r["node_id"] for r in (t_stat.get("nodes") or []) if r.get("has_dual_plane") and r.get("state") == "offline"]
            if off_dp:
                checks.append(
                    CheckResult(
                        "Dual-Plane Live Links",
                        "fail",
                        f"Both USB and Wi-Fi planes unreachable on: {', '.join(off_dp)}",
                        "Check USB hub power/cables, Wi-Fi connectivity, and run `pc transport probe`.",
                    )
                )
            elif fo_nodes:
                checks.append(
                    CheckResult(
                        "Dual-Plane Live Links",
                        "warn",
                        f"Failover active on dual-plane node(s): {', '.join(fo_nodes)}",
                        "Inspect USB RNDIS (`07_usb_hub_router.sh status`) and Wi-Fi link; run `pc transport status`.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        "Dual-Plane Live Links",
                        "ok",
                        f"All {t_stat.get('dual_plane_nodes', 0)} dual-plane node(s) healthy on both USB control and Wi-Fi data planes",
                    )
                )

        # Battery swelling, PMIC hazard, low RAM, discharging power, thermal safety, clock skew, and tier mismatch
        high_bat_nodes: list[str] = []
        low_bat_nodes: list[str] = []
        low_ram_nodes: list[str] = []
        hazard_bat_nodes: list[str] = []
        hot_nodes: list[str] = []
        blind_nodes: list[str] = []
        skew_nodes: list[str] = []
        tier_mismatch_nodes: list[str] = []
        now_ts = time.time()
        for s in online:
            h = s.health if isinstance(s.health, dict) else {}
            node_has_battery = h.get("has_battery", True) is not False
            pct_raw = h.get("battery_pct")
            pct_val: float | None = None
            if pct_raw is not None and not isinstance(pct_raw, bool):
                try:
                    pf = float(pct_raw)
                    if math.isfinite(pf):
                        pct_val = pf
                except (TypeError, ValueError, OverflowError):
                    pct_val = None
            st = str(h.get("battery_status") or "").strip().upper().replace(" ", "_")
            b_health = str(h.get("battery_health") or "").strip().upper().replace(" ", "_")
            temp_raw = h.get("temp_c")
            temp_val: float | None = None
            if temp_raw is not None and not isinstance(temp_raw, bool):
                try:
                    tf = float(temp_raw)
                    if math.isfinite(tf):
                        temp_val = tf
                except (TypeError, ValueError, OverflowError):
                    temp_val = None
            if node_has_battery:
                if is_battery_health_hazardous(b_health):
                    hazard_bat_nodes.append(f"{s.node.id} ({b_health})")
                if pct_val is not None and pct_val >= cfg.safety.battery_high_pct and st in {"CHARGING", "FULL"}:
                    high_bat_nodes.append(f"{s.node.id} ({int(pct_val)}% {st})")
                if pct_val is not None and pct_val <= cfg.safety.battery_low_pct and st in {"DISCHARGING", "NOT_CHARGING"}:
                    low_bat_nodes.append(f"{s.node.id} ({int(pct_val)}% {st})")
                if str(h.get("os_env") or "") == "termux" and pct_val is None and temp_val is None \
                        and not h.get("telemetry_stale"):
                    blind_nodes.append(s.node.id)
            if h.get("low_ram"):
                avail_mb = h.get("mem_available_mb")
                low_ram_nodes.append(f"{s.node.id} ({avail_mb}MB free)")
            node_block_temp = float(s.node.effective_thermal_policy(cfg.safety)["block_temp_c"])
            if h.get("overheated") or (temp_val is not None and temp_val >= node_block_temp):
                hot_nodes.append(f"{s.node.id} ({temp_val if temp_val is not None else temp_raw}C)")
            raw_ts = h.get("timestamp")
            if raw_ts is not None and not isinstance(raw_ts, bool):
                try:
                    worker_ts = float(raw_ts)
                    if math.isfinite(worker_ts):
                        skew = worker_ts - now_ts
                        if abs(skew) > 30.0:
                            sign = "+" if skew >= 0 else "-"
                            skew_nodes.append(f"{s.node.id} ({sign}{int(round(abs(skew)))}s)")
                except (TypeError, ValueError, OverflowError):
                    pass
            rt_env = str(h.get("runtime_env") or "").strip().lower()
            node_os_env = str(h.get("os_env") or "").strip().lower()
            chroot_ok = bool(h.get("chroot_installed", False))
            if s.node.tier == 2 and (rt_env == "termux" or node_os_env == "termux") and not chroot_ok:
                tier_mismatch_nodes.append(s.node.id)

        if skew_nodes:
            checks.append(
                CheckResult(
                    "Cluster Clock Skew",
                    "warn",
                    f"Clock skew > 30s detected on: {', '.join(skew_nodes)} (can break pinned TLS & ±300s HMAC signatures)",
                    "Sync NTP on affected nodes; for air-gapped USB phones run `pc usb-hub isolate --apply --allow-ntp`.",
                )
            )

        if tier_mismatch_nodes:
            first_tm = tier_mismatch_nodes[0]
            checks.append(
                CheckResult(
                    "Tier vs. Runtime Mismatch",
                    "warn",
                    f"Configured as Tier 2 but running Termux without an installed Debian chroot: {', '.join(tier_mismatch_nodes)} "
                    "(rooted Termux is still a Tier 1 runtime until Debian chroot is installed)",
                    f"Install Debian chroot with `pc onboard --upgrade-tier2 {first_tm}` or lower its tier to `1`.",
                )
            )

        if low_ram_nodes:
            checks.append(
                CheckResult(
                    "Cluster Memory Headroom",
                    "warn",
                    f"Low free RAM (< {cfg.safety.min_free_ram_mb}MB) blocking jobs on: {', '.join(low_ram_nodes)}",
                    "Stop heavy background apps/containers or adjust `safety.min_free_ram_mb`.",
                )
            )

        if low_bat_nodes:
            checks.append(
                CheckResult(
                    "Low Battery / USB Power",
                    "warn",
                    f"Discharging at or below {cfg.safety.battery_low_pct}%: {', '.join(low_bat_nodes)}",
                    "Check charger cables or ensure your USB 3.0 hub uses an external 12V/3A-5A power adapter.",
                )
            )

        if hazard_bat_nodes:
            checks.append(
                CheckResult(
                    "Battery Hardware Health (PMIC)",
                    "fail",
                    f"Hardware PMIC battery hazard reported on: {', '.join(hazard_bat_nodes)}",
                    "Disconnect charger power immediately and inspect the phone battery for heat or swelling.",
                )
            )

        if hot_nodes:
            checks.append(
                CheckResult(
                    "Thermal Safety",
                    "warn",
                    f"Thermal throttle active on: {', '.join(hot_nodes)}",
                    "Stand phones vertically with airflow gaps; PhoneCluster automatically pauses jobs until cooled.",
                )
            )
        elif online:
            checks.append(
                CheckResult(
                    "Thermal Safety",
                    "ok",
                    f"All online nodes within their thermal limits (cluster default {cfg.safety.max_temp_c:.1f}C)",
                )
            )

        if blind_nodes:
            checks.append(
                CheckResult(
                    "Battery and Temperature Readings",
                    "warn",
                    f"These phones report neither: {', '.join(blind_nodes)}. PhoneCluster cannot protect them from heat "
                    "or from charging too long",
                    "Install the Termux:API app on the phone from the same place as Termux (F-Droid or GitHub), open it "
                    "once, and run `pkg install termux-api` in Termux. A phone without a battery: "
                    f"`pc node no-battery {blind_nodes[0]} on`.",
                )
            )

        if high_bat_nodes:
            checks.append(
                CheckResult(
                    "24/7 Battery Safety",
                    "warn",
                    f"Charging above {cfg.safety.battery_high_pct}%: {', '.join(high_bat_nodes)}",
                    "Avoid pinning Li-Po batteries at 100% 24/7. Set `safety.battery_webhook_url` for a smart plug or use rooted `vr-25/acc`.",
                )
            )
        elif len(online) > len(blind_nodes):
            checks.append(
                CheckResult(
                    "24/7 Battery Safety",
                    "ok",
                    f"No online phone charging above {cfg.safety.battery_high_pct}%",
                )
            )

        # Container security hardening audit (warns only on PhoneCluster-managed containers;
        # reports external host containers as informational only)
        try:
            c_audit = AppManager(_ReachablePhones(ctrl, snaps), catalog=ctrl.apps.catalog).audit_containers(
                config_path=resolved_cfg
            )
            if c_audit.get("containers_checked", 0) > 0:
                managed_checked = 0
                bad_managed: list[str] = []
                external_list: list[str] = []
                for r in (c_audit.get("nodes") or []):
                    nid = str(r.get("node_id") or "")
                    for c in (r.get("containers") or []):
                        if not isinstance(c, dict):
                            continue
                        cname = str(c.get("container") or c.get("name") or "")
                        is_managed = bool(c.get("managed_by_phonecluster", True))
                        if is_managed:
                            managed_checked += 1
                            if c.get("issues"):
                                bad_managed.append(f"{nid}:{cname} ({', '.join(c['issues'])})")
                        else:
                            external_list.append(f"{nid}:{cname}" if nid else cname)
                if bad_managed:
                    checks.append(
                        CheckResult(
                            "Container Security Hardening",
                            "warn",
                            f"{len(bad_managed)} container(s) missing hardening limits: {'; '.join(bad_managed[:6])}",
                            "Redeploy affected apps with `no_new_privileges: true`, memory cap, and `pids_limit` (`pc apps audit`).",
                        )
                    )
                elif managed_checked > 0:
                    checks.append(
                        CheckResult(
                            "Container Security Hardening",
                            "ok",
                            f"All {managed_checked} audited Tier 3 container(s) enforce no-new-privileges, memory, and PIDs caps.",
                        )
                    )
                if external_list:
                    checks.append(
                        CheckResult(
                            "External Host Containers",
                            "info",
                            f"{len(external_list)} external host Docker container(s) detected (not managed by PhoneCluster): {', '.join(external_list[:8])}",
                        )
                    )
        except Exception:
            pass

    checks.append(release_check or _release_check())

    ok_n = sum(1 for c in checks if c.status == "ok")
    info_n = sum(1 for c in checks if c.status == "info")
    warn_n = sum(1 for c in checks if c.status == "warn")
    fail_n = sum(1 for c in checks if c.status == "fail")
    overall = "fail" if fail_n else ("warn" if warn_n else "ok")
    return {
        "overall": overall,
        "summary": {"ok": ok_n, "info": info_n, "warn": warn_n, "fail": fail_n},
        "checks": [c.to_dict() for c in checks],
    }
