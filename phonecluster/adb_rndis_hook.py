"""Non-Duplicating ADB RNDIS Recovery Hook for `UsbFreezeWatchdog`.

Zero external dependencies (Python 3.9+ stdlib only).
Does NOT duplicate `75-phonecluster-usb.rules`, sysfs scanning, or `usb_watchdog.py`.
Designed to plug directly into `UsbFreezeWatchdog(..., adb_rndis_hook=hook.attempt)`:
- Checks `phonecluster.state_vault.is_update_lock_held(state_dir)` FIRST and defers
  cleanly during auto-update, rollback, or Profile Vault backup operations.
- Strictly validates USB serials (`^[A-Za-z0-9._:-]{4,64}$`) via `validate_usb_pin_serial`.
- Enforces per-serial cooldown (`cooldown_sec`) and rolling 1-hour cap (`max_attempts_per_hour`).
- Runs `adb -s <serial> get-state` followed by `adb -s <serial> shell svc usb setFunctions rndis`
  strictly with `shell=False` and bounded timeouts (zero `sudo`).
"""

from __future__ import annotations

import logging
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .state_vault import is_update_lock_held
from .usb_hardening import node_usb_serial, validate_usb_pin_serial

LOG = logging.getLogger("phonecluster.adb_rndis_hook")

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


def _extract_node_identity(node: Any, explicit_serial: str | None = None) -> tuple[str, str]:
    """Extract `(node_id, raw_serial)` from a `NodeConfig`, dict, or lightweight node stub."""
    if isinstance(node, dict):
        nid = str(node.get("id") or node.get("node_id") or "").strip()
        raw_ser = str(explicit_serial if explicit_serial is not None else (node.get("usb_serial") or node.get("serial") or "")).strip()
        return nid, raw_ser

    nid = str(getattr(node, "id", "") or "").strip()
    if explicit_serial is not None:
        return nid, str(explicit_serial).strip()
    try:
        ser = node_usb_serial(node)
        if ser:
            return nid, ser
    except Exception:
        pass
    raw_ser = str(getattr(node, "usb_serial", "") or getattr(node, "serial", "") or "").strip()
    return nid, raw_ser


class AdbRndisRecoveryHook:
    """Rate-limited, lock-aware ADB fallback to re-enable USB RNDIS tethering (`svc usb setFunctions rndis`)."""

    def __init__(
        self,
        state_dir: Path,
        *,
        enabled: bool = False,
        cooldown_sec: float = 120.0,
        max_attempts_per_hour: int = 6,
        adb_timeout_sec: float = 10.0,
        cmd_runner: CommandRunner | None = None,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be true or false")
        if isinstance(cooldown_sec, bool) or float(cooldown_sec) < 0.0:
            raise ValueError("cooldown_sec must be >= 0")
        if isinstance(max_attempts_per_hour, bool) or not isinstance(max_attempts_per_hour, int) or max_attempts_per_hour < 1:
            raise ValueError("max_attempts_per_hour must be an integer >= 1")
        if isinstance(adb_timeout_sec, bool) or float(adb_timeout_sec) <= 0.0:
            raise ValueError("adb_timeout_sec must be > 0")

        self.state_dir = Path(state_dir).resolve()
        self.enabled = enabled
        self.cooldown_sec = float(cooldown_sec)
        self.max_attempts_per_hour = int(max_attempts_per_hour)
        self.adb_timeout_sec = float(adb_timeout_sec)
        self._cmd_runner = cmd_runner
        self._now_fn = now_fn or time.time

        self._lock = threading.RLock()
        self._last_attempt_ts: dict[str, float] = {}
        self._attempt_history: dict[str, list[float]] = {}

    def attempt(
        self,
        node: Any,
        *,
        serial: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Attempt ADB RNDIS restoration for `node` if unlocked, valid, reachable, and within rate limits."""
        node_id, raw_serial = _extract_node_identity(node, explicit_serial=serial)

        if not self.enabled and not force:
            return {
                "ok": True,
                "action": "disabled",
                "node_id": node_id,
                "detail": "ADB RNDIS recovery hook is disabled (enabled=False)",
            }

        # Safety Interlock 1: NEVER touch USB gadget mode while an update/rollback/vault lock is active!
        lock_held, lock_meta = is_update_lock_held(self.state_dir)
        if lock_held:
            return {
                "action": "deferred_update_lock",
                "ok": True,
                "node_id": node_id,
                "detail": f"Deferred ADB RNDIS recovery while update/vault lock is active ({lock_meta.get('reason', 'active')})",
            }

        # Safety Interlock 2: Strict USB serial validation (^[A-Za-z0-9._:-]{4,64}$, no leading '-')
        try:
            clean_serial = validate_usb_pin_serial(raw_serial)
        except ValueError as exc:
            return {
                "ok": False,
                "action": "invalid_serial",
                "node_id": node_id,
                "error": str(exc),
            }

        # Safety Interlock 3: Per-serial cooldown + rolling 1-hour attempt cap
        now = float(self._now_fn())
        with self._lock:
            last_ts = self._last_attempt_ts.get(clean_serial, 0.0)
            if not force and last_ts > 0.0 and (now - last_ts) < self.cooldown_sec:
                rem = max(1, int(self.cooldown_sec - (now - last_ts)))
                return {
                    "ok": True,
                    "action": "cooldown_active",
                    "node_id": node_id,
                    "serial": clean_serial,
                    "retry_after_sec": rem,
                    "detail": f"ADB RNDIS cooldown active for {clean_serial} ({rem}s remaining)",
                }
            hist = [t for t in self._attempt_history.get(clean_serial, []) if (now - t) < 3600.0]
            self._attempt_history[clean_serial] = hist
            if not force and len(hist) >= self.max_attempts_per_hour:
                return {
                    "ok": False,
                    "action": "rate_limited_hourly",
                    "node_id": node_id,
                    "serial": clean_serial,
                    "attempts_last_hour": len(hist),
                    "max_attempts_per_hour": self.max_attempts_per_hour,
                    "detail": f"Reached max ADB RNDIS attempts/hour ({self.max_attempts_per_hour}) for {clean_serial}",
                }

        runner = self._cmd_runner or subprocess.run
        if self._cmd_runner is None and not shutil.which("adb"):
            return {
                "ok": False,
                "action": "adb_missing",
                "node_id": node_id,
                "serial": clean_serial,
                "error": "adb binary is not installed",
            }

        # Record execution timestamp before running external commands to prevent concurrent storms
        with self._lock:
            self._last_attempt_ts[clean_serial] = now
            self._attempt_history.setdefault(clean_serial, []).append(now)

        # Step 1: Verify device is reachable via `adb -s <serial> get-state` (shell=False)
        try:
            state_res = runner(
                ["adb", "-s", clean_serial, "get-state"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.adb_timeout_sec,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "ok": False,
                "action": "adb_probe_error",
                "node_id": node_id,
                "serial": clean_serial,
                "error": f"adb get-state failed: {exc}",
            }

        adb_state = (state_res.stdout or "").strip().lower()
        if state_res.returncode != 0 or adb_state != "device":
            err_msg = (state_res.stderr or state_res.stdout or f"state={adb_state or 'unknown'}").strip()[:200]
            return {
                "ok": False,
                "action": "adb_unreachable",
                "node_id": node_id,
                "serial": clean_serial,
                "adb_state": adb_state or "offline",
                "detail": f"ADB serial '{clean_serial}' not in 'device' state ({err_msg})",
            }

        # Step 2: Re-enable USB RNDIS gadget mode via `adb -s <serial> shell svc usb setFunctions rndis`
        try:
            set_res = runner(
                ["adb", "-s", clean_serial, "shell", "svc", "usb", "setFunctions", "rndis"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.adb_timeout_sec,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "ok": False,
                "action": "adb_rndis_error",
                "node_id": node_id,
                "serial": clean_serial,
                "error": f"adb setFunctions rndis failed: {exc}",
            }

        if set_res.returncode != 0:
            err_msg = (set_res.stderr or set_res.stdout or f"rc={set_res.returncode}").strip()[:200]
            return {
                "ok": False,
                "action": "adb_rndis_failed",
                "node_id": node_id,
                "serial": clean_serial,
                "returncode": int(set_res.returncode),
                "error": err_msg,
            }

        return {
            "ok": True,
            "action": "adb_rndis_restored",
            "node_id": node_id,
            "serial": clean_serial,
            "detail": f"Restored USB RNDIS on serial '{clean_serial}' via ADB",
        }

    __call__ = attempt

    def status(self) -> dict[str, Any]:
        """Return hook configuration, lock status, and per-serial rolling attempt counts."""
        now = float(self._now_fn())
        lock_held, lock_meta = is_update_lock_held(self.state_dir)
        with self._lock:
            serial_counts = {
                ser: len([t for t in times if (now - t) < 3600.0])
                for ser, times in self._attempt_history.items()
            }
            last_ts = {ser: int(t) for ser, t in self._last_attempt_ts.items()}
        return {
            "enabled": self.enabled,
            "cooldown_sec": self.cooldown_sec,
            "max_attempts_per_hour": self.max_attempts_per_hour,
            "adb_timeout_sec": self.adb_timeout_sec,
            "update_lock_active": lock_held,
            "update_lock_meta": lock_meta,
            "attempts_last_hour_by_serial": serial_counts,
            "last_attempt_ts_by_serial": last_ts,
        }
