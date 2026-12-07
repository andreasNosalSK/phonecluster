# Changelog

All notable changes to PhoneCluster are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning (`vMAJOR.MINOR.PATCH`).

## [Unreleased]

### Added
- **Unified One-Command Device Onboarding (`pc onboard` & `scripts/onboard_device.sh`):** 8-stage Master-driven pipeline supporting `usb`, `wifi`, and `dual` modes, automatic ADB diagnostics (`unauthorized`, `offline`, `no permissions`), root-aware branching (unrooted -> Zero-Root ADB Peer Mesh Tier 1; rooted -> Layer-3 `/30` RNDIS + Magisk boot script + `vr-25/acc`), Android pre-flight checklist + automated Phantom Process Killer / Doze / captive-portal hardening, locally cached SHA-256-verified Termux APK matching (`v0.118.x` & `v0.119+` `apt-android-7`), key-only SSH, Dual-Plane both-Master-IP allowlist guardrail, `--repair <node>`, and `--upgrade-tier2 <node>`.
- **Clean Lifecycle Removal (`pc node remove <node> [--purge-udev] [--dry-run]`):** Audits `config/apps_state.json` before removing a node and optionally removes its `75-phonecluster-usb.rules` stanza and `phonecluster-usb@pcusb*.service` unit.
- **Safe ADB Root & MediaTek `vr-25/acc` Automation (`phonecluster/android_helpers.py`):** Stdin-streamed `adb_run_root()`, `cp`+`chown`+`chmod`+`restorecon` file installation, hardened Magisk `99-phonecluster-usb.sh` (`/system/bin/ip`, `/system/bin/svc`, `pref 5000`, scoped `/16` routing), and non-destructive MediaTek polarity + sysfs switch `vr-25/acc` configurator (`capacity=(5 50 55 60 false false)`, `mcv=3900`, `mcc=500`).
- **Automated 5-Layer Hands-Free Reboot Verifier & ADB Lockdown Interlock (`pc usb-hub verify-reboot <node>` & `pc usb-hub disable-adb <node>`):** Verifies USB gadget re-enumeration, Master `pcusb*` bringup, phone USB persistence, pinned-TLS telemetry, and `vr-25/acc` survival across a real reboot, recording `last_reboot_verified_at` before permitting ADB disable.
- **Dashboard Automatic Config Reload & Hardware Badges:** mtime/revision `ConfigAutoReloader` picks up external CLI config changes automatically; Nodes view surfaces **Battery-less SBC** and **Tier vs. Runtime Mismatch** badges cleanly via `textContent`.
- **Complete Beginner & Hardware Documentation:** Added `docs/ANDROID_BEGINNER_GUIDE.md`, `docs/ANDROID_PREFLIGHT.md`, `docs/DEVICES.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

### Fixed
- **Android/Termux `os.getloadavg()` Crash:** `read_load_average()` now catches `(OSError, AttributeError)` and falls back to `/proc/loadavg`.
- **Battery-Less SBC Masters (Pi 5 / Orange Pi Zero 3):** Added `has_battery` detection, automatic `65/60/70 °C` SBC thermal override during Master init, and suppression of misleading Li-Po charging/swelling warnings on battery-less nodes.
- **Pi 5 `pcusb*` Auto-Bringup on Reboot/Replug:** `75-phonecluster-usb.rules` now emits both `ACTION=="add"` and `ACTION=="move"` with `--no-block start`, and `pin-udev --apply` reloads `systemctl daemon-reload` -> `udevadm control --reload-rules` -> `udevadm trigger --subsystem-match=net`.
- **`pc sync` Reliability:** Local Master syncs/restarts directly without self-SSH prompts; excludes `logs/`, `.git/`, `.phonecluster/`, `config/`, and `__pycache__/`; passes GNU tar `--warning=no-timestamp`; removes hardcoded `phablet:22` defaults for Android/Termux.
- **`pc doctor` Signal Quality:** Distinguishes non-root `nftables` permission errors when `/etc/phonecluster/usb_isolation.nft` exists, separates pre-existing external host Docker containers from PhoneCluster-managed containers, flags worker clock skew (`> 30s`), flags Tier 2 vs. Termux runtime mismatches, and adds ADB/USBGuard safety guidance.
- **CLI & Installer Ergonomics:** Added `--node` alias on `pc run` (and consistent `--node`/`--target` flags), `--apply` on `pc tls require on`, and a host role banner + `OVERWRITE MASTER` confirmation guard in `install.sh`.

## [0.1.0] — Ready for First Signed Release Tag
- Initial verified release baseline after merging `swarm/unified-onboarding-and-fixes` into `main` (`git tag -s v0.1.0 -m "PhoneCluster v0.1.0"`).
