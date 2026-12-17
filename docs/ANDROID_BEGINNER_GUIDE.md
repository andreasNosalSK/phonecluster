# Android Beginner Guide — From Zero to 24/7 Android Worker

> **New here?** Start with **[Set Up a Phone](PHONES.md)**: one page with every phone type, step by step. This page is the detailed reference.

This guide takes a spare Android phone from a desk drawer to a thermally safe, pinned-TLS, hands-free 24/7 PhoneCluster worker using **one command from your Master** (`pc onboard`), with zero long URLs typed on tiny phone screens.

---

## Section 1 — Choose Your Starting Path

Pick the path that matches your comfort level and phone hardware:

| Path | Effort & Risk | Root Needed? | Transport | 24/7 Battery Protection | Runtime Tier | Best For |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **Path A — 15-Min Unrooted Start** | Lowest (zero brick risk) | No | Zero-Root ADB Peer Mesh (`pc onboard usb`) or Wi-Fi (`pc pair` / `pc join`) | Smart plug / Home Assistant webhook (`45–60%` cycling) | **Tier 1 (`termux`)** | First test, locked bootloaders, daily-driver testing |
| **Path B — Rooted Stock ROM + Magisk** | Medium (bootloader unlock) | Yes (Magisk) | Layer-3 `/30` USB RNDIS (`pcusbN` <-> `rndis0`) or Dual-Plane (`usb` + `wifi`) | Kernel-level `vr-25/acc` (`55–60%`, `mcv=3900`, `mcc=500`) | **Tier 1+Root** or **Tier 2** (with Debian 13 chroot) | Keeping stock drivers while unlocking 24/7 kernel charging limits & optional Debian chroot |
| **Path C — Unofficial LineageOS Vanilla (No GApps) + Magisk** | Higher (ROM flash) | Yes (Magisk) | USB-Only Layer-3 `/30` RNDIS + Airplane Mode | Kernel-level `vr-25/acc` (`55–60%`, `mcv=3900`, `mcc=500`) | **Tier 1+Root** or **Tier 2** (with Debian 13 chroot) | 4 GB RAM bloated MIUI/vendor phones going strictly USB-only (`+1–1.5 GB` free RAM, zero MIUI task killer) |

> **Tier Reality Box — Why a Rooted Android Phone Is Still Tier 1 Until Debian Chroot Is Installed**
> - **Tier 1 (`termux`):** Unrooted Android running Python/compute/LLMs inside Termux.
> - **Tier 1+Root (`termux` + Magisk):** Rooted stock ROM or LineageOS running the worker inside Termux. Root unlocks Layer-3 `/30` USB networking (`rndis0`), Magisk boot scripts, and `vr-25/acc` battery limiting — **but the worker is still running in Termux (`tier: 1`), NOT glibc Debian!**
> - **Tier 2 (`debian-chroot`):** Rooted Android with a verified native glibc **Debian 13 (Trixie) ARM64 chroot** (`/data/local/debian`) installed via `pc onboard usb --mode tier2-debian` or `pc onboard --upgrade-tier2 <node>`. Only nodes with an active Debian chroot should carry `tier: 2` (`T2:services`). `pc doctor`, `pc status`, and the Web Dashboard automatically warn if a `tier: 2` node is still running plain Termux.
> - **Tier 3 (`ubuntu-touch` Snap Docker / Linux Docker):** Native Linux kernel with Docker namespaces/cgroups (e.g., Ubuntu Touch 24.04 with Snap Docker confined to `$HOME/phonecluster/docker-data/`, or standard Linux SBCs).

---

## Section 2 — Optional From-Zero Unlocking, Custom ROM & Root Playbook (Paths B & C Only)

*Skip straight to [Section 3](#section-3--mandatory-android-os-settings-before-running-pc-onboard) if you are doing **Path A (Unrooted)**.*

### 2.1 Prerequisites on the Phone
1. Enable **Developer Options** (tap **Build Number** or **MIUI Version** 7 times in *Settings -> About Phone*).
2. Inside **Developer Options**, turn ON:
   - **OEM Unlocking**
   - **USB Debugging**
3. Use a **data-capable USB cable** (many cheap charging cables lack D+/D- data wires — if `adb devices` shows nothing, swap cables first).

### 2.2 Bootloader Unlocking: Xiaomi Mi Unlock vs. MediaTek `mtkclient`

- **Xiaomi Official Mi Unlock (Qualcomm & newer Xiaomi devices):**
  - Requires a Xiaomi account bound to the phone under *Developer Options -> Mi Unlock status* using **SIM mobile data** (Wi-Fi binding is rejected).
  - Enforces a **168-hour (7-day) waiting timer** and a **1-device-per-account-per-year** limit.
  - **Do NOT** tap *Add account and device* a second time and **do NOT** factory reset the phone during the 168-hour countdown — either action resets the timer back to 168 hours.

- **MediaTek BROM `mtkclient` (Supported MediaTek SoCs, e.g., MT6833 / MT6853):**
  - **Mandatory 9-Partition Backup BEFORE Unlocking:** Back up device-unique calibration and baseband partitions to safe offline storage before touching `seccfg`:
    - **A/B devices (e.g., Redmi Note 10 5G `camellia`):**
      ```bash
      python3 mtk.py r nvdata,nvcfg,nvram,persist,protect1,protect2,seccfg,boot_a,boot_b nvdata.bin,nvcfg.bin,nvram.bin,persist.bin,protect1.bin,protect2.bin,seccfg.bin,boot_a.bin,boot_b.bin
      ```
    - **A-only devices (e.g., Redmi Note 9T `cannong`):**
      ```bash
      python3 mtk.py r nvdata,nvcfg,nvram,persist,protect1,protect2,seccfg,boot,recovery nvdata.bin,nvcfg.bin,nvram.bin,persist.bin,protect1.bin,protect2.bin,seccfg.bin,boot.bin,recovery.bin
      ```
  - Verify `Cmd 0xC8 blocked: False` in `mtkclient` output before unlocking via `python3 mtk.py da seccfg unlock` (or `xflash seccfg unlock` on newer targets).
  - **BROM Button Timing:** Power the phone completely off, hold **Volume Down** (or **Vol+ & Vol-** together on devices that require both), plug the USB cable in, and release once `mtkclient` prints handshake/preloader detection.
  - **Host OS Gotchas:**
    - **Windows 11:** Turn **Core Isolation -> Memory Integrity OFF** (and reboot) if `USBDK` / MediaTek BROM driver fails to attach.
    - **Linux:** Temporarily stop `ModemManager` (`sudo systemctl stop ModemManager`) so it does not hijack the MediaTek ACM serial port mid-handshake.
  - After unlocking, if the phone shows a `dm-verity` corruption prompt on boot, run `fastboot oem cdms` from Fastboot mode to clear the notice cleanly.

### 2.3 AMD Ryzen USB 3.10 Fastboot Workaround (`Device Descriptor Request Failed` on `18D1:D00D`)
Many AMD Ryzen xHCI USB 3.10 ports drop Android Fastboot (`18D1:D00D`) with `Device Descriptor Request Failed` or frozen transfers. Any of these four fixes resolves it:
1. **Plug through an external USB 2.0 hub** (simplest and most reliable fix).
2. **Windows `usbflags` registry override:** Add `SkipContainerIdQuery` (`01 00`) and `SkipBOSDescriptorQuery` (`01 00`) under `HKLM\SYSTEM\CurrentControlSet\Control\usbflags\18D1D00D0100` (and reboot).
3. **Run the `fastboot` command first** (`fastboot devices` or `fastboot flash ...` so it prints `< waiting for any device >`), then plug the phone through an external hub immediately afterward.
4. **Flash directly from your Raspberry Pi Master:** Raspberry Pi's USB controller handles Fastboot cleanly — install `sudo apt install -y android-tools-fastboot` on the Pi and run `fastboot` from there.

### 2.4 Four Common Flashing Gotchas (Save Yourself Hours!)
1. **LineageOS ADB Sideload Stopping at 47% Is NORMAL:** On A/B devices, `adb sideload lineage-*.zip` routinely stops around **47%** and prints `Total xfer: 1.00x`. That is normal completion — **do NOT unplug**; watch the phone screen finish **Step 2/2**!
2. **Windows Unknown `Android` Device Specifically During Sideload Mode:** Even if normal ADB worked, Lineage Recovery's sideload interface uses a different USB PID. Open *Device Manager*, right-click the unknown `Android` device -> *Update driver* -> *Browse* -> *Let me pick* -> *Android Device* -> **Android ADB Interface**.
3. **Format Data, Patch the RIGHT `boot.img`, Disable OTA, Never Relock:**
   - When switching from MIUI to LineageOS, **Format Data** in Lineage Recovery is mandatory (MIUI encryption causes immediate recovery bootloops otherwise).
   - Always patch **LineageOS's own `boot.img`** inside Magisk — never patch stock MIUI's `boot.img`.
   - Disable LineageOS/vendor automatic OTA updates so an unattended update doesn't wipe Magisk root.
   - **NEVER** relock the bootloader (`fastboot flashing lock`) on an unofficial/test-key custom ROM — it will hard-brick the device until reflashed via EDL/BROM.
4. **First-Time Magisk "Requires Additional Setup":** Open the **Magisk** app once after flashing. It will pop up *"Requires Additional Setup"* — tap **OK** and let the phone reboot once **before** running `pc onboard`.

### 2.5 Flashing `vr-25/acc` (Advanced Charging Controller) in Magisk
1. Download the `vr-25/acc` Magisk module zip (`v2023.10.16` stable release or newer) and flash it in **Magisk -> Modules -> Install from storage**, then reboot.
2. **Why `pc onboard` configures `acc` directly via `config.txt`:**
   - On MediaTek kernels, `vr-25/acc` `v2023.10.16` sends `SIGTERM` (`Terminated`) to its own ADB shell when running interactive `acc -t` or `acc -D restart` over `adb shell su -c`.
   - MediaTek PMICs also report **inverted current sign** (negative µA while charging, positive µA while discharging), causing `accd` to misread charging as discharging and ignore the 60% cap unless `batt_status_workaround=false` and `discharge_polarity=+` are set.
   - `pc onboard` automatically detects MediaTek polarity, safely probes USB-preserving switches directly in sysfs, and writes all four 24/7 battery-longevity settings (`capacity=(5 50 55 60 false false)`, `mcv=3900`, `mcc=500`, and `chargingSwitch=(<switch> --)`) directly into `/data/adb/vr25/acc-data/config.txt` so `accd` reloads cleanly without dropping ADB.
   - *(Optional)* While temporary Wi-Fi is still on during initial setup, you can optionally upgrade `v2023.10.16` to `v2025.5.18-dev+` via `su -c "acc -u dev"` for dynamic polarity handling — `pc onboard` supports both config schemas.

---

## Section 3 — Mandatory Android OS Settings Before Running `pc onboard`

Complete this quick checklist on the phone screen (printable 1-page version in [`docs/ANDROID_PREFLIGHT.md`](ANDROID_PREFLIGHT.md)):

- [ ] **Screen Lock -> None** (*Settings -> Security -> Screen lock -> None*): Mandatory under Android File-Based Encryption (FBE) so `Termux:Boot` can decrypt `/data/data/com.termux` and launch `sshd` + the PhoneCluster worker unattended after a reboot or power outage.
- [ ] **USB Debugging ON** + tap **"Always allow from this computer"** on the RSA fingerprint dialog.
- [ ] **Default USB Configuration -> USB tethering** (*Developer Options -> Default USB configuration*): Mandatory for rooted Layer-3 `/30` RNDIS auto-recovery across reboots.
- [ ] **LineageOS / Custom ROMs:** *Settings -> System -> Trust -> Restrict USB -> **Allow*** (prevents LineageOS from blocking USB Ethernet gadgets while locked or after boot).
- [ ] **Android 13+ Notifications:** Allow **Notifications** for **Termux** so Android keeps `termux-wake-lock`'s foreground service alive.
- [ ] **App Activity / Battery Optimization:** Disable *"Pause app activity if unused"* / *"Remove permissions if unused"* and set Battery to **Unrestricted** for **Termux**, **Termux:API**, and **Termux:Boot**.
- [ ] **Xiaomi / MIUI Only:** Enable **Background Autostart** for **Termux** and **Termux:Boot**, set Battery Saver to **No restrictions**, and turn ON **USB Debugging (Security settings)**.
- [ ] **Temporary Wi-Fi ON** during initial `pc onboard` package download only (Stage 7 prompts you to turn **Airplane Mode ON** for USB-only mode).
- [ ] **Physical Cooling:** Stand phones vertically with air gaps between backs (never stack flat on top of each other) so passive airflow keeps battery temps well below 40 °C.

---

## Section 4 — Termux Rules (Never Play Store, Never Mix Signatures)

1. **NEVER install Termux from Google Play** (it is abandoned and incompatible with modern Termux packages and `Termux:API`).
2. **NEVER mix F-Droid and GitHub Releases APKs** across `Termux`, `Termux:API`, and `Termux:Boot`. Android requires identical signing certificates for `termux-battery-status` IPC; mismatched signatures silently cause `BAT N/A`.
3. `pc onboard` automatically downloads, SHA-256 verifies, and caches matching GitHub Releases APKs (`arm64-v8a`, matching both `v0.118.x` and `v0.119+` `apt-android-7` asset names) in `~/.cache/phonecluster/apks/` (overridable via `--apk-dir`) so onboarding phones #2–#6 is fast and offline-friendly.
4. When `pc onboard` prompts you once during Stage 3:
   - Open **Termux**, **Termux:Boot** (registers its Android `BOOT_COMPLETED` receiver), and **Termux:API** once on the phone screen.
   - If rooted, tap **Grant** once on the Magisk superuser popup when `pc onboard` probes root.

---

## Section 5 — One-Command Onboarding, Power-Outage Recovery & 5-Minute Smoke Test

### 5.1 Run From Your Master (Zero Typing on Phones)
```bash
# Preview everything first (zero changes):
pc onboard usb --dry-run

# Onboard a USB phone (rooted -> Layer-3 /30 RNDIS + ACC + Magisk; unrooted -> Zero-Root ADB Mesh):
pc onboard usb --verify-reboot

# Or Dual-Plane (USB Control + 5 GHz Wi-Fi Data — auto-adds BOTH Master USB & LAN IPs to allowlist):
pc onboard dual --wifi-host 192.168.1.201 --verify-reboot

# Or Wi-Fi only:
pc onboard wifi --wifi-host 192.168.1.201

# Stopped halfway due to a cable bump or missed Magisk Grant? Resume cleanly:
pc onboard --repair usb1

# Later, upgrade a rooted Termux phone to a native Debian 13 ARM64 chroot (true Tier 2):
pc onboard --upgrade-tier2 usb1

# Cleanly retire a phone later (checks apps_state.json first & cleans udev):
pc node remove usb1 --purge-udev
```

### 5.2 Switch to Airplane Mode (USB-Only Mode) & 5-Minute Smoke Test
Once `pc onboard usb` finishes:
1. Flip **Airplane Mode ON** on the phone (Wi-Fi, Bluetooth, and cellular OFF — zero RF overhead).
2. Run the 5-minute smoke test from your Master:
   ```bash
   pc status
   pc tls status --probe
   pc run --node usb1 "uname -a && nproc"
   pc doctor
   ```
3. Watch one natural **55% -> 60%** `vr-25/acc` battery cycle in `pc status --watch` (or the Web Dashboard at `http://<master-ip>:8080`) and confirm charging automatically pauses at 60%.
4. Only **after** `pc usb-hub verify-reboot usb1` passes all 5 layers should you optionally lock down ADB (`pc usb-hub disable-adb usb1`) or apply `USBGuard` (always test first with `sudo pc usb-hub usbguard generate --apply --test-seconds 60`).

### 5.3 Power-Outage Auto-Boot (Offline Charging Caveat)
If a prolonged blackout drains a phone battery all the way to **0%**, restoring wall power normally boots Android into the **offline battery charging screen** instead of Android:
- Some Qualcomm/Pixel bootloaders support `fastboot oem off-mode-charge 0` (making the phone boot automatically whenever USB power returns).
- Many MediaTek/Xiaomi bootloaders **reject** that command with `FAILED (remote: 'Unknown OEM command')` and boot `kpoc_charger` instead.
- **Best practice for true zero-touch blackout recovery:** Put your Master SBC + powered USB 3.0 hub on a small mini-UPS (or DC battery UPS) so phones stay alive through short outages, and keep PhoneCluster's thermal/battery guards active.

---

## Section 6 — Beginner Troubleshooting Table

| Symptom / Error | Root Cause | 1-Line Fix |
| :--- | :--- | :--- |
| `adb devices` shows `unauthorized` | Phone screen hasn't accepted Master's RSA debugging key | Unlock phone screen, tap **Always allow from this computer**, then re-run `pc onboard --repair <node>` |
| `adb devices` shows `no permissions` (Linux/Fedora) | Missing Android udev vendor rules for your user | Add `/etc/udev/rules.d/51-android.rules` for `18d1`/`2717`/`0e8d`, run `sudo udevadm control --reload-rules && adb kill-server && adb start-server` |
| `Cannot talk to rtnetlink: Permission denied` | Attempted Layer-3 `rndis0` IP setup on an unrooted phone | Use zero-root ADB mode (`pc onboard usb` auto-branches unrooted phones to ADB Peer Mesh) or Wi-Fi (`pc pair` / `pc join`) |
| `/system/bin/sh: -c: requires an argument` | Multi-line command passed inside quoted `adb shell su -c '...'` | Use `pc onboard` / `phonecluster.android_helpers.adb_run_root()` which streams scripts via stdin to `su -c sh` |
| Worker stuck in `PAUSED (telemetry unavailable)` on Termux | Android Python lacks `os.getloadavg()` (raises `AttributeError`) | Sync latest code (`pc sync`) — `read_load_average()` now catches `(OSError, AttributeError)` and reads `/proc/loadavg` |
| `BAT N/A` on Android 13+ | Missing `Termux:API` app/package or F-Droid vs. GitHub signature mismatch | Reinstall matching-signature `Termux` + `Termux:API` + `Termux:Boot` from the same source (`pc onboard --repair <node>`) |
| `acc -t` prints `Terminated` or phone charges past 60% on MediaTek | `vr-25/acc` `v2023.10.16` kills ADB shell on `-t` and misreads negative MediaTek charging current | Run `pc onboard --repair <node>` to set `batt_status_workaround=false`, `discharge_polarity=+`, `mcv=3900`, `mcc=500`, and probe sysfs switch safely |
| `pcusb1` stays `UNKNOWN` with no `10.77.1.1/30` after reboot | Debian interface rename (`usb0 -> pcusb1`) fires udev `ACTION=="move"`, missed by `ACTION=="add"` alone | Re-apply `sudo pc usb-hub pin-udev --apply` (now emits both `add` + `move` + `systemctl daemon-reload` + `udevadm trigger`) |
| `HTTP 403` during Dual-Plane USB <-> Wi-Fi failover | Worker's `allowed_master_ips` only had Master's USB IP (missing Master's LAN IP) | Run `pc onboard --repair <node>` or add both Master USB IP (`10.77.x.1`) and Master LAN IP to `network.allowed_master_ips` + `pc push-config` |
| `node0 PAUSED (overheated 46.0C >= 40.0C)` on Pi 5 Master | Battery-less SBC Master inherited the 40 °C Li-Po phone thermal gate | Set SBC override: `pc thermal set --node node0 --block 65 --resume 60 --pause-running 70` (auto-applied on new `init-config` / `pc onboard`) |
