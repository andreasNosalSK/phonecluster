# Android Pre-Flight Checklist (1-Page Scannable Card)

> **New here?** Start with **[Set Up a Phone](PHONES.md)**: one page with every phone type, step by step. This page is the detailed reference.

Complete these checks on each Android phone **before** running `pc onboard` from your Master ([compare all 3 Android setup paths](INSTALL_PATHS.md)). Every item maps 1-to-1 to `pc onboard` Stage 2.

> **Path 3 (`--mode tier2-debian`) requires ZERO Termux apps** — only **Magisk root + USB Debugging + USB Tethering**. **Paths 1 & 2** (`--mode unrooted-termux` / `--mode rooted-termux`) use locally cached matching GitHub/F-Droid Termux APKs.

---

## 1. Cable, USB & Boot Security (All Paths)
- [ ] **Data-capable USB cable** plugged into Master (or externally powered USB 3.0 hub)
- [ ] **Developer Options -> USB Debugging:** **ON**
- [ ] **RSA Trust Prompt:** Unlocked screen and tapped **"Always allow from this computer"**
- [ ] **Settings -> Security -> Screen lock:** **None** *(mandatory under Android FBE so `Termux:Boot` on Paths 1–2 auto-starts unattended after reboot/blackout; also recommended on Path 3)*
- [ ] **Developer Options -> Default USB configuration:** **USB tethering** *(mandatory for rooted Layer-3 `/30` RNDIS reboot recovery on Paths 2 & 3)*

## 2. ROM-Specific Background & USB Survival
- [ ] **LineageOS / Custom ROMs (All Paths):** *Settings -> System -> Trust -> Restrict USB -> **Allow***
- [ ] **Android 13+ (Paths 1 & 2 only):** Allow **Notifications** for **Termux** *(protects `termux-wake-lock` foreground service — skip on Path 3)*
- [ ] **All Android (Paths 1 & 2 only):** Disable **"Pause app activity if unused"** / **"Remove permissions if unused"** and set Battery Optimization to **Unrestricted** for **Termux**, **Termux:API**, and **Termux:Boot** *(skip on Path 3)*
- [ ] **Xiaomi / MIUI Only:** Enable **USB Debugging (Security settings)**; on Paths 1 & 2 also enable **Background Autostart** for **Termux** & **Termux:Boot** and set Battery Saver to **No restrictions**

## 3. Rooted Phones Only (Paths 2 & 3)
- [ ] **Magisk** opened at least once (completed *"Requires Additional Setup"* reboot if prompted)
- [ ] Ready to tap **Grant** once on the Magisk superuser popup when `pc onboard` checks root
- [ ] **`vr-25/acc` Magisk module** flashed and rebooted *(for 24/7 45–60% kernel charge limiting)*

## 4. Network & First-Launch Setup
- [ ] **Temporary Wi-Fi:** **ON** during initial Paths 1 & 2 Termux package download *(Stage 7 prompts to flip **Airplane Mode ON** for USB-only mode)*. On **Path 3 (`--mode tier2-debian --airgap-apt`)**, Master caches the ARM64 Debian 13 rootfs and serves `apt` over the air-gapped USB proxy (`10.77.<idx>.1:8888`) — **zero phone Wi-Fi required**!
- [ ] **Paths 1 & 2 Only — Matching Termux Suite:** Installed automatically by `pc onboard` from cached GitHub/F-Droid APKs (NEVER Google Play; NEVER mix F-Droid + GitHub signatures), and open **Termux**, **Termux:Boot**, and **Termux:API** once on-screen when Stage 3 prompts *(skip entirely on Path 3 — zero Termux apps installed)*
- [ ] **Physical Airflow (All Paths):** Phone positioned vertically with airflow gap (no flat stacking)

## 5. Run From Master & Verify Before Locking Down
```bash
pc onboard usb --dry-run                                  # 1. Preview
pc onboard usb --mode unrooted-termux                     # 2a. Path 1 (Unrooted Termux)
pc onboard usb --mode rooted-termux --verify-reboot       # 2b. Path 2 (Rooted + Termux)
pc onboard usb --mode tier2-debian --verify-reboot        # 2c. Path 3 (Direct Tier 2 Debian 13, no Termux)
pc status && pc doctor                                    # 3. Confirm READY + zero warnings
```
- [ ] **Lockout Rule:** Enroll ALL phones and pass `pc usb-hub verify-reboot <node>` **before** running `pc usb-hub disable-adb <node>` or applying `USBGuard` (always test USBGuard with `--test-seconds 60`).
