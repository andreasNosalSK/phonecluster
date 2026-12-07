# Android Pre-Flight Checklist (1-Page Scannable Card)

Complete these checks on each Android phone **before** running `pc onboard` from your Master. Every item maps 1-to-1 to `pc onboard` Stage 2.

---

## 1. Cable, USB & Boot Security
- [ ] **Data-capable USB cable** plugged into Master (or externally powered USB 3.0 hub)
- [ ] **Developer Options -> USB Debugging:** **ON**
- [ ] **RSA Trust Prompt:** Unlocked screen and tapped **"Always allow from this computer"**
- [ ] **Settings -> Security -> Screen lock:** **None** *(mandatory under Android FBE so `Termux:Boot` auto-starts unattended after reboot/blackout)*
- [ ] **Developer Options -> Default USB configuration:** **USB tethering** *(mandatory for rooted Layer-3 `/30` RNDIS reboot recovery)*

## 2. ROM-Specific Background & USB Survival
- [ ] **LineageOS / Custom ROMs:** *Settings -> System -> Trust -> Restrict USB -> **Allow***
- [ ] **Android 13+:** Allow **Notifications** for **Termux** *(protects `termux-wake-lock` foreground service)*
- [ ] **All Android:** Disable **"Pause app activity if unused"** / **"Remove permissions if unused"** and set Battery Optimization to **Unrestricted** for **Termux**, **Termux:API**, and **Termux:Boot**
- [ ] **Xiaomi / MIUI Only:** Enable **Background Autostart** for **Termux** & **Termux:Boot**, set Battery Saver to **No restrictions**, and enable **USB Debugging (Security settings)**

## 3. Rooted Phones Only (Paths B & C)
- [ ] **Magisk** opened at least once (completed *"Requires Additional Setup"* reboot if prompted)
- [ ] Ready to tap **Grant** once on the Magisk superuser popup when `pc onboard` checks root
- [ ] **`vr-25/acc` Magisk module** flashed and rebooted *(for 24/7 55–60% kernel charge limiting)*

## 4. Network & First-Launch Setup
- [ ] **Temporary Wi-Fi:** **ON** during initial `pc onboard` package download *(Stage 7 prompts to flip **Airplane Mode ON** for USB-only mode)*
- [ ] **Matching Termux Suite** installed by `pc onboard` (NEVER Google Play; NEVER mix F-Droid + GitHub signatures)
- [ ] Opened **Termux**, **Termux:Boot**, and **Termux:API** once on-screen when Stage 3 prompts
- [ ] **Physical Airflow:** Phone positioned vertically with airflow gap (no flat stacking)

## 5. Run From Master & Verify Before Locking Down
```bash
pc onboard usb --dry-run          # 1. Preview
pc onboard usb --verify-reboot    # 2. Onboard + 5-layer reboot test
pc status && pc doctor            # 3. Confirm READY + zero warnings
```
- [ ] **Lockout Rule:** Enroll ALL phones and pass `pc usb-hub verify-reboot <node>` **before** running `pc usb-hub disable-adb <node>` or applying `USBGuard` (always test USBGuard with `--test-seconds 60`).
