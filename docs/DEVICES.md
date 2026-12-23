# Tested Hardware Playbook (`docs/DEVICES.md`)

> **New here?** Start with **[Set Up a Phone](PHONES.md)**: one page with every phone type, step by step. This page is the detailed reference.

Field-tested device profiles, quirks, power/thermal policies, and recovery tips verified on live hardware.

---

## Master Controllers (SBCs & Linux Hosts)

### Raspberry Pi 5 (4 GB / 8 GB) — Recommended Master
- **OS:** Raspberry Pi OS Lite / Debian 12–13 ARM64.
- **Thermal Policy (Battery-Less SBC):** Pi 5 normally idles around 45–50 °C even with the Active Cooler. PhoneCluster detects `has_battery: false` automatically and configures the Master SBC thermal override (`block_temp_c: 65.0`, `resume_temp_c: 60.0`, `pause_running_at_c: 70.0`) while keeping all phone workers strictly at `40.0 / 37.0 / 45.0 °C`. Li-Po battery-swelling alerts are automatically suppressed for `node0`.
- **Pre-Existing External Host Docker Containers (`info` vs `warn` in `pc doctor`):** Verified on a Pi 5 already running Home Assistant (`homeassistant`, `esphome`, `wyoming-piper`, `faster-whisper`, `music-assistant-server`) — PhoneCluster tags its own containers with `phonecluster.managed=true` / `pc-app-*` and classifies pre-existing external host containers as **`info`** instead of **`warn`** in `pc doctor` so your existing homelab stays quiet and clean.
- **24/7 Master Service & Tier 2 Debian 13 Rootfs Host:** Install persistent Master supervision via `pc dashboard install-service --apply` (or `sudo bash scripts/setup_pi_master.sh`). During Path 3 onboarding ([`INSTALL_PATHS.md`](INSTALL_PATHS.md)), the Pi 5 builds and caches the ARM64 Debian 13 (`trixie`) rootfs at `~/.cache/phonecluster/debian13-arm64-rootfs.tar.gz` and serves the air-gapped USB APT proxy (`10.77.<idx>.1:8888`, `debian_apt` preset) with live Dashboard `ConfigAutoReloader` sync.
- **Running apps on the Pi itself:** `pc apps deploy pi5-smart-home-stack` (or `pi5-home-server-stack`, `pi5-media-server-stack`, `pi5-nas-stack`, ...) puts a complete set on one Pi, with memory limits that fit its size. `pc apps list` shows all `pi5-` templates; `pc apps info <template>` shows the limits and links before you deploy. `pc doctor` points out what a Pi gets wrong by default:
  - **Memory limits:** Raspberry Pi OS ignores them. Add `cgroup_enable=memory cgroup_memory=1` to the end of the single line in `/boot/firmware/cmdline.txt` and reboot.
  - **Power:** use the official 27 W supply. A weak one slows the Pi down and can damage data on USB disks.
  - **Storage:** start from an SSD (USB 3 or NVMe) if you run databases, cameras or Nextcloud. They wear out SD cards.
  - **Memory pages:** the Pi 5 uses 16 KB pages. If an app stops with `Unsupported system page size`, add `kernel=kernel8.img` to `/boot/firmware/config.txt` and reboot.
  - **Zigbee or Z-Wave stick:** share it once with `pc serial-bridge add`; the Zigbee templates look for it on port 6638 of the Master.
- **USB 3.0 Hub Hardening:**
  - Use an externally powered USB 3.0 hub (**12V/3A–5A PSU**, non-backfeeding).
  - Run `sudo pc usb-hub pin-udev --apply` (`75-phonecluster-usb.rules` emits both `ACTION=="add"` and `ACTION=="move"` plus `systemctl daemon-reload` + `udevadm trigger` so `pcusb*` links recover reliably across phone reboots and cable replugs).
  - Always enable NTP on USB isolation (`sudo pc usb-hub isolate --apply --allow-ntp`) so air-gapped USB phones never drift >30s and break pinned TLS or ±300s HMAC anti-replay windows.
- **Bonus:** Pi 5's xHCI USB controller avoids AMD Ryzen Fastboot issues — install `sudo apt install -y android-tools-fastboot` to flash phones reliably straight from the Pi.

### Orange Pi Zero 3 (1 GB RAM, Allwinner H618) — Ultra-Budget Master
- **OS:** Armbian Minimal **Debian 13 (Trixie)** ARM64.
- **Cooling:** Passive aluminum heatsink with unobstructed vented airflow (avoid sealed plastic cases).
- **Networking:** Use **Gigabit Ethernet (`eth0`)** strictly — skip the onboard UWE5622 Wi-Fi chip for 24/7 Master reliability.
- **Storage & Wear Guard:** Use a **High-Endurance microSD** card with Armbian **ZRAM** + **`armbian-ramlog`** enabled to protect flash endurance alongside PhoneCluster's tmpfs telemetry design.
- **Power & USB Hub:** Dedicated **5V/3A PSU** for the Orange Pi + an externally powered, **non-backfeeding** USB hub for worker phones. Note the single host USB 2.0 bus caps aggregate USB traffic at **~30–40 MB/s** across attached phones (use Dual-Plane mode if you need higher LAN data throughput).

---

## Worker Phones

### Redmi Note 10 5G (`camellia` / `camellian`, MediaTek MT6833 Dimensity 700) — Rooted LineageOS 20.0 Vanilla + Magisk
- **Recommended Role & Tier:** **Tier 2 (`debian-13` native ARM64 chroot, zero Termux)** directly via `pc onboard usb --mode tier2-debian --verify-reboot` (or migrate an existing Path 2 Termux node with `pc onboard --upgrade-tier2 usb1 --uninstall-termux --verify-reboot`). Also supports **Tier 1+Root (`termux` + Magisk)** via `--mode rooted-termux`. Running LineageOS 20.0 Vanilla (no GApps) reclaims **+1–1.5 GB RAM** on 4 GB models and eliminates MIUI's aggressive task killer.
- **USB Transport:** Linux 4.14 kernel enumerates `rndis_host@480M` (`18d1:4ee4` with RNDIS+ADB).
- **Verified Real-Hardware Tier 2 Debian 13 (`trixie`) Notes (Pi 5 Master + `camellia`, Linux 4.14):**
  - **`CONFIG_ANDROID_PARANOID_NETWORK` (`aid_inet` GID 3003 + `APT::Sandbox::User "root"`):** Android's Linux 4.14 kernel blocks network sockets for unprivileged processes outside Android's `aid_inet` group. `phonecluster/tier2_debian.py` automatically adds `aid_inet` (`GID 3003`, plus `aid_net_raw` `GID 3004`) to `/etc/group`, writes `APT::Sandbox::User "root";` to `/etc/apt/apt.conf.d/`, and sets `UsePAM no` for OpenSSH (`sshd` on port `22`) so `apt`, Python, and SSH operate cleanly.
  - **`/data/local/debian` `exec,dev,suid` Bind-Mount:** Android mounts `/data` with restrictive `nosuid`/`nodev` flags. The boot flow bind-mounts `/data/local/debian` onto itself with `exec,dev,suid` before mounting `proc`, `sys`, `dev`, `dev/pts`, and `dev/shm`, ensuring native binaries and pseudo-terminals work reliably across reboots.
  - **UID-0-Only `sshd`/Worker Detection in `99-phonecluster-usb.sh`:** The unified Magisk boot script (`/data/adb/service.d/99-phonecluster-usb.sh`) detects live Debian `sshd` (`:22`) and worker processes strictly by **UID 0**, preventing leftover Android/Termux `UID 10xxx` `sshd` or worker processes during Termux→Debian migration from triggering false "already running" skips.
  - **Air-Gapped `10.77.1.1:8888` `debian_apt` Proxy:** With `camellia` in Airplane Mode on `10.77.1.2/30` (zero Wi-Fi/WAN), Debian `apt update` / `apt install` routes cleanly through the Pi 5 Master's Network Guard proxy at `10.77.1.1:8888` using the `debian_apt` allowlist preset (`pc gateway --enable --mode allowlist`, `pc gateway preset debian_apt`, `pc gateway creds usb1`, or automated via `--airgap-apt`).
- **24/7 `vr-25/acc` Settings (Auto-Configured by `pc onboard`):**
  - Working USB-preserving switch: `battery/input_suspend 0 1`
  - MediaTek inverted current sign fix: `batt_status_workaround=false` and `discharge_polarity=+` (on MT6833, charging reads negative e.g. `-373400` µA and discharging reads positive e.g. `+51700` µA)
  - Battery longevity limits: `capacity=(5 50 55 60 false false)`, `mcv=3900`, `mcc=500`
- **Boot Persistence:** `/data/adb/service.d/99-phonecluster-usb.sh` (using `/system/bin/ip`, `/system/bin/svc`, `pref 5000` policy rule, and strictly scoped `10.77.0.0/16` route) handles full USB + Debian 13 chroot bringup on Path 3 (zero Termux), or pairs with `~/.termux/boot/01-phonecluster.sh` on Path 2 ([`INSTALL_PATHS.md`](INSTALL_PATHS.md)).
- **Unlocking & Flashing Notes:**
  - Supports `mtkclient` BROM unlock — back up all 9 A/B partitions (`nvdata,nvcfg,nvram,persist,protect1,protect2,seccfg,boot_a,boot_b`) first.
  - On AMD Ryzen PCs, use an external USB 2.0 hub (or your Pi Master) for Fastboot flashing.
  - Note: `fastboot oem off-mode-charge 0` is rejected (`Unknown OEM command`) on MT6833; use a mini-UPS on Master + hub for blackout recovery.

### Redmi Note 9 Pro (`miatoll` / `joyeuse`, Snapdragon 720G) — Ubuntu Touch 24.04 (Tier 3 Snap Docker)
- **Recommended Role & Tier:** **Tier 3 (`ubuntu-touch` + Snap Docker)** hosting containerized services (Home Assistant, AdGuard, Vaultwarden, Grafana, etc.).
- **Pre-UBports Downgrade:** Flash **MIUI 12 Android 10** via MiFlash using **`clean all`** — **NEVER** select `clean all and lock`!
- **UBports Installer Exit Code 256 Fix:** If the UBports Installer fails with exit code 256 due to tight super/system partition sizing, run in Fastboot before retrying:
  ```bash
  fastboot resize-logical-partition system 3900000000
  ```
- **Docker Confinement & Stability:**
  - Snap Docker AppArmor strictly confines bind mounts to `$HOME/phonecluster/docker-data/<app>/` (enforced automatically by PhoneCluster's supervisor).
  - Run `scripts/06_ubuntu_touch_node_setup.sh` for `systemd --user` daemon supervision and `repowerd` wake-lock.
- **Dual-Plane Throughput Guidance:** `miatoll`'s USB 2.0 gadget tops out around **~35 MB/s**, while its 5 GHz Wi-Fi reaches **~70 MB/s**. Use **Dual-Plane (`pc onboard dual`)** so USB `/30` carries deterministic control traffic while 5 GHz Wi-Fi carries bulk container/media data.

### Redmi Note 9T (`cannong`, MediaTek MT6853 Dimensity 800U, A-Only)
- **Partition Layout:** **A-only** (not A/B).
- **`mtkclient` Mandatory 9-Partition Backup (A-Only):**
  ```bash
  python3 mtk.py r nvdata,nvcfg,nvram,persist,protect1,protect2,seccfg,boot,recovery \
    nvdata.bin,nvcfg.bin,nvram.bin,persist.bin,protect1.bin,protect2.bin,seccfg.bin,boot.bin,recovery.bin
  ```
- **Unlock & Recovery Flash:**
  - Unlock via `python3 mtk.py da seccfg unlock` (or `python3 mtk.py xflash seccfg unlock` depending on `mtkclient` build).
  - Flash custom recovery directly to the A-only `recovery` partition: `fastboot flash recovery recovery.img`.
- **24/7 Setup:** Same MediaTek `vr-25/acc` inverted-polarity and Magisk `99-phonecluster-usb.sh` workflow handled automatically by `pc onboard usb --verify-reboot`.
