# Android 3-Path Install & Air-Gapped APT Guide

> **New here?** Start with **[Set Up a Phone](PHONES.md)**: one page with every phone type, step by step. This page is the detailed reference.

Choose one of three Master-driven Android onboarding paths over USB ADB, plus optional air-gapped USB `apt` proxying and persistent Master `systemd` setup. Complete the [1-Page Android Pre-Flight Checklist](ANDROID_PREFLIGHT.md) before plugging in your phone.

---

## Decision Matrix: All 3 Android Setup Paths

| Feature | Path 1: **Unrooted Termux** *(Fastest)* | Path 2: **Rooted + Termux** | Path 3: **Direct Tier 2 Debian 13** *(No Termux)* |
| :--- | :--- | :--- | :--- |
| **Setup Time & Effort** | **~5 min** (zero unlock risk) | Medium (Magisk root required) | Medium (Magisk root required) |
| **Root / Bootloader Unlock?** | **No** | Yes (Magisk) | Yes (Magisk) |
| **Termux Apps Required?** | Yes (SHA-256 cached APKs) | Yes (SHA-256 cached APKs) | **None — zero Termux apps!** |
| **USB Transport** | Zero-Root ADB Peer Mesh | Layer-3 `/30` RNDIS (`10.77.<idx>.2`) | Layer-3 `/30` RNDIS (`10.77.<idx>.2`) |
| **Worker SSH Port** | `8022` (Termux `sshd`) | `8022` (Termux `sshd`) | **`22` (Debian OpenSSH)** |
| **24/7 Battery Protection** | Smart plug / `pc charge-loop` (45–60%) | Kernel `vr-25/acc` (45–60%, MediaTek-safe) | Kernel `vr-25/acc` (45–60%, MediaTek-safe) |
| **Runtime & Packages** | **Tier 1** (`termux`, `pkg`) | **Tier 1+Root** (`termux`, upgradeable later) | **Tier 2** (`debian-13`, real `apt`/glibc) |
| **Offline / Air-Gap Packages** | Temp Wi-Fi (or Network Guard) | Temp Wi-Fi (or Network Guard) | **Built-in USB APT proxy** (`10.77.<idx>.1:8888`) |
| **Primary Command** | `pc onboard usb --mode unrooted-termux` | `pc onboard usb --mode rooted-termux --verify-reboot` | `pc onboard usb --mode tier2-debian --verify-reboot` |

> **Preview before touching any phone:** add `--dry-run` to any `pc onboard` command (`pc onboard usb --mode tier2-debian --dry-run`).
>
> **Multiple ADB phones plugged into a hub:** `pc onboard usb` automatically skips phones whose `usb_serial` is already registered in `cluster.json`. If 1 new phone is attached alongside existing cluster nodes, it is auto-selected; if 2+ new phones are attached, an interactive menu lets you choose (or pass `--serial <SERIAL>` for one phone, or `--all` to onboard every new phone sequentially).

---

## Path 1 — Unrooted Termux (Fastest, 5 Min, Zero Bootloader Unlock)

Best for your first test, locked bootloaders, or daily-driver spares where you want **zero flashing risk**.

### Option A: One Command From Master Over USB ADB (Recommended)
```bash
pc onboard usb --mode unrooted-termux
```
What this automates:
- Installs SHA-256-verified matching Termux APKs (cached locally in `~/.cache/phonecluster/apks/` for phones #2+).
- Configures key-only SSH (`:8022`), Zero-Root ADB Peer Mesh tunnels, and pinned worker TLS.
- Enrolls the phone as a **Tier 1** compute worker (`python3`, `distcc`, `llama.cpp` RPC).

### Option B: Standalone Wi-Fi Install (No PC / Termux Only)
Install **Termux**, **Termux:Boot**, and **Termux:API** from the same source (F-Droid or GitHub Releases — never Google Play), then run in Termux:
```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash
```
Pair additional Wi-Fi phones with `pc pair` on Master and `pc join` on each Worker.

### 24/7 Battery Safety (Unrooted)
Because unrooted Android cannot cap charging in the kernel, configure `pc charge-loop` or `safety.battery_webhook_url` to cycle a smart plug or Home Assistant automation between **45% and 60%**.

---

## Path 2 — Rooted Android + Termux (Layer-3 `/30` USB + `vr-25/acc`)

Best for rooted stock ROM or LineageOS phones when you want wired Layer-3 `/30` USB networking and kernel battery caps immediately, with the option to upgrade to Debian 13 later.

```bash
pc onboard usb --mode rooted-termux --verify-reboot
```

What this automates:
- Installs cached Termux APKs, key-only SSH (`:8022`), and `~/.termux/boot/01-phonecluster.sh`.
- Assigns a dedicated `/30` USB RNDIS link (`10.77.<idx>.1` ↔ `10.77.<idx>.2`), pins the Master interface via `75-phonecluster-usb.rules`, and deploys Magisk `/data/adb/service.d/99-phonecluster-usb.sh`.
- Auto-configures MediaTek-safe [`vr-25/acc`](https://github.com/vr-25/acc) battery protection (`capacity=(5 50 55 60 false false)`, `mcv=3900`, `mcc=500`, sysfs switch probe, and inverted-polarity detection).
- Pins worker TLS and runs the 5-layer hands-free reboot verification (`--verify-reboot`).

> **Note:** A rooted Termux phone remains **Tier 1 (`termux`)** until a Debian 13 chroot is installed. Upgrade anytime without wiping certs using [Path 3B](#3b-migrate-an-existing-termux-node-to-debian-13) below.

---

## Path 3 — True Tier 2 Debian 13 (No Termux! Real `apt`/`glibc` + `sshd` `:22`)

Best for 24/7 homelab services (Mosquitto MQTT, AdGuard Home, Home Assistant Core, Tailscale, prebuilt glibc Python wheels, standard Debian `apt`) running in **Airplane Mode** with **zero Termux apps** installed.

### 3A. Direct Fresh Install (Zero Termux)
Plug in a Magisk-rooted Android phone with **USB Debugging** and **Default USB configuration → USB tethering** enabled, then run from Master:

```bash
# Direct Tier 2 Debian 13 onboarding (both forms are equivalent):
pc onboard usb --mode tier2-debian --verify-reboot
# or:
pc onboard usb --tier 2 --verify-reboot

# Direct Tier 2 Debian 13 + automatic Air-Gapped USB APT Proxy setup:
pc onboard usb --mode tier2-debian --airgap-apt --verify-reboot
```

What the Tier 2 Debian 13 engine (`phonecluster/tier2_debian.py`) automates:
1. **Master-Side ARM64 Rootfs Build & Cache:** Builds and caches an ARM64 Debian 13 (`trixie`) rootfs at `~/.cache/phonecluster/debian13-arm64-rootfs.tar.gz` on the Master so additional phones install rapidly without re-downloading.
2. **Chroot Mount Hardening (`/data/local/debian`):** Bind-mounts `/data/local/debian` with `exec,dev,suid` (overcoming Android `/data` `nosuid`/`nodev` restrictions) before mounting `proc`, `sys`, `dev`, `dev/pts`, and `dev/shm`.
3. **Linux 4.14 Kernel Compatibility Fixes:**
   - Adds Android's `CONFIG_ANDROID_PARANOID_NETWORK` group `aid_inet` (`GID 3003`, plus `aid_net_raw` `GID 3004`) to `/etc/group`.
   - Writes `APT::Sandbox::User "root";` to `/etc/apt/apt.conf.d/` so `apt` sockets work under Android kernels.
   - Configures OpenSSH with `UsePAM no` and key-only auth on **port `22`**.
4. **Unified UID-0-Aware Magisk Boot Script:** Deploys `/data/adb/service.d/99-phonecluster-usb.sh` to bring up Layer-3 `/30` USB RNDIS, mount `/data/local/debian`, and launch/monitor Debian `sshd` (`:22`) and the PhoneCluster worker using **UID-0-only process detection** (so Android/Termux `UID 10xxx` processes can never mask chroot services).
5. **Battery Guard, Pinned TLS & Air-Gapped APT:** Configures MediaTek-safe `vr-25/acc` (`45–60%`), pins worker TLS, wires up the Master air-gapped USB APT proxy (`--airgap-apt`, `debian_apt` preset, `10.77.<idx>.1:8888`), and verifies survival across a real reboot (`--verify-reboot`).

### 3B. Migrate an Existing Termux Node to Debian 13
Already onboarded a rooted phone on Path 2? Migrate it cleanly in one command:

```bash
pc onboard --upgrade-tier2 usb1 --uninstall-termux --verify-reboot
```

What migration preserves and verifies:
- **Zero Identity Loss:** Preserves the node's `node_id`, `/30` USB IP, auth token, and pinned TLS certificates.
- **Clean Port `8765` Handoff:** Stops the Termux worker cleanly, starts the Debian 13 chroot worker on port `8765`, and switches SSH to Debian OpenSSH on port `22`.
- **Live Verification Before Cleanup:** Confirms passwordless Debian 13 SSH (`/etc/os-release`), UID-0-only `sshd`/worker PIDs, and (in Stage 7) pinned-TLS worker telemetry before keeping `tier: 2` and (when `--uninstall-termux` is passed) uninstalling the Termux APKs. Omit `--uninstall-termux` if you prefer to keep Termux installed.

---

## Air-Gapped USB APT Proxy (Network Guard `:8888`)

In USB-only **Airplane Mode**, worker phones have zero Wi-Fi, Bluetooth, cellular, or direct WAN access. To let Debian 13 workers run `apt update` / `apt install` securely without breaking air-gap isolation, enable Master's built-in **Network Guard** allowlist proxy:

```bash
# 1. Enable Network Guard in default-deny allowlist mode
pc gateway --enable --mode allowlist

# 2. Apply the Debian APT allowlist preset (Debian mirrors & security repos)
pc gateway preset debian_apt

# 3. Inspect per-node derived proxy credentials & USB proxy URL
pc gateway creds usb1
```

How it works in practice:
- **Per-Phone USB Proxy Endpoint:** Each Layer-3 `/30` worker reaches Master's proxy at **`10.77.<idx>.1:8888`** (e.g. `usb1` on `10.77.1.2` connects to `10.77.1.1:8888`) using its unique per-node derived proxy password.
- **Automated Wiring:** Passing `--airgap-apt` during Path 3 onboarding enables the `debian_apt` allowlist preset and writes the phone's `/etc/apt/apt.conf.d/` proxy config automatically.
- **Live Dashboard Auto-Reload:** When `pc dashboard` (or `phonecluster-master.service`) is running, its `ConfigAutoReloader` detects CLI changes to `config/cluster.json` automatically and starts or reloads the `:8888` Network Guard proxy live — **no manual Dashboard restart required**.
- **Clock Sync Reminder:** On isolated USB hubs, run `sudo pc usb-hub isolate --apply --allow-ntp` so air-gapped phones never drift >30s and invalidate APT or pinned-TLS certificate timestamps.

---

## Master Dashboard `systemd` Service (24/7 Persistence)

Keep the Master Web Control Center (`:8080`), ADB/USB watchdog, and Network Guard (`:8888`) running unattended across Master reboots using either option:

### Option 1: Lightweight CLI Service Installer (Any `systemd` Linux / Pi Master)
```bash
# Preview the generated systemd unit without changing system files:
pc dashboard install-service

# Install, enable, and start the persistent Master Dashboard service:
pc dashboard install-service --apply
```

This covers the dashboard. To let the Master run jobs and apps itself, start its own worker once, without sudo. On a
`systemd` Master it becomes a service too and starts again after a reboot (`pc doctor` shows whether it will):
```bash
pc sync --node node0
```

### Option 2: Full Raspberry Pi / Debian Master Setup Script
Installs both `phonecluster-worker.service` and `phonecluster-master.service`, configures `/usr/local/bin/pc`, and optionally adds Network Guard, native AdGuard Home, and a LAN-only `nftables` firewall:
```bash
sudo bash scripts/setup_pi_master.sh
# Optional full hardened Pi stack:
sudo bash scripts/setup_pi_master.sh --enable-gateway --with-adguard --with-firewall
```

---

## Common Follow-Up Commands & Related Guides

```bash
pc onboard dual --wifi-host <phone-ip> --verify-reboot  # Dual-Plane (USB control + 5 GHz Wi-Fi data)
pc onboard --repair usb1                                # Resume or repair an interrupted setup
pc status && pc doctor                                  # Confirm READY, OS: debian-13 & zero warnings
pc tls status --probe                                   # Verify strict pinned TLS across all workers
pc node remove usb1 --purge-udev                        # Cleanly retire a phone & clean udev rules
```

- [1-Page Android Pre-Flight Checklist](ANDROID_PREFLIGHT.md) — quick check before plugging in each phone
- [Android Beginner Guide](ANDROID_BEGINNER_GUIDE.md) — bootloader unlocking, LineageOS flashing & `vr-25/acc`
- [Tested Hardware Playbook](DEVICES.md) — verified Raspberry Pi 5 + Redmi Note 10 5G (`camellia`) Tier 2 notes
- [Debian 13 & Docker Deep Dive](DEBIAN13_AND_DOCKER.md) — manual chroot details & Tier 3 Docker
- [USB 3.0 Hub Routing Guide](USB_HUB_ROUTING.md) — powered hubs, `/30` subnets & USBGuard lockdown
- [Uninstall PhoneCluster](UNINSTALL.md) — remove one phone, or everything
- [Security Architecture](SECURITY.md) — pinned TLS, Network Guard SSRF protection & threat model
