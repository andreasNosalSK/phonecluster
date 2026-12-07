# PhoneCluster

**Turn spare Android 7+, Ubuntu Touch, or postmarketOS phones into one thermally safe Linux & Docker compute cluster — with a Web Control Center, mobile PWA, pinned TLS, and zero pip dependencies.**

[![CI](https://github.com/andreasNosalSK/phonecluster/actions/workflows/ci.yml/badge.svg)](https://github.com/andreasNosalSK/phonecluster/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

---

## Quick Install (One Command via ADB)

Enable **USB Debugging** on your Android phone ([1-page checklist](docs/ANDROID_PREFLIGHT.md)), plug it in over USB, and run **one command** on your host:

### Raspberry Pi (Debian / Pi OS)
```bash
sudo apt update && sudo apt install -y adb git python3 && curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --master --non-interactive && ~/.local/bin/pc onboard usb --verify-reboot
```

### Linux PC
```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --master --non-interactive && ~/.local/bin/pc onboard usb --verify-reboot
```
<sub>Need `adb` first? `sudo apt install -y adb` (Debian/Ubuntu) · `sudo dnf install -y android-tools` (Fedora) · `sudo pacman -S android-tools` (Arch).</sub>

### Windows (PowerShell)
```powershell
git clone https://github.com/andreasNosalSK/phonecluster.git "$HOME\phonecluster"; py -3 "$HOME\phonecluster\phonecluster_cli.py" onboard usb
```
<sub>Need tools first? Run `winget install Google.PlatformTools; winget install Git.Git; winget install Python.Python.3.12` and reopen PowerShell (or run the Linux command inside **Git Bash**).</sub>

> **What this does automatically:** installs PhoneCluster, detects your connected phone over ADB, installs SHA-256-verified Termux APKs (cached locally for phones #2+), sets up key-only SSH, configures USB transport (Zero-Root ADB Peer Mesh on unrooted phones, or Layer-3 `/30` RNDIS + Magisk persistence + safe `vr-25/acc` battery cap on rooted phones), pins worker TLS certificates, and verifies reboot survival.
>
> - **Preview first (no changes):** add `--dry-run` (`pc onboard usb --dry-run`).
> - **Dual-Plane (USB control + Wi-Fi data):** `pc onboard dual --wifi-host <phone-ip> --verify-reboot`.
> - **No PC / Termux only (Wi-Fi):** run `curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash` directly in Termux (F-Droid/GitHub build — never Google Play), then add phones with `pc pair` and `pc join`.
> - **Optional 24/7 Pi systemd + AdGuard Home:** `sudo bash ~/phonecluster/scripts/setup_pi_master.sh`.

---

## Everyday Commands

```bash
pc                                    # Interactive menu
pc dashboard                          # Web Control Center + Mobile PWA (:8080, add --require-auth on shared Wi-Fi)
pc top                                # Shared multi-device btop terminal UI
pc status --watch                     # Live cluster status table
pc onboard usb --verify-reboot        # Add another phone over USB ADB
pc onboard --repair usb1              # Re-run/fix setup for an existing node
pc pair                               # (Master) Open 2-min encrypted Wi-Fi pairing window (6-digit PIN)
pc join                               # (Worker) Auto-find Master on Wi-Fi & join securely
pc run "uname -a && nproc"            # Auto-route a command to the best cool phone (add --target all to broadcast)
pc logs --all --follow                # Unified live cluster log stream
pc power                              # Live cluster wattage & estimated monthly cost
pc doctor                             # Check SSH, TLS, temps, clock skew & battery safety
pc update --sync                      # Update to the latest verified release & push to workers
pc node remove usb1 --purge-udev      # Cleanly retire a phone
```

---

## Highlights

- **Web Dashboard, Mobile PWA & Terminal `btop`:** Live per-core CPU heat bars, cluster sparklines, multi-node browser terminal, Midnight / Daylight / High-Contrast themes, and 100% offline LAN PWA — zero cloud required.
- **Secure by Default:** Silent on UDP unless pairing; 2048-bit DH + 6-digit PIN pairing; unique per-node tokens; pinned TLS + HMAC-signed Master ↔ worker API; friendly HTTPS hostname proxy (`:9443`) + forward-auth SSO; encrypted `secret://` vault; optional Master Network Guard (`Tab 5`).
- **Hardware-Safe 24/7 Operation:** Thermal gate (`40 °C` phones / `65 °C` battery-less SBCs), built-in UPS blackout shedding (`pc ups`), and 45–60% battery hysteresis (`vr-25/acc`, `pc charge-loop`, or smart-plug webhook).
- **Zero Pip Dependencies:** Pure Python 3.9+ standard library across Master, Worker, CLI, Dashboard, Ingress, and Onboarding.
- **Mixed Tiers & 101 Built-In ARM64 Apps:** Mix unrooted Termux, rooted Debian 13 chroot, Android 16 AVF, Ubuntu Touch, postmarketOS, and `arm64`/`amd64` Linux nodes in one cluster with automatic tier routing and `.cluster` service discovery.

---

## OS Tiers at a Glance

| Tier | Root Needed? | Best For |
| :--- | :---: | :--- |
| **Tier 1: Termux** *(default)* | No | Parallel Python/Bash, `distcc`, `llama.cpp` RPC, Web Dashboard |
| **Tier 2: Debian 13 chroot / Android 16 AVF** | Yes (chroot) / No (AVF) | Full `apt`/glibc services (MQTT, AdGuard Home, Home Assistant Core, Tailscale), kernel `vr-25/acc` |
| **Tier 3: Ubuntu Touch / postmarketOS / Linux Docker** | No (UT/Linux) | Snap Docker / Docker Engine containers, Docker Swarm, 101 catalog apps |

Upgrade any rooted Android worker from Tier 1 to Tier 2 anytime with `pc onboard --upgrade-tier2 <node_id>`.

---

## 24/7 Battery Safety

Never leave aging smartphone Li-Po batteries pinned at **100% charge 24/7** (accelerates swelling):
- **Unrooted (Tier 1):** Configure `pc charge-loop` or `safety.battery_webhook_url` to toggle a smart plug / Home Assistant automation between **45% and 60%**.
- **Rooted (Tier 2/3):** `pc onboard` configures [`vr-25/acc`](https://github.com/vr-25/acc) automatically (`pc=60 rc=55 mcv=3900 mcc=500`).
- **Cooling:** Stand phones **vertically with airflow gaps** — never stack flat.

---

## Documentation

| Topic | Guide |
| :--- | :--- |
| **New to Android clustering?** | [Android Beginner Guide](docs/ANDROID_BEGINNER_GUIDE.md) · [1-Page Pre-Flight Checklist](docs/ANDROID_PREFLIGHT.md) |
| **Hardware recipes (Pi 5, Orange Pi, Redmi)** | [Tested Hardware Playbook](docs/DEVICES.md) |
| **Manual setup, Wi-Fi pairing & verified updates** | [Complete Setup Guide](docs/SETUP_GUIDE.md) |
| **Zero-Wi-Fi USB 3.0 Hub & `/30` routing** | [USB 3.0 Hub Routing Guide](docs/USB_HUB_ROUTING.md) |
| **Tier 2 Debian 13 & Tier 3 Docker** | [Debian 13 & Docker Guide](docs/DEBIAN13_AND_DOCKER.md) · [Ubuntu Touch Docker Guide](docs/UBUNTU_TOUCH_DOCKER.md) |
| **Threat model, pairing crypto & pinned TLS** | [Security Architecture](docs/SECURITY.md) |
| **Parallel jobs, `distcc`, `llama.cpp` & API** | [Workloads Cookbook](docs/WORKLOADS.md) · [REST & Discovery API](docs/API.md) |
| **Contributing & release history** | [Contributing Guide](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) |

---

## Development & Tests

```bash
python3 -W error -m unittest discover -s tests -q
sh tests/check_shell_syntax.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for opt-in container tests, release pinning (`PHONECLUSTER_REF`), and signed release tagging.

## License

[MIT](LICENSE)
