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

> **What this does automatically:** installs PhoneCluster, detects your connected phone over ADB, sets up key-only SSH, configures USB transport (Zero-Root ADB Peer Mesh on unrooted phones, or Layer-3 `/30` RNDIS + Magisk persistence + safe `vr-25/acc` battery cap on rooted phones), pins worker TLS certificates, and verifies reboot survival.
>
> - **Preview first (no changes):** add `--dry-run` (`pc onboard usb --dry-run`).
> - **Multiple phones plugged in:** already-onboarded phones are auto-skipped; with 2+ new phones, `pc onboard usb` prompts you to choose — or pass `--serial <SERIAL>` for one phone / `--all` to onboard every new phone sequentially.
> - **Dual-Plane (USB control + Wi-Fi data):** `pc onboard dual --wifi-host <phone-ip> --verify-reboot`.
> - **No PC / Termux only (Wi-Fi):** run `curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash` directly in Termux (F-Droid/GitHub build — never Google Play), then pair with `pc pair` and `pc join`.
> - **24/7 Master `systemd` service:** `pc dashboard install-service --apply` (or full Pi setup + optional AdGuard Home: `sudo bash ~/phonecluster/scripts/setup_pi_master.sh`).

---

## Add a Phone in 2 Minutes

**1. Master (once).** On a Linux PC, Raspberry Pi or the Master phone:

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --master --non-interactive
```

**2. Each worker phone.** Pick whichever fits; both pin TLS and give the phone its own token.

| You have | On the phone | On the Master |
| :--- | :--- | :--- |
| A USB cable, or Android 11+ **Wireless debugging** | Turn on USB debugging; for Android also install **Termux, Termux:Boot and Termux:API** from F-Droid (or let the Master install them) | `pc adb setup` |
| No cable (Termux, Ubuntu Touch, any Linux) | `curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh \| bash -s -- --join <code>` then type the PIN | `pc pair` (prints the `<code>` and a PIN) |

`pc adb setup` handles every attached phone in turn. For each one it identifies the OS, installs the Master's own PhoneCluster version, pairs it over Wi-Fi with a fresh PIN that it types into the phone itself, starts the worker, and makes it start again on boot (Termux:Boot, `systemd --user`, or a Magisk hook for a rooted Debian chroot). It then checks the worker answers. Running it again is safe: phones that are already working are skipped. Keep each phone's screen unlocked while it runs.

```bash
pc adb list                        # what is plugged in, and which phones are already in the cluster
pc adb pair 192.168.1.50:37123     # Wireless debugging: pair once (asks for the 6-digit code)
pc adb connect 192.168.1.50:41234  # ...then connect
pc adb setup                       # all attached phones   (--serial X for one, --dry-run to preview)
pc doctor                          # every worker, with a fix for anything that is wrong
```

Full walkthrough per platform: [docs/SETUP_GUIDE.md](docs/SETUP_GUIDE.md#0-add-a-phone-in-2-minutes).

---

## 3-Path Android Setup

Pick the exact onboarding path for each phone ([full decision matrix & air-gapped APT guide](docs/INSTALL_PATHS.md)):

| Path | Command | Highlights |
| :--- | :--- | :--- |
| **1. Unrooted Termux** *(5 min)* | `pc onboard usb --mode unrooted-termux` | Zero bootloader unlock, ADB Peer Mesh, Tier 1 compute |
| **2. Rooted + Termux** | `pc onboard usb --mode rooted-termux --verify-reboot` | Layer-3 `/30` USB, Magisk boot persistence, `vr-25/acc` 45–60% cap |
| **3. Direct Tier 2 Debian 13** *(no Termux)* | `pc onboard usb --mode tier2-debian --verify-reboot` | Native `apt`/glibc + `sshd` `:22`, USB APT proxy (`--airgap-apt`); or migrate: `pc onboard --upgrade-tier2 usb1 --uninstall-termux` |

---

## Everyday Commands

```bash
pc                                    # Interactive menu
pc dashboard                          # Web dashboard + mobile PWA on :8080
pc dashboard-login on                 # Require a login for every dashboard page (see "Dashboard Login")
pc dashboard install-service --apply  # Install persistent 24/7 Master Dashboard systemd service
pc gateway preset debian_apt          # Allowlist Debian APT for air-gapped USB workers (:8888)
pc top                                # btop-style live view: per-core CPU, memory, disk, net, temps, processes
pc apps search mqtt                   # Find an app or stack profile (see "Apps & Stacks")
pc status --watch                     # Live cluster status table
pc adb setup                          # Add every phone on USB / Wireless debugging in one go (safe to re-run)
pc onboard usb --verify-reboot        # USB-cable transport (ADB mesh / RNDIS), Tier 2 Debian install, reboot test
pc onboard --repair usb1              # Re-run/fix setup for an existing node
pc pair                               # (Master) Open 2-min encrypted Wi-Fi pairing window (6-digit PIN)
pc join <code>                        # (Worker) Join with the code `pc pair` printed (or plain `pc join` to search Wi-Fi)
pc run "uname -a && nproc"            # Auto-route a command to the best cool phone (add --target all to broadcast)
pc logs --all --follow                # Unified live cluster log stream
pc power                              # Live cluster wattage & estimated monthly cost
pc doctor                             # Check SSH, TLS, temps, clock skew & battery safety
pc update --sync                      # Update to the latest verified release & push to workers
pc update status                      # Signed release or unsigned code? (trust the key: pc update trust-key)
pc selftest                           # End-to-end cluster check: TLS, versions, test app via ingress, jobs, backups
pc backup status                      # Last backup and last verified restore test for every app
pc failover status                    # Which phones are down and what happens to their apps
pc node remove usb1 --purge-udev      # Cleanly retire a phone
```

---

## Dashboard Login

Changes in the web dashboard (deploying, the terminal, settings) always need the dashboard token. Turn on
**dashboard login** to also require it for viewing any page — do this on any network you share:

```bash
pc dashboard-login on       # every dashboard page now needs the token
pc dashboard-login show     # print the token; paste it under "Log in" at the top of the dashboard
pc dashboard-login status   # is login on? how do I log in?
pc dashboard-login rotate   # make a new token (then run `pc sync`; browsers log in again)
pc dashboard-login off      # anyone on your network can view status again (asks first)
```

The dashboard header shows **🔒 Login on** or **⚠ Login off**; click it (or open **Settings → Dashboard login**) for the same
switches. A running dashboard applies the change on its next page load. `pc dashboard --require-auth` keeps login on for
that run whatever `cluster.json` says. With login on, the web UI can also change auto-update, backup, power and HTTPS
hostname settings. Details: [Security Architecture](docs/SECURITY.md#4-dashboard-login-brute-force-limits--shared-wi-fi).

---

## Apps & Stacks

258 ready-made profiles (212 apps/toolchains and 46 multi-app stacks) deploy as Docker containers (Tier 3), Debian services
(Tier 2) or Termux processes (Tier 1) — including **`unified-printfarm-stack`** (`printfarm-hub`), the recommended all-brand 3D printer controller (Prusa, Bambu Lab, Elegoo, Snapmaker U1, Sovol, Creality, Voron, QIDI, FlashForge, Anycubic, Duet) with OrcaSlicer upload and offloaded AI phone failure detection ([Print Farm Guide](docs/PRINTFARM_UNIFIED_GUIDE.md)):

```bash
pc apps                       # categories, counts and how to browse
pc apps search minecraft      # search names, tags and descriptions (every word must match)
pc apps list --category homelab --type stack
pc apps import docker-compose.yml --service app   # turn any compose app into a hardened profile (preview; --write saves)
pc apps info mosquitto        # ports, tiers, generated logins, what deploy will do — and which phone it would use now
pc apps deploy mosquitto      # deploy (add --dry-run to only show the plan, --node/--tier to choose)
pc apps ps                    # what is running where
pc apps logs mosquitto        # its logs
pc apps credentials mosquitto # the logins PhoneCluster generated for it
```

The dashboard's Overview opens with a **Needs attention** list (offline phones, failing backups, unplugged radios, remote access problems), each with its fix. The dashboard also mirrors this: **Deploy** (pick a profile → details → Deploy), **Apps** (what is running) and
**Logs & logins**.

---

## USB Radios on the Hub (Zigbee, Z-Wave, LoRa)

A Zigbee or Z-Wave stick plugged into the Master's USB hub can serve Home Assistant or Zigbee2MQTT on any phone:

```bash
pc serial-bridge add zigbee /dev/serial/by-id/usb-...     # see pc serial-bridge list
sudo pc serial-bridge service --apply
# Home Assistant ZHA: socket://<master-ip>:6638    Zigbee2MQTT: tcp://<master-ip>:6638
```

Only the cluster's own nodes can connect. See [USB hub routing](docs/USB_HUB_ROUTING.md#usb-radios-on-the-hub-zigbee-z-wave-and-lora-for-apps-on-the-phones).

## Alerts on Your Phone

```bash
pc alerts phone --test     # private ntfy topic + QR code; scan it with the free ntfy app
```

Or **Settings → Notify my phone** in the dashboard. Offline phones, failed backups and failovers then reach your lock screen.

## Remote Access

Reach the dashboard from outside home without opening it to the internet (needs `pc dashboard-login on`):

```bash
sudo pc remote setup tailscale --apply                          # easiest: HTTPS inside your tailnet
pc remote setup wireguard --endpoint myhome.duckdns.org         # or WireGuard, one router port
sudo pc remote setup wireguard --apply
pc remote add phone                                             # QR code for the WireGuard app
```

Devices on the VPN reach only the Master's dashboard and exposed apps. See [Remote access](docs/REMOTE_ACCESS.md).

## Backups & Failover

Turn on in `cluster.json` and the Master daemon backs up every app that keeps data (nightly by default), test-restores
each backup into a throwaway folder, and alerts when a backup fails or gets old. If a phone stays offline past a grace
period (5 minutes and 3 missed polls by default, so reboots and Wi-Fi blips are ignored), apps without data move to
another phone by themselves. Apps with data wait for you, with a one-command restore from the newest verified backup.
When the phone comes back, its old copies are stopped before both can run.

```json
"backups":  {"enabled": true, "schedule": "daily", "at": "02:30", "retention": 7},
"failover": {"enabled": true, "grace_sec": 300, "apps": {"homeassistant": {"mode": "manual"}}}
```

```bash
pc backup status                                  # last backup, size, last verified per app
pc backup run homeassistant                       # back up now
pc backup verify homeassistant                    # test-restore the newest backup now
pc failover status                                # what is down, what is waiting
pc failover restore homeassistant --to node2      # bring it back elsewhere (warns about data since the backup)
```

Details, all settings and the split-brain rules: [Setup Guide](docs/SETUP_GUIDE.md#2b-scheduled-verified-backups-and-automatic-failover-pc-backup-pc-failover).

---

## Terminal Dashboard (`pc top`)

`pc top` is btop for the whole cluster, on one screen:

- **¹cpu**: a CPU history graph, and every core of every phone grouped by phone, with temperatures, frequency and load.
- **²mem / disks**: Total, Used, Available, Cached, Free and Swap meters, and every mounted disk with read/write rates.
- **³net**: download and upload graphs with current, top and total figures, for all phones or one interface (`b` / `n`).
- **⁴proc**: the busiest processes of all phones with Node, Pid, Program, Command, Threads, User, Mem and Cpu% columns.

It uses btop's default colours and keys: `+` / `-` change the update interval in 100 ms steps (shown as `- 2000ms +`),
`p` / `P` switch layout presets, `1`–`4` show or hide boxes, `m` opens the menu (key list), ← → change the sort column,
`r` reverses it, `f` filters, `e` shows a tree grouped by phone, `c` toggles per-core cpu%, and in the net box `b` / `n`
pick the interface, `a` auto-scales, `y` syncs the download/upload scale and `z` zeroes Top and Total. PhoneCluster
extras: **Tab** focuses one phone in every box, `v` switches the proc box to services or jobs, `x` runs a command
(`X` on all phones), `s` opens SSH to the focused phone, and `q` quits. Small terminals get a stacked layout
(down to 36×10); phones running an older PhoneCluster show "not reported" for the parts they don't send.
`pc top --once` prints one snapshot; `pc top --classic` opens the previous view.

---

## Highlights

- **Web Dashboard, Mobile PWA & Terminal `btop`:** Live per-core CPU heat bars, cluster sparklines, multi-node browser terminal, Midnight / Daylight / High-Contrast themes, and 100% offline LAN PWA — zero cloud required.
- **Secure by Default:** Silent on UDP unless pairing; 2048-bit DH + 6-digit PIN pairing; unique per-node tokens; pinned TLS + HMAC-signed Master ↔ worker API; one-command dashboard login (`pc dashboard-login on`); friendly HTTPS hostname proxy (`:9443`) + forward-auth SSO; encrypted `secret://` vault; optional Master Network Guard (dashboard → Advanced tools).
- **Hardware-Safe 24/7 Operation:** Thermal gate (`40 °C` phones / `65 °C` battery-less SBCs), built-in UPS blackout shedding (`pc ups`), and 45–60% battery hysteresis (`vr-25/acc`, `pc charge-loop`, or smart-plug webhook).
- **Zero Pip Dependencies:** Pure Python 3.9+ standard library across Master, Worker, CLI, Dashboard, Ingress, and Onboarding.
- **Mixed Tiers & 258 Built-In Apps & Stacks:** Mix unrooted Termux, rooted Debian 13 chroot, Android 16 AVF, Ubuntu Touch, postmarketOS, and `arm64`/`amd64` Linux nodes in one cluster with automatic tier routing and `.cluster` service discovery.

---

## OS Tiers at a Glance

| Tier | Root Needed? | Best For |
| :--- | :---: | :--- |
| **Tier 1: Termux** *(default)* | No | Parallel Python/Bash, `distcc`, `llama.cpp` RPC, Web Dashboard |
| **Tier 2: Debian 13 chroot / Android 16 AVF** | Yes (chroot) / No (AVF) | Full `apt`/glibc services (MQTT, AdGuard Home, Home Assistant Core, Tailscale), kernel `vr-25/acc`; optionally container apps with Podman when no Tier 3 phone fits ([how](docs/DEBIAN13_AND_DOCKER.md#step-5-optional-container-apps-with-podman-on-tier-2)) |
| **Tier 3: Ubuntu Touch / postmarketOS / Linux Docker** | No (UT/Linux) | Snap Docker / Docker Engine containers, Docker Swarm, 258 catalog apps & stacks |

Install Tier 2 Debian 13 directly with `pc onboard usb --mode tier2-debian --verify-reboot`, or migrate a rooted Termux worker anytime with `pc onboard --upgrade-tier2 <node_id> --uninstall-termux`.

---

## 24/7 Battery Safety

Never leave aging smartphone Li-Po batteries pinned at **100% charge 24/7** (accelerates swelling):
- **Unrooted (Tier 1):** Configure `pc charge-loop` or `safety.battery_webhook_url` to toggle a smart plug / Home Assistant automation between **45% and 60%**.
- **Rooted (Tier 2/3):** `pc onboard` configures [`vr-25/acc`](https://github.com/vr-25/acc) automatically (`pc=60 rc=55 mcv=3900 mcc=500`).
- **No battery at all:** with the battery removed and the phone powered by a regulator or dummy battery, mark it with `pc node no-battery <phone> on` (or **Runs without a battery** on its phone page). Battery alerts and charge limiting then skip it, and the cluster never switches its power off.
- **Cooling:** Stand phones **vertically with airflow gaps** — never stack flat.

---

## Documentation

| Topic | Guide |
| :--- | :--- |
| **3-Path Android setup & air-gapped APT proxy** | [3-Path Install & Air-Gapped APT Guide](docs/INSTALL_PATHS.md) |
| **New to Android clustering?** | [Android Beginner Guide](docs/ANDROID_BEGINNER_GUIDE.md) · [1-Page Pre-Flight Checklist](docs/ANDROID_PREFLIGHT.md) |
| **Hardware recipes (Pi 5, Orange Pi, Redmi)** | [Tested Hardware Playbook](docs/DEVICES.md) |
| **Manual setup, Wi-Fi pairing & verified updates** | [Complete Setup Guide](docs/SETUP_GUIDE.md) |
| **Zero-Wi-Fi USB 3.0 Hub & `/30` routing** | [USB 3.0 Hub Routing Guide](docs/USB_HUB_ROUTING.md) |
| **Multi-brand 3D Print Farm, OrcaSlicer & AI phone** | [Unified 3D Print Farm Guide](docs/PRINTFARM_UNIFIED_GUIDE.md) |
| **Run any Docker app (import docker-compose)** | [Make Any App Cluster-Ready](docs/MAKE_ANY_APP_CLUSTER_READY.md) |
| **Tier 2 Debian 13 & Tier 3 Docker** | [Debian 13 & Docker Guide](docs/DEBIAN13_AND_DOCKER.md) · [Ubuntu Touch Docker Guide](docs/UBUNTU_TOUCH_DOCKER.md) |
| **Test everything on your own hardware** | [Field Test Checklist](docs/FIELD_TEST.md) |
| **Reach the cluster from outside home** | [Remote Access (WireGuard & Tailscale)](docs/REMOTE_ACCESS.md) |
| **Threat model, pairing crypto & pinned TLS** | [Security Architecture](docs/SECURITY.md) |
| **Parallel jobs, `distcc`, `llama.cpp` & API** | [Workloads Cookbook](docs/WORKLOADS.md) · [REST & Discovery API](docs/API.md) |
| **Contributing & release history** | [Contributing Guide](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) |

---

## Development & Tests

```bash
python3 -W error -m unittest discover -s tests -q
sh tests/check_shell_syntax.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for opt-in container tests, release pinning (`PHONECLUSTER_REF`), and [cutting a signed release](CONTRIBUTING.md#cutting-a-signed-release) (`scripts/release.sh`).

## License

[MIT](LICENSE)
