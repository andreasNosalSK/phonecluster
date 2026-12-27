# PhoneCluster

**Turn spare Android 7+, Ubuntu Touch, or postmarketOS phones into one thermally safe Linux & Docker compute cluster — with a Web Control Center, mobile PWA, pinned TLS, and zero pip dependencies.**

[![CI](https://github.com/andreasNosalSK/phonecluster/actions/workflows/ci.yml/badge.svg)](https://github.com/andreasNosalSK/phonecluster/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

---

## Get Started

**1. The Master (once).** On a Raspberry Pi or Linux PC that stays on:

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --master --non-interactive --service
```

It ends by showing the dashboard address and the next steps. `--service` keeps the dashboard running 24/7, also after a
reboot (it asks for your sudo password once); leave it out to start it yourself with `pc dashboard`.

<sub>Raspberry Pi OS: `sudo apt install -y adb git python3` first. Windows: install the tools (`winget install Google.PlatformTools`, `winget install Git.Git`, `winget install Python.Python.3.12`), run `git clone https://github.com/andreasNosalSK/phonecluster.git "$HOME\phonecluster"` and use `py -3 "$HOME\phonecluster\phonecluster_cli.py"` wherever this README says `pc`. To add the 24/7 service later on Linux: `pc dashboard install-service --apply`.</sub>

**2. Each phone.** On the Master, run:

```bash
pc add
```

It sets up every phone plugged in with USB debugging (or on Wireless debugging); with none, it opens Wi-Fi pairing and
prints the one line to run on the phone. For a Linux phone with SSH, use `pc add user@<phone-ip>`. The same steps by hand:

| Your phone | On the Master |
| :--- | :--- |
| Android (rooted or not), Ubuntu Touch: USB cable or Wireless debugging | `pc adb setup` |
| postmarketOS, Mobian, Droidian, any Linux phone or board with SSH | `pc ssh-setup user@<phone-ip>` |
| No cable and no SSH | `pc pair`, then on the phone: `curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh \| bash -s -- --join <code>` |

Each one installs the Master's own PhoneCluster version on the phone and pairs it with a fresh PIN (pinned TLS, its own
token). It also makes the worker start again after a reboot and checks it answers. Running it again is safe.

**→ [Set Up a Phone](docs/PHONES.md)** walks through every phone type step by step: what to switch on first, how to check
it worked, and the common problems. It covers unrooted Android, rooted Android, Android with a full Debian, the Android
16 Linux Terminal, Ubuntu Touch, postmarketOS and other Linux phones.

```bash
pc adb list      # phones plugged in, and which are already in the cluster
pc doctor        # every phone, with a fix for anything that is wrong
pc help          # the most used commands, grouped
```

Changed your mind? **[Uninstall PhoneCluster](docs/UNINSTALL.md)** removes it from the phones and the Master again.

---

## Everyday Commands

```bash
pc help                               # The most used commands, grouped (pc help all: every command)
pc                                    # Interactive menu
pc add                                # Add a phone: USB / Wireless debugging, SSH (pc add user@host) or Wi-Fi pairing
pc dashboard                          # Web dashboard + mobile PWA on :8080
pc dashboard-login on                 # Require a login for every dashboard page (see "Dashboard Login")
pc dashboard install-service --apply  # Keep the dashboard running 24/7 (systemd service)
pc gateway preset debian_apt          # Allowlist Debian APT for air-gapped USB workers (:8888)
pc btop                               # btop for all phones: per-core CPU, memory, disk, net, temps, processes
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
pc report                             # One file for somebody who helps you, without passwords, keys and addresses
pc fieldtest                          # Guided test on your real phones (docs/FIELD_TEST.md)
pc backup status                      # Last backup and last verified restore test for every app
pc backup offsite status              # Encrypted copies of the backups outside the Master (set up: pc backup offsite config)
pc failover status                    # Which phones are down and what happens to their apps
pc apps upgrade                       # Which running apps have a newer version (pc apps upgrade <app>, pc apps rollback <app>)
pc apps split docker-compose.yml      # Preview how a big app or AI model spreads over several phones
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

1,070 ready-made profiles (379 apps/toolchains and 691 multi-app stacks) in 15 categories deploy as Docker containers (Tier 3), Debian services
(Tier 2) or Termux processes (Tier 1) — including **`unified-printfarm-stack`** (`printfarm-hub`), the recommended all-brand 3D printer controller (Prusa, Bambu Lab, Elegoo, Snapmaker U1, Sovol, Creality, Voron, QIDI, FlashForge, Anycubic, Duet) with OrcaSlicer upload and camera checks on an AI phone ([Print Farm Guide](docs/PRINTFARM_UNIFIED_GUIDE.md)).

| Category | `--category` | What's in it |
|---|---|---|
| 🎬 Media & Creative | `media` | Movies, TV, music, books, photos, downloads, and photo and video editors |
| 🗂️ Files, Sync & Backup | `files` | File servers and shares, sync, object storage and backups |
| 📝 Notes, Wikis & Reading | `notes` | Notes, wikis, bookmarks, read-later apps and feed readers |
| 📄 Office & Documents | `office` | Office suites, PDF tools, document archives, diagrams and desktops in the browser |
| 🏡 Home & Family | `home` | Budgets, chores, recipes, inventory, calendars, tasks, family chat and wall displays |
| 💡 Smart Home & IoT | `smarthome` | Home Assistant, MQTT, Zigbee, ESPHome, cameras and voice assistants |
| 🛡️ Network & Security | `network` | DNS and ad blocking, HTTPS certificates, passwords, sign-in and network tests |
| 📈 Monitoring & Alerts | `monitoring` | Uptime and status pages, metrics, logs, dashboards and push notifications |
| 🛠️ Developer & Web Tools | `dev` | Code editors, Git and CI, package registries, API and test tools, web hosting |
| 🗄️ Databases & Messaging | `databases` | SQL, key-value and time-series databases, admin UIs and message brokers |
| 🧠 Local AI & Search | `ai` | Local LLMs and chat, vector databases, search engines and translation |
| 🎮 Game Servers | `gaming` | Dedicated game servers, Minecraft, voice chat and LAN party packs |
| 🕹️ Emulators & Retro | `retro` | Console and arcade emulators that run in the browser |
| 🖨️ 3D Printing & Design | `printfarm` | Print farm control, slicers, CAD, model libraries and print-room safety |
| 🔬 Engineering & Science | `engineering` | Embedded and FPGA work, electronics, robotics, simulation and compute workers |

Custom and imported profiles you haven't filed yet show under **Other** (`other`). `pc apps` shows the live counts:

```bash
pc apps                       # categories, counts and how to browse
pc apps search minecraft      # search names, tags and descriptions (every word must match)
pc apps list --category home --type stack   # categories: pc apps categories
pc apps import docker-compose.yml --service app   # turn any compose app into a hardened profile (preview; --write saves)
pc apps split docker-compose.yml                  # too big for one phone? one part per phone (preview; --deploy starts it)
pc apps split https://.../model.gguf              # the same for an AI model: its layers over several phones
pc apps info mosquitto        # ports, tiers, generated logins, what deploy will do — and which phone it would use now
pc apps deploy mosquitto      # deploy (add --dry-run to only show the plan, --node/--tier to choose)
pc apps ps                    # what is running where
pc apps logs mosquitto        # its logs
pc apps credentials mosquitto # the logins PhoneCluster generated for it
pc apps update-pins           # newer stable image versions for the profiles (--apply writes; weekly in CI)
```

The dashboard's Overview opens with a **Needs attention** list (offline phones, failing backups, unplugged radios, remote access problems), each with its fix. The dashboard also mirrors this: **Deploy** (pick a profile → details → Deploy), **Apps** (what is running) and
**Logs & logins**.

---

## USB Radios on the Hub (Zigbee, Z-Wave, LoRa)

A Zigbee or Z-Wave stick plugged into the Master's USB hub can serve Home Assistant or Zigbee2MQTT on any phone:

```bash
pc serial-bridge add zigbee /dev/serial/by-id/usb-...     # see pc serial-bridge list
pc serial-bridge service --apply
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
pc remote setup tailscale --apply                          # easiest: HTTPS inside your tailnet
pc remote setup wireguard --endpoint myhome.duckdns.org         # or WireGuard, one router port
pc remote setup wireguard --apply
pc remote add phone                                             # QR code for the WireGuard app
```

Devices on the VPN reach only the Master's dashboard and exposed apps. See [Remote access](docs/REMOTE_ACCESS.md).

## Backups & Failover

Turn on in `cluster.json` and the Master daemon backs up every app that keeps data (nightly by default), test-restores
each backup into a throwaway folder, and alerts when a backup fails or gets old. If a phone stays offline past a grace
period (5 minutes and 3 missed polls by default, so reboots and Wi-Fi blips are ignored), apps without data move to
another phone by themselves. Apps with data wait for you, with a one-command restore from the newest verified backup.
When the phone comes back, it may start its old copies. The Master stops them as soon as it reaches the phone, normally
within half a minute, and keeps their data.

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
pc storage-audit --volumes --quota-mb 2048        # live per-app disk usage & quota status across online phones
```

Details, all settings and the split-brain rules: [Setup Guide](docs/SETUP_GUIDE.md#2b-scheduled-verified-backups-and-automatic-failover-pc-backup-pc-failover).

### Power cuts

Phones have batteries, so a power cut does not have to stop anything. When most phones stop charging at once, the
Master waits a minute, pauses heavy apps first and lighter ones as each battery drains, and stops everything cleanly
at 15%, databases last. When the power is back, the paused apps start again by themselves. If the Master loses power
too, each phone protects its own apps. Failover, backups and updates wait until it is over.

```bash
pc ups status                                     # is the power on, battery per phone, what is paused
pc ups plan                                       # what would be paused, and in which order
pc ups config --enable --keep vaultwarden         # turn on (new clusters have it on); keep this app the longest
pc ups resume                                     # start the paused apps now
```

The same is in the dashboard under **Settings → Power cuts**. More: [Setup Guide](docs/SETUP_GUIDE.md#2c-power-cuts-pc-ups).

---

## Terminal Dashboard (`pc btop`)

`pc btop` (also `pc top`) is btop for the whole cluster, with btop's layout, colours and braille graphs on one screen:

- **¹cpu**: total CPU above the line and the busiest phone below it, next to every core of every phone (or one line per
  phone when they do not all fit), with temperatures, frequency, load and the lowest battery.
- **²mem / disks**: a graph each for Used, Available, Cached, Free and Swap, and every mounted disk with read/write rates.
- **³net**: download and upload graphs with current, top and total figures, for all phones or one interface (`b` / `n`).
- **⁴proc**: the busiest processes of all phones with Node, Pid, Program, Command, Threads, User, Mem and Cpu% columns.

It uses btop's default colours and keys: `+` / `-` change the update interval in 100 ms steps (shown as `- 2000ms +`),
`p` / `P` switch layout presets, `1`–`4` show or hide boxes (`d` the disks), `m` or Esc opens the menu (key list), ← → change the sort column,
Enter shows a process's details, `r` reverses the order, `f` filters, `e` shows a tree grouped by phone, `c` toggles per-core cpu%, and in the net box `b` / `n`
pick the interface, `a` auto-scales, `y` syncs the download/upload scale and `z` zeroes Top and Total. PhoneCluster
extras: **Tab** focuses one phone in every box, `v` switches the proc box to services or jobs, `x` runs a command
(`X` on all phones), `s` opens SSH to the focused phone, and `q` quits. Small terminals get a stacked layout
(down to 36×10); phones running an older PhoneCluster show "not reported" for the parts they don't send.
The mouse works too: click a label, a process or the scrollbar arrows, or use the wheel.

It uses 24-bit colour when the terminal has it, else 256 or 16 colours, or none with `NO_COLOR`; the Linux console gets
block graphs and a locale without UTF-8 gets plain ASCII. Force it with `--low-color`, `--tty` or `--force-utf`. Start with
a layout or filter using `--preset 1` or `--filter docker`. `--once` prints one snapshot; `--classic` opens the previous view.

---

## Highlights

- **Web Dashboard, Mobile PWA & Terminal `btop`:** Live per-core CPU heat bars, cluster sparklines, multi-node browser terminal, Night / Daylight / High-Contrast themes, and 100% offline LAN PWA — zero cloud required.
- **Secure by Default:** Silent on UDP unless pairing; 2048-bit DH + 6-digit PIN pairing; unique per-node tokens; pinned TLS + HMAC-signed Master ↔ worker API; one-command dashboard login (`pc dashboard-login on`); friendly HTTPS hostname proxy (`:9443`) + forward-auth SSO; encrypted `secret://` vault; optional Master Network Guard (dashboard → Advanced tools).
- **Hardware-Safe 24/7 Operation:** Thermal gate (`40 °C` phones / `65 °C` battery-less SBCs), power-cut protection (`pc ups`), and 45–60% battery hysteresis (`vr-25/acc`, `pc charge-loop`, or smart-plug webhook).
- **Zero Pip Dependencies:** Pure Python 3.9+ standard library across Master, Worker, CLI, Dashboard, Ingress, and Onboarding.
- **Mixed Tiers & 258 Built-In Apps & Stacks:** Mix unrooted Termux, rooted Debian 13 chroot, Android 16 AVF, Ubuntu Touch, postmarketOS, and `arm64`/`amd64` Linux nodes in one cluster with automatic tier routing and `.cluster` service discovery.

---

## OS Tiers at a Glance

| Tier | Root Needed? | Best For |
| :--- | :---: | :--- |
| **Tier 1: Termux** *(default)* | No | Parallel Python/Bash, `distcc`, `llama.cpp` RPC, Web Dashboard |
| **Tier 2: Debian 13 chroot / Android 16 AVF** | Yes (chroot) / No (AVF) | Full `apt`/glibc services (MQTT, AdGuard Home, Home Assistant Core, Tailscale), kernel `vr-25/acc`; optionally container apps with Podman when no Tier 3 phone fits ([how](docs/DEBIAN13_AND_DOCKER.md#step-5-optional-container-apps-with-podman-on-tier-2)) |
| **Tier 3: Ubuntu Touch / postmarketOS / Linux Docker** | No (UT/Linux) | Snap Docker / Docker Engine containers, Docker Swarm, 1,070 catalog apps & stacks |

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
| **Native Android Companion app** | [Android Companion App (`android/`)](docs/ANDROID_COMPANION.md) |
| **Hardware recipes (Pi 5, Orange Pi, Redmi)** | [Tested Hardware Playbook](docs/DEVICES.md) |
| **Manual setup, Wi-Fi pairing & verified updates** | [Complete Setup Guide](docs/SETUP_GUIDE.md) |
| **Zero-Wi-Fi USB 3.0 Hub & `/30` routing** | [USB 3.0 Hub Routing Guide](docs/USB_HUB_ROUTING.md) |
| **Multi-brand 3D Print Farm, OrcaSlicer & AI phone** | [Unified 3D Print Farm Guide](docs/PRINTFARM_UNIFIED_GUIDE.md) |
| **Run any Docker app (import docker-compose)** | [Make Any App Cluster-Ready](docs/MAKE_ANY_APP_CLUSTER_READY.md) |
| **Tier 2 Debian 13 & Tier 3 Docker** | [Debian 13 & Docker Guide](docs/DEBIAN13_AND_DOCKER.md) · [Ubuntu Touch Docker Guide](docs/UBUNTU_TOUCH_DOCKER.md) |
| **Set up a phone (every phone type)** | [Set Up a Phone](docs/PHONES.md) |
| **Console emulators (PS1, PSP, PS2, Wii, PS3)** | [Console Emulators](docs/EMULATORS.md) |
| **Remove a phone, or uninstall everything** | [Uninstall PhoneCluster](docs/UNINSTALL.md) |
| **Test everything on your own hardware** | [Field Test Checklist](docs/FIELD_TEST.md) |
| **Reach the cluster from outside home** | [Remote Access (WireGuard & Tailscale)](docs/REMOTE_ACCESS.md) |
| **Threat model, pairing crypto & pinned TLS** | [Security Architecture](docs/SECURITY.md) |
| **Why there is no Rust or other native code** | [Native Code: Measurements & Decision](docs/NATIVE_CODE.md) |
| **Parallel jobs, `distcc`, `llama.cpp` & API** | [Workloads Cookbook](docs/WORKLOADS.md) · [REST & Discovery API](docs/API.md) |
| **Contributing & release history** | [Contributing Guide](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) |

---

## Development & Tests

```bash
python3 tests/run_parallel.py
sh tests/check_shell_syntax.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for opt-in container tests, release pinning (`PHONECLUSTER_REF`), and [cutting a signed release](CONTRIBUTING.md#cutting-a-signed-release) (`scripts/release.sh`).

## License

[MIT](LICENSE)
