# PhoneCluster

**Turn spare Android 7+, Android 16 AVF, Ubuntu Touch, postmarketOS/Nura phones, or mixed ARM64/x86 nodes into one unified, thermally safe Linux & Docker computer — with an accessible offline PWA Web Control Center, friendly `.home.arpa` HTTPS ingress, built-in UPS shedding, and zero pip dependencies.**

[![CI](https://github.com/andreasNosalSK/phonecluster/actions/workflows/ci.yml/badge.svg)](https://github.com/andreasNosalSK/phonecluster/actions/workflows/ci.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![Catalog: 101 Profiles](https://img.shields.io/badge/catalog-101%20profiles-informational)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

> **GitHub Topics:** `arm64` `homelab` `android` `termux` `ubuntu-touch` `postmarketos` `docker` `self-hosted` `cluster` `zero-dependencies` `python` `raspberry-pi` `edge-computing` `pwa`

---

## Why PhoneCluster?

Old smartphones pack 8-core ARM64 CPUs, gigabytes of LPDDR4X RAM, UFS/eMMC storage, Wi-Fi 5, and built-in UPS batteries — while sipping **~5.5 W total** across a 3-phone Wi-Fi cluster (~€9–€13/year in electricity).

PhoneCluster gives you **one entry point** (Web UI + interactive terminal menu + CLI) hosted on your strongest **Master phone**, automatically distributing parallel jobs across all phones while protecting them from overheating and battery swelling.

### Highlights
- **Shared Multi-Device `btop` Web Control Center** (`pc dashboard` on port `8080`):
  - Live **SVG area sparklines** for Cluster CPU, Cluster Memory, Peak Thermal, Running Tasks, and Network RX/TX across all phones, plus **per-core CPU heat bars** and **shared Top Processes** per device.
  - **Interactive Multi-Node Web Terminal**: run Linux commands on any phone (or broadcast to ALL phones) directly from your browser with persistent `cd` working directories, `↑/↓` history, `Ctrl+L` clear, and one-click job cancel.
  - **Accessible by design**: Midnight Dark / Daylight Light / **High-Contrast** themes + **Normal / Large / XL** text scaling + full keyboard navigation + color-blind safe badges. Works 100% offline on your LAN.
- **Shared Multi-Device `btop` Terminal Control** (`pc top`):
  - Gorgeous ANSI 256-color full-screen terminal UI with Unicode rounded panels, sparklines (`▁▂▃▄▅▆▇█`), per-core heat bars, live running tasks & shared processes, and interactive keyboard controls (`↑/↓` select phone, `r` run, `a` broadcast, `s` instant SSH shell, `c` cancel job, `d` toggle tasks/processes).
- **Security-First Zero-Config Pairing (`pc pair` + `pc join`)**:
  - Cluster is **completely silent on UDP by default** — strangers on Wi-Fi cannot scan or sneak into your cluster.
  - Opening a temporary **2-minute Pairing Window** lets new phones auto-find your Master on Wi-Fi and join with a **6-digit PIN**, protected by **2048-bit Ephemeral Diffie-Hellman + PBKDF2-HMAC-SHA256 + Mutual Proof + Encrypt-then-MAC** (zero pip dependencies!).
  - Every paired phone gets its **own unique per-node 256-bit token** (least-privilege isolation), 5-attempt lockout, brute-force `429` rate limiting, and optional `pc dashboard --require-auth` lockdown for shared Wi-Fi.
  - Master → worker commands, job output, and deploy env travel over **TLS pinned to each phone's own certificate** (created with `openssl` on first start, pinned by pairing or `pc sync`), with HMAC-signed requests on top. Plain HTTP is only an explicit per-node migration fallback; check with `pc tls status --probe` ([details](docs/SECURITY.md#8-encrypted-master-to-worker-control-api-pinned-tls)).
  - Catalog apps get **unique per-cluster logins** (Mosquitto MQTT, Redis, code-server, JupyterLab, Grafana, Postgres, Webtop, Node-RED, Syncthing, go2rtc, MediaMTX, Vaultwarden, ntfy, Forgejo, Uptime Kuma, Memos and more; no setup page is left open for the first visitor), and the bundled print-lab services require per-service tokens for every write, instead of anonymous access or shared default passwords — show them with `pc apps credentials <app>`. llama.cpp RPC workers bind `127.0.0.1` behind a guard that only admits cluster nodes ([details](docs/SECURITY.md#7-secure-by-default-app-services-generated-logins--guarded-ports)).
  - Also includes a PC USB Fleet Provisioner ([`scripts/setup_all_via_adb.sh`](scripts/setup_all_via_adb.sh)), One-Line Installer ([`install.sh`](install.sh)), Guided Setup Wizard (`pc wizard`), and Cluster Doctor (`pc doctor`).
- **Optional Master Network Guard, Worker Hardening & Raspberry Pi / Native AdGuard Hub (`Tab 5`)**:
  - **OFF by default** — switch ON with 1 click (`Standard Home LAN` / `Air-Gapped Old Phones` / `Maximum Lockdown`) in **Tab 5 (`Network & Pi Guard`)** or via `pc gateway` / `pc net-audit`.
  - Routes approved worker traffic through Master's (or a ~€15 **Raspberry Pi Zero 2 W** Master's via [`scripts/setup_pi_master.sh`](scripts/setup_pi_master.sh)) authenticated allowlist proxy with per-worker derived credentials, **per-worker quarantine**, **rate quotas**, **SSRF guard**, **Worker Master-IP allowlist**, **listening-port attack-surface audit**, and **Native AdGuard Home setup (NO Docker required!)**.
- **Smart Parallel Scheduling & Hardware Safety**:
  - Dynamically ships & runs local Python/Bash scripts across all cool, ready phones (`pc map --script ...`) with automatic retry/failover if a phone throttles or disconnects.
  - **Thermal Gate with hysteresis** blocks new jobs at `40 °C` and admits them again at `37 °C`. Jobs already running continue.
  - **24/7 Battery Guard** fires alerts or a smart-plug / Home Assistant webhook to keep unrooted Li-Po batteries in the safer `45–60%` range.
- **Heterogeneous Multi-Tier Orchestration (One Seamless System!)**:
  - Freely mix **Tier 1 (Unrooted Termux — compute/LLMs)** + **Tier 2 (Native Debian 13 ARM64 chroot — Mosquitto MQTT, AdGuard Home, glibc services)** + **Tier 3 (Ubuntu Touch + Snap Docker or Custom Kernel + Droidspaces — Docker containers, Swarm, Home Assistant)** inside the **same cluster**!
  - **Automatic Smart Routing (`--target auto` default)**: Docker commands automatically go to Tier 3, Debian/MQTT/AdGuard service commands go to Tier 2, and parallel Python/AI/compiler tasks spread across Tier 1 (spilling over cleanly to cool Tier 2/3 phones if Tier 1 gets busy or warm).
  - **Automatic Cross-Tier Service Mesh**: Every job on every tier automatically receives live `$PHONECLUSTER_MQTT_HOST`, `$PHONECLUSTER_HOMEASSISTANT_URL`, `$PHONECLUSTER_ADGUARD_URL`, `$PHONECLUSTER_LLAMA_API_URL`, `$PHONECLUSTER_POOL_*_HOSTS`, etc. — plus one-click `.cluster` DNS rewrites (`mqtt.cluster`, `ha.cluster`, `adguard.cluster`) and **Cross-Tier Pipelines** (`pc pipeline`).
- **OS-Agnostic Upgrade Path**:
  - Starts in 15 minutes on **unrooted Termux** (no bootloader unlock required), and upgrades phone-by-phone to Tier 2 or Tier 3 whenever you're ready (`examples/mixed_cluster.example.json`).

---

## Architecture

```mermaid
flowchart LR
    User["Browser / SSH / PC"] --> Master["Master Phone (node0)<br/>Web Control Center :8080<br/>CLI / Parallel Scheduler<br/>Local Worker :8765"]
    Master -- "Pinned TLS + HMAC-signed requests<br/>GET /health · POST /exec" --> W1["Worker Phone 1 (node1)<br/>Worker Agent :8765<br/>Thermal & Battery Guard"]
    Master -- "Pinned TLS + HMAC-signed requests<br/>GET /health · POST /exec" --> W2["Worker Phone 2 (node2)<br/>Worker Agent :8765<br/>Thermal & Battery Guard"]
    Master -. "UDP :8766<br/>LAN Auto-Discovery" .- W1
    Master -. "UDP :8766<br/>LAN Auto-Discovery" .- W2
```

---

## Quickstart (3 Easy Steps, €0 Upfront)

### Step 1 — Prepare your phones (from your PC over USB)
Install **Termux**, **Termux:Boot**, and **Termux:API** from the **exact same source** (all from [F-Droid](https://f-droid.org/) or all from GitHub Releases — **never** Google Play). Open Termux:Boot once manually on each phone.

Enable **USB Debugging**, connect your phones to your PC, and run:
```bash
./scripts/setup_all_via_adb.sh
```
This audits every connected phone, ranks your best Master (`node0`), disables Android 12/13's Phantom Process Killer, whitelists Termux from Doze, and auto-generates `config/cluster.json`. Reboot each phone when done.

### Step 2 — One-line install inside Termux on each phone
```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash
```
The installer clones PhoneCluster and checks out the newest verified `vX.Y.Z` release ([how releases are pinned and verified](#releases--verified-updates)), installs `openssh`, `termux-api`, `python`, sets up `~/.termux/boot/` auto-start, and creates global `pc` / `phonecluster` commands. Choose **Master** on `node0` and **Worker** on the others.

To put the same reviewed release on every phone, fetch the installer from that tag and pin the code to it (replace `v1.2.3` with a tag from the Releases page):
```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/v1.2.3/install.sh | PHONECLUSTER_REF=v1.2.3 bash
```

### Step 3 — Add more phones in 15 seconds (Secure Auto-Search Pairing!)
1. On your **Master phone**, open a temporary 2-minute Pairing Window:
   - Either click **Tab 5 → Open Pairing Window (2 min)** in the Web Control Center (`pc dashboard`), OR run `pc pair` in terminal → note the **6-digit PIN** (e.g. `482-917`).
2. On your **new Worker phone**, run `pc join` (or `curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash` → pick Worker):
   - It automatically finds your Master on Wi-Fi, verifies the fingerprint & 6-digit PIN over **2048-bit Diffie-Hellman**, saves its own unique least-privilege token, configures Termux:Boot, and starts the worker!
   - The pairing window immediately auto-closes so strangers on Wi-Fi can never join.

```bash
pc                                    # Open interactive numbered menu
pc top                                # Pretty multi-device shared btop + Terminal Control!
pc dashboard                          # Start Web Control Center (--require-auth for shared Wi-Fi)
pc pair                               # (Master) Open 2-min encrypted Pairing Window (6-digit PIN)
pc join                               # (New phone) Auto-find Master on Wi-Fi & securely join
pc status --watch                     # Quick live-refreshing status table
pc jobs                               # See active & recent jobs across all phones
pc cancel node1 <job_id>              # Cancel a runaway job on any phone
pc ssh node1                          # Instant SSH into a phone by node name
pc copy model.gguf ~/models/          # Copy datasets/models to all worker phones via SCP
pc token                              # Show unlock token for Web UI (`--rotate` to renew)
pc sync                               # Sync code & scoped least-privilege configs to workers (pins TLS certs)
pc tls status --probe                 # Which phones use pinned TLS, legacy HTTP, or are not pinned yet
pc update --dry-run                   # Verify the newest release & list its commits without switching
pc update --sync                      # Switch to the newest verified release & push it to workers
pc doctor                             # Check SSH, security isolation, temps, 24/7 battery safety
pc wizard                             # Guided interactive setup wizard

# Heterogeneous Multi-Tier Pools, Auto-Routing & Cross-Tier Pipelines
pc pools                              # View Tier 1 (compute) / Tier 2 (services) / Tier 3 (docker) pools
pc services                           # Discover live cross-tier services (MQTT, AdGuard, HA, AI, Docker)
eval "$(pc services --env)"           # Export live $PHONECLUSTER_* service URLs into your shell
pc services --hosts                   # Generate .cluster DNS rewrites for AdGuard Home / /etc/hosts
pc pipeline examples/cross_tier_pipeline.json  # Chain Tier 1 -> Tier 2 -> Tier 3 in one workflow

# Run commands & parallel scripts (auto-routes to ideal Tier/Pool by default!)
pc run "uname -a && nproc"            # Auto-routes compute -> Tier 1 (spills over if warm)
pc run "docker ps"                    # Auto-routes strictly -> Tier 3 (Docker pool)
pc run --target tier:2 "apt-cache policy mosquitto"  # Explicitly target Tier 2 Debian pool
pc run --target all "uptime"          # Broadcast to all ready phones across all tiers
pc map --script examples/sample_job.py --args-file examples/sample_args.txt

# Workload integrations
eval "$(pc distcc-env)"               # Compiler PC: export DISTCC_HOSTS from ready phones
pc llama-rpc                          # Local AI: print --rpc ip1:50052,ip2:50052 (guarded: cluster nodes only)
pc mpi-hostfile -o hosts.mpi          # OpenMPI: generate hostfile from ready phones
pc docker status                      # Ubuntu Touch / Snap Docker: inspect containers & Swarm
pc docker swarm-init                  # Optional: unite Tier 3 Docker phones into a Docker Swarm
pc usb-hub scan                       # Zero-Wi-Fi USB 3.0 Hub: scan ADB & USB-Ethernet phones
pc usb-hub setup --mode adb --write-config  # Or: sudo bash scripts/07_usb_hub_router.sh setup-rndis

# 24/7 Operations Pack (Alerts, Battery Guard, Cordon/Drain, Cluster-as-Code, Encrypted Vault, Router/VPN)
pc alerts enable --ntfy-url https://ntfy.sh/my-cluster --min-severity warning
pc alerts test                        # Send a test alert across configured channels
pc node cordon node1 --reason "fan swap"   # Skip node in scheduler & app placement
pc node drain node1 --target node2    # Move eligible apps and report any that need a data restore
pc apps audit                         # Audit running Tier 3 Docker containers for security hardening
pc stack export -o cluster-stack.json # Export secret-free declarative cluster state
pc stack plan -f cluster-stack.json   # Diff desired stack vs. live cluster
pc stack apply -f cluster-stack.json --yes # Idempotently rebuild missing apps & Ingress
pc auto-update backups init-key /etc/phonecluster/backup.key --enable-encryption
pc net-config mikrotik --vlan-subnet 10.50.0.0/24  # Generate MikroTik isolation rules
pc net-config wireguard --endpoint vpn.example.com:51820  # Generate WireGuard templates

# Local HTTPS Ingress CA, Atomic TLS Rotation, MicroSD Wear Guard & App Scaffolder
pc ingress tls init --san lab.local   # Create offline Local Cluster CA & multi-SAN server cert
pc ingress tls trust-info             # Print CA SHA-256 fingerprint & OS trust install steps
pc expose 8096 node1:8096 --tls       # Terminate HTTPS on Master Ingress for any TCP route
pc apps deploy wyoming-voice-stack --allow-from 192.168.1.20  # Only that host may use the login-less speech services
pc ingress export-caddy -o Caddyfile  # Generate injection-safe Caddyfile for LAN HTTPS
pc tls rotate --all --dry-run         # Preview atomic worker TLS cert rotation (stage -> verify -> commit)
pc tls mtls status                    # Inspect or toggle opt-in mutual TLS (network.require_mtls)
pc storage-audit                      # Audit Master tmpfs runtime, MicroSD wear & log caps
pc app check-digests --strict         # Offline supply-chain audit of pinned tags vs :latest
pc app check-updates                  # Report pins behind upstream registry tags / releases (network, report only)
pc app scaffold myapp --image ghcr.io/org/myapp:1.0.0  # Generate Snap-safe custom profile with auto-port

# v1.0 Master Upgrade — Daily-Driver Ops, Phone-Native Powers, Resilience & Friendly HTTPS
pc logs --all --follow --level warn   # Merged time-sorted cluster log stream (bounded RAM, zero SD churn)
pc power --kwh-rate 0.20              # Live cluster wattage, rolling Wh/day & monthly energy cost
pc ssh --write-ssh-config             # Export 0600 ~/.ssh/config.d/phonecluster (USB + Wi-Fi failover)
pc bench --usb-vs-wifi --soak 5m      # CPU, wear-capped flash I/O, transport & thermal rise benchmarks
pc backup verify                      # SHA-256 + safe tar + SQLite PRAGMA integrity_check
pc ups config --enable --floor-pct 15 # Built-in battery blackout shedding & DB safe stop
pc charge-loop config --enable        # Smart-plug / uhubctl 45-60% hysteresis (with watchdog off-guard)
pc wan-failover config --enable --sim-node node1  # Anti-flap cellular failover + metered data cap
pc secrets set db_pass --value-stdin  # Encrypted secret://<name> vault (Snap-safe bare -e KEY + env=)
pc cron add nightly "0 3 * * *" --kind builtin --builtin backup_verify  # Coolest-node thermal cron
pc master standby init --key-file ~/.phonecluster-standby.key  # Passive Warm Standby Master
pc chaos --all                        # Offline failure-injection regression suite
pc ingress hostname-add grafana node1:3002 --require-cluster-login  # https://grafana.home.arpa:9443
```

### Hybrid Tier 2 + Tier 3 App Catalog (101 Built-In Profiles)
PhoneCluster ships **101 validated ARM64 / multi-arch profiles** across homelab, print-farm AI, smart home, devops, media, observability, knowledge, and engineering workloads — including:
- **Core Infra, Auth & Maker:** `unbound-dns` (`5335/tcp+udp`), `victoria-metrics`, `restic-rest-server`, `pocketbase`, `homepage-portal`, `pocket-id` (v2 OIDC/Passkeys), `tinyauth` (v5), `woodpecker-agent`, `esphome-builder`, `openscad-render-farm`, `it-tools`, `netalertx` (Tier 2 opt-in), `vaultwarden`, `adguard-home`, `caddy-local-https`, `beszel-hub`, `ntfy-alerts`, `forgejo-runner`, `syncthing`.
- **Daily-Driver Homelab & Productivity:** `searxng`, `vikunja`, `kavita`, `radicale`, `miniflux`, `actual-budget`, `mealie`, `audiobookshelf`, `obsidian-livesync` (CouchDB + CORS init), `nocodb`, `changedetection`, `pairdrop`, `excalidraw`, `homeassistant`, `zigbee2mqtt`, `wyoming-voice-stack`, `homebox`, `navidrome`, `kiwix-offline-wiki`.
- Every Tier 3 profile confines bind-mounts to `~/phonecluster/docker-data/<app>/` with `no-new-privileges: true`; new profiles use pinned version tags, generated per-cluster credentials (`{{secret:...}}`), or RFC1918 `allow_from` + `require_cluster_login` defaults. Run `pc app check-digests` to audit image tags (`--strict` fails on floating/`:latest` tags).

---

## Choosing Your OS Tier (Termux vs. Debian 13 / AVF vs. Docker / postmarketOS)

| Tier | Root Needed? | Best For | Key Caveats |
| :--- | :--- | :--- | :--- |
| **Tier 1: Unrooted Termux** *(Default)* | No | Parallel scripts/jobs, `distcc`, `OpenMPI`, `llama.cpp` RPC & 1.5B–3B local LLMs, Web Dashboard | No native Docker, no port 53, no kernel `ACC` (use PhoneCluster's smart-plug / `charge-loop` instead). |
| **Tier 2: Native Debian 13 ARM64 chroot** | Yes (Magisk + stock kernel) | **Full glibc Debian 13 (`apt`)**, Home Assistant Core venv, Mosquitto/Zigbee2MQTT, AdGuard Home, `netalertx`, Tailscale/WireGuard | Stock Android 4.14 kernels omit namespaces/cgroups → no native Docker. |
| **Tier 2b: Android 16 AVF Linux Terminal** | No | **Unrooted native Debian VM** (`scripts/08_android16_avf_setup.sh`) running `tier2_debian` profiles on stock Android 16 | Forward `:8765` through Android 16 Terminal Port Control (or Tailscale); Docker requires optional custom guest kernel. |
| **Tier 3: Ubuntu Touch (Snap Docker) or Droidspaces** | No (UT) / Yes (Android) | **Docker Engine & Containers**, 2-phone Docker Swarm, Home Assistant Container, K3s | On Ubuntu Touch (`scripts/06_ubuntu_touch_node_setup.sh`), Snap Docker bind-mounts must live inside `$HOME` (`~/phonecluster/docker-data`). |
| **Tier 3p: postmarketOS / Nura (OpenRC)** | No (Mainline) | **Mainline Linux 6.x + native Docker** (`scripts/09_postmarketos_node_setup.sh`, strict POSIX `sh`, `apk` + OpenRC) | Verify `rc_cgroup_mode="unified"` in `/etc/rc.conf` on mainline phones (`xiaomi-miatoll`, OnePlus 6/6T). |
| **Mixed `amd64`/`arm64` Fleet** | No | Pairing spare x86 thin clients or Raspberry Pis alongside ARM64 phones (`"arches": ["arm64", "amd64"]`) | Battery-less x86/SBC nodes are automatically ignored by `pc ups` blackout detection. |

---

## Releases & Verified Updates

Phones run tagged releases, not whatever was pushed to `main` last.

- **Default:** `install.sh` and `pc update` check out the newest `vMAJOR.MINOR.PATCH` tag (pre-release tags such as `v1.0.0-rc.1` are skipped). Until the first release is published they fall back to the tip of `main` and print a `WARNING`.
- **Pin a version:** set `PHONECLUSTER_REF` for the installer (or pass `--ref`), and pass `--ref` to `pc update` (it also reads `PHONECLUSTER_REF`). A ref is a tag, a commit id on one of `origin`'s branches or tags, or a branch of `origin`; branches print a warning because they move. A ref of 7 to 64 hex digits always means a commit id: if a tag or branch with that name points somewhere else, the update is refused, so nobody can redirect your pin by pushing such a tag. The plain one-liner still downloads `install.sh` itself from `main`, so fetch the installer from the tag too:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/v1.2.3/install.sh | PHONECLUSTER_REF=v1.2.3 bash
  pc update --ref v1.2.3 --sync
  ```
- **Checks before switching.** If one fails, the checkout is left as it was:
  - A signed tag must pass `git tag -v`, and a signed commit `git verify-commit`.
  - An unsigned ref must be a fast-forward of what is installed. The incoming commits and a diff summary are printed first. Rewritten history and moves back to an older unsigned release are refused.
  - A release tag that moved on GitHub is refused, and so are local edits to tracked files.
- **Review first:** `pc update --dry-run` fetches, verifies and lists the incoming commits without switching.
- **Require signatures:** import the maintainer's public key (`gpg --import`, or `git -C ~/phonecluster config gpg.ssh.allowedSignersFile <file>` for SSH signatures), then set `PHONECLUSTER_REQUIRE_SIGNED=1` or pass `--require-signed`. Unsigned refs are then refused too.

The checkout ends on a detached `HEAD` at the verified commit. [Setup Guide §6](docs/SETUP_GUIDE.md#6-updating-safely) covers rollback and troubleshooting.

### Cutting a release (maintainers)

1. Bump `version` in `pyproject.toml` and `__version__` in `phonecluster/__init__.py` to the same `MAJOR.MINOR.PATCH`, and merge to `main`.
2. The [Release workflow](.github/workflows/release.yml) runs the Python CI suite and all registered ARM64 app/tier checks, then tags that commit `vX.Y.Z` and publishes a GitHub release. Phones get it on their next `pc update`.
3. **Signed releases:** set the repository variable `RELEASE_TAGGING=manual` (Settings → Secrets and variables → Actions → Variables) so the workflow never creates unsigned tags. After the bump is on `main`, sign and push the tag yourself; the workflow tests and publishes it:
   ```bash
   git tag -s v1.2.3 -m "PhoneCluster 1.2.3" <bump-commit>
   git push origin v1.2.3
   ```

To publish the current version without bumping it (for example the first release, `v0.1.0`), run the workflow by hand: Actions → Release → Run workflow.

---

## Documentation

- **[Security Architecture & Pairing Protocol](docs/SECURITY.md)** — Threat model, 2048-bit DH + PIN pairing, per-node token isolation, pinned TLS for Master ↔ worker traffic, stealth LAN posture, and shared Wi-Fi lockdown.
- **[Complete Step-by-Step Setup Guide](docs/SETUP_GUIDE.md)** — Android settings, ADB fleet setup, secure pairing, and troubleshooting.
- **[Ubuntu Touch & Snap Docker Guide](docs/UBUNTU_TOUCH_DOCKER.md)** — Clustering two Ubuntu Touch (UBports) phones with Docker via Snap, read-only rootfs `systemd --user` services, `repowerd` wake-locks, and optional Docker Swarm.
- **[USB 3.0 Hub Routing Guide (Zero Wi-Fi)](docs/USB_HUB_ROUTING.md)** — Connecting 2–6+ phones through one powered USB 3.0 hub via zero-root ADB Peer Mesh or Layer-3 `/30` RNDIS subnets (eliminating `10.15.19.82` / `192.168.42.x` collisions).
- **[Debian 13 & Docker Upgrade Guide](docs/DEBIAN13_AND_DOCKER.md)** — Upgrading to Tier 2 rooted Debian 13 ARM64 chroot, ACC battery protection, Home Assistant, and Tier 3 Docker/Droidspaces.
- **[Workloads & Automation Cookbook](docs/WORKLOADS.md)** — Recipes for Parallel Python/Bash, `distcc` Compiler PC, Local AI (`llama.cpp`), OpenMPI, and Home Assistant smart-plug battery protection.
- **[REST & Discovery API Reference](docs/API.md)** — Worker endpoints, Dashboard API, and UDP LAN discovery schema.

---

## 24/7 Battery Safety Warning

Never leave aging smartphone lithium-polymer batteries plugged in at **100% charge continuously 24/7** — continuous float charging accelerates gas swelling ("spicy pillows") and fire risk.
- **Unrooted (Tier 1):** Set `safety.battery_webhook_url` in `config/cluster.json` to trigger a Home Assistant automation or Wi-Fi smart plug that cycles power between **45% and 60%**.
- **Rooted (Tier 2/3):** Install the [`vr-25/acc`](https://github.com/vr-25/acc) Magisk module and run `acc -s pc=60 rc=55 mcv=3900 mcc=500`.
- **Cooling:** Stand phones **vertically with airflow gaps** — never stack them flat.

---

## Development & Tests

```bash
python3 -W error -m unittest discover -s tests -v
sh tests/check_shell_syntax.sh
```

Real-container checks are opt-in because they pull images. They deploy catalog apps through the worker's own code, with Docker or rootless Podman, and check that each app starts, writes its data folder, accepts its generated login and refuses default logins and open setup pages. On ARM64, pull requests run the registered checks affected by the changes. The weekly run covers every registered app and tier. [`tests/container_apps.py`](tests/container_apps.py) lists the options and the checks for each app.

```bash
PHONECLUSTER_CONTAINER_TESTS=1 python3 -m unittest discover -s tests -p test_container_apps.py -v
PHONECLUSTER_CONTAINER_TESTS=1 PHONECLUSTER_CONTAINER_APPS=filebrowser,navidrome PHONECLUSTER_CONTAINER_TIERS=3,2 \
  python3 -m unittest discover -s tests -p test_container_apps.py -v
python3 tests/container_apps.py run vaultwarden
```

### Repository Description & Suggested GitHub Topics

- **Short Description (for GitHub About):** `Zero-dependency Master-Worker orchestrator turning spare Android, Debian, and Ubuntu Touch phones into a thermally safe, pinned-TLS local compute & self-hosted app cluster.`
- **Suggested GitHub Topics:** `homelab`, `self-hosted`, `arm64`, `android-cluster`, `ubuntu-touch`, `termux`, `raspberry-pi`, `docker`, `zero-dependencies`, `python`, `edge-computing`, `tls`

## License

[MIT](LICENSE)
