# Changelog

All notable changes to PhoneCluster are documented in this file.

## [1.0.0-rc] — v1.0 Master Upgrade (`swarm/v1-master-upgrade`)

### Added
- **Wave 0.5 (Upstream Drift & Source Allowlists):**
  - Report-only upstream pin update checker (`pc apps check-updates`, `phonecluster/pin_updates.py`).
  - Per-port source IP/CIDR allowlists (`allow_from`, `phonecluster/allowfrom.py`) with IPv4-mapped IPv6 (`::ffff:`) canonicalization across Tier 3 Docker and Master Ingress.
- **Wave 1 (Daily-Driver Observability & Phone-Native Hardware Powers):**
  - Merged time-sorted cluster log stream (`pc logs --all --follow`, `/api/logs/{recent,stream}`) with bounded RAM ring buffer, secret redaction, max-4 SSE client cap, and instant shutdown exit (`phonecluster/log_stream.py`).
  - Live cluster wattage, rolling Wh/day, and estimated monthly energy cost (`pc power`, `/api/power`) reusing `battery_guard.extract_battery_details()` + LAN-SSRF-validated Shelly/Tasmota/HA smart-plug support (`phonecluster/power.py`).
  - Zero-config SSH & Tier 2 chroot helper (`pc ssh --write-ssh-config`, `--via-master`, `--chroot`) with strict injection validation (`phonecluster/ssh_helper.py`).
  - Wear-capped hardware benchmark & thermal soak suite (`pc bench`, `phonecluster/bench.py`).
  - Backup integrity verifier (SHA-256, tar traversal guard, SQLite `PRAGMA integrity_check`, `PCENC1` decryption) and zero-secret-in-argv `rclone`/`sftp` off-site sync (`pc backup verify|sync`, `phonecluster/backup_verify.py`).
  - Built-in UPS blackout shedding + worker autonomous low-battery guard (`pc ups`, `phonecluster/ups_guard.py`).
  - Master-driven smart-plug / `uhubctl` 45–60% battery hysteresis (`pc charge-loop`, `phonecluster/charge_loop.py`) with `UsbFreezeWatchdog` off-guard and `SO_PEERCRED` socket actions.
  - Anti-flap cellular emergency WAN failover with metered data cap & auto-update deferral (`pc wan-failover`, `phonecluster/wan_failover.py`).
  - Opt-in phone sensor bridges (POSIX camera/OLED HUD + stdlib IMU bridge in `scripts/sensors/`, `phonecluster/phone_sensors.py`) and lock-aware ADB RNDIS recovery hook (`phonecluster/adb_rndis_hook.py`).
- **Wave 2 (Cluster Resilience, Friendly HTTPS/Forward-Auth/PWA & Multi-Platform Tiers):**
  - Encrypted `secret://<name>` vault (`pc secrets`, `phonecluster/secrets_store.py`) with Snap-safe bare `-e KEY` + subprocess `env=` injection, Tier 2 tmpfs ephemeral secrets, reboot `needs_secret_hydration` reconciliation, and Tier 3 container recreation on rotation.
  - Coolest-node thermal-aware cluster cron (`pc cron`, `phonecluster/cluster_cron.py`) enforcing CLI-only arbitrary commands and Web UI built-in maintenance jobs only.
  - Passive Warm Standby Master (`pc master standby|promote`, `phonecluster/master_standby.py`) with `0600` pre-shared key, HMAC-before-replace atomic sync, and `--switch-to-wifi` promotion.
  - Stack `depends_on_health` topological ordering and `anti_affinity` placement (`phonecluster/scheduling_rules.py`) preserving two-step recoverable app moves.
  - Offline local failure-injection harness (`pc chaos`, `phonecluster/chaos.py`).
  - SNI-DoS-safe friendly HTTPS hostname routing on reserved unprivileged port `9443` (`phonecluster/ingress_hostname.py`), isolated host-only `__Host-pc_app_auth` forward-auth cookies with streaming & WebSocket `101` passthrough (`phonecluster/forward_auth.py`), and 100% offline LAN mobile PWA assets with network-only API Service Worker (`phonecluster/pwa_assets.py`).
  - Mixed `arm64`/`amd64` platform detection (`phonecluster/platform_detect.py`), Android 16 AVF Tier `2b` setup (`scripts/08_android16_avf_setup.sh`), and strict POSIX `#!/bin/sh` postmarketOS/Nura OpenRC Tier `3p` setup (`scripts/09_postmarketos_node_setup.sh`).
- **Wave 3 (25 Zero-Overlap Lightweight ARM64 Profiles — 101 Total):**
  - Infra/Auth/Maker (12): `unbound-dns` (`5335/tcp+udp`), `victoria-metrics`, `restic-rest-server`, `pocketbase`, `homepage-portal` (+ `phonecluster/homepage_sync.py`), `pocket-id` (v2), `tinyauth` (v5), `woodpecker-agent`, `esphome-builder`, `openscad-render-farm`, `it-tools`, `netalertx` (Tier 2 opt-in).
  - Homelab/Knowledge/Productivity (13): `searxng`, `vikunja`, `kavita`, `radicale`, `miniflux`, `actual-budget`, `mealie`, `audiobookshelf`, `obsidian-livesync` (+ `scripts/apps/obsidian_livesync_init.sh`), `nocodb`, `changedetection`, `pairdrop`, `excalidraw`.

### Fixed
- Exposed `IngressManager.ca_dir` property backed by `_ca_dir` for Dashboard CA status/Caddyfile endpoints.
- Added clean half-close drain on HTTP `400`/`431` responses in hostname proxy to avoid TCP `RST` on oversized headers.
- Added `RuntimeError` guard around Tier 2 tmpfs secret cleanup on environments without a tmpfs `$XDG_RUNTIME_DIR`.
