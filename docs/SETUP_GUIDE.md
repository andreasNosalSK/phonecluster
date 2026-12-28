# Complete Setup Guide (Android 7+, Ubuntu Touch & Linux)

> **New here?** Start with **[Set Up a Phone](PHONES.md)**: one page with every phone type, step by step. This page is the detailed reference.

## 0. Add a Phone in 2 Minutes

### Master (once)

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --master --non-interactive --service
pc add
```

The installer creates `config/cluster.json` with this machine's LAN address and a fresh secret token, keeps the
dashboard running 24/7 (`--service`, asks for sudo once) and ends by showing the dashboard address. `pc add` then sets
up the phones plugged in over USB or Wireless debugging, or opens Wi-Fi pairing; the options below are the same steps
by hand. Reserve a fixed DHCP address for the Master and every phone in your router.

On a new unattended installation, add `--node-id pi-main` to choose a custom Master ID.
Reinstalling keeps the existing config and token. To remove PhoneCluster again, see [Uninstall PhoneCluster](UNINSTALL.md). Run `pc add --no-pair` for instructions
only. This preview skips discovery, device setup and pairing, even with an explicit target.
Native workers choose CPUs from their allowed affinity mask. When the OS cannot report
the mask they inherit the current affinity. Pinning limits placement, not CPU time.

### Option A: one command over ADB (USB cable or Wireless debugging)

```bash
pc adb setup
```

This sets up every attached phone in turn and prints progress for each:

1. **Finds the phones.** It uses USB, or Android 11+ Wireless debugging after `pc adb pair <ip>:<pair-port>` (it asks for the 6-digit code) and `pc adb connect <ip>:<port>`.
2. **Identifies the OS** and picks the method:
   | Phone | Method | Starts again on boot with |
   | :--- | :--- | :--- |
   | Android (rooted or not) | Termux. Missing Termux, Termux:Boot and Termux:API apps are installed from checksum-verified GitHub release builds, or from `--apk-dir`. The Phantom Process Killer and Doze are switched off over ADB | Termux:Boot (opened once for you) |
   | Rooted Android with a Debian chroot (`/data/local/debian`) | Inside the chroot as root (`--tier 2`, or automatic when one is found; `--no-chroot` to skip it) | Magisk `service.d` hook |
   | Ubuntu Touch | `adb shell` as the phone user | `systemd --user` |
3. **Installs the Master's own PhoneCluster version** on the phone. Termux downloads it through `adb reverse`; other phones get it with `adb push`. The phone checks its SHA-256 first.
4. **Pairs the phone** over Wi-Fi with a new 6-digit PIN for that phone. The phone pins the Master's key fingerprint; the Master pins the phone's TLS certificate and gives it its own token. The PIN never appears in a URL or on a command line. Termux gets it typed into a hidden prompt; other phones get it on the setup script's input.
5. **Starts the worker** and checks it answers over pinned TLS.

Keep each phone unlocked with the screen on while it runs (Termux needs the screen to receive the typed command). Running it again is always safe: working phones are skipped, and broken ones are repaired under the same node ID. Useful flags: `--serial X` (one phone), `--dry-run` (just identify and plan), `--force` (redo a working phone), `--upgrade` (also `pkg upgrade`), `--json`.

Before running it, on Android: enable **Developer options → USB debugging** and tap **Allow** on the phone. On Android 14+, also enable **Disable child process restrictions**. On Xiaomi/MIUI, enable **USB debugging (Security settings)** and **Autostart** for Termux. On Ubuntu Touch, enable **Developer mode**.

### Option B: no cable, one command on the phone

On the Master run `pc pair`. It prints a **join code** such as `192.168.1.20:8767/A4F2-91C8` and a **6-digit PIN**. On the new phone (Termux, Ubuntu Touch, or any Linux):

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --join 192.168.1.20:8767/A4F2-91C8
# already installed?  pc join 192.168.1.20:8767/A4F2-91C8
```

Type the PIN when asked. A fresh phone installs for several minutes first; if the 2-minute window has closed by then, run `pc pair` again and type the new code on the phone. The code carries the Master's fingerprint, so the phone refuses an impostor before it sends anything derived from the PIN. Auto-start on boot is set up the same way as in option A; on Android, open the **Termux:Boot** app once yourself.

Plain Linux phones and boards (postmarketOS, Mobian, Droidian, Raspberry Pi) usually have no ADB: set them up over SSH with `pc ssh-setup user@<phone-ip>`, or use option B.

### Check and fix

```bash
pc adb list   # attached phones, their OS, and the node each one became
pc doctor     # per-worker checks: offline workers get a fix that matches how they were set up,
              # and phones on ADB that are not in the cluster yet are listed with "pc adb setup"
```

| Symptom | Fix |
| :--- | :--- |
| `unauthorized` in `pc adb list` | Unlock the phone, tap **Allow USB debugging** (tick *Always allow*) |
| "Termux did not run the setup command" | Open Termux once and wait for its first-start install, keep the screen on, re-run |
| "The phone is not on Wi-Fi" | Join the Master's Wi-Fi, re-run |
| Worker offline after a reboot | Termux: open **Termux:Boot** once and set Battery to *Unrestricted*; then `pc adb setup` again |

---

## First Real-Phone Test

Do this once when the first phones are in the cluster, and again after big changes (a new phone,
a `pc update`, a new router). It takes a few minutes.

**1. Add the phones** (on the Master, phones attached by USB or Wireless debugging, screens on and unlocked):

```bash
pc adb setup          # installs, pairs (pinned TLS + per-phone token) and starts each phone's worker
pc adb list           # every phone should show the node ID it became
```

**2. Preview the self-test.** It only reads: health over pinned TLS, versions, backup folders.

```bash
pc selftest --dry-run
```

**3. Run it:**

```bash
pc selftest                   # every node
pc selftest --node node1      # or one phone (repeat --node for several)
pc selftest --reboot-test     # also restart one worker's daemon and check it comes back
```

Each step prints `PASS`, `FAIL` (with a `fix:` line) or `SKIP`, and the command exits 0 only when nothing failed. For example, with two worker phones:

```text
PhoneCluster 0.2.0 self-test (live) on all 3 node(s)
PASS  Node answers (pinned TLS, version) [node0]: same-device loopback, version 0.2.0, 11 ms
PASS  Node answers (pinned TLS, version) [node1]: pinned TLS, version 0.2.0, 14 ms
PASS  Node answers (pinned TLS, version) [node2]: pinned TLS, version 0.2.0, 12 ms
PASS  Test app via ingress [node1]: tier1_termux on port 18799 answered through a Master ingress relay
PASS  Test app via ingress [node2]: tier1_termux on port 18799 answered through a Master ingress relay
PASS  Job round trip [node0]: echo job ran and its output came back
PASS  Job round trip [node1]: echo job ran and its output came back
PASS  Job round trip [node2]: echo job ran and its output came back
PASS  Test app removed [node1]: removed with its data folder
PASS  Test app removed [node2]: removed with its data folder
PASS  Backups writable [master]: ~/.local/share/phonecluster/backups/pre-update: a test file was written and deleted, 17791 MB free
PASS  Backups writable [node1]: ~/.phonecluster/backups/pre-update: writable, 2210 MB free
PASS  Backups writable [node2]: ~/.phonecluster/backups/pre-update: writable, 1874 MB free

Self-test PASSED: 13 passed, 0 failed, 0 skipped in 2.3s
```

What each step checks:

| Step | Checks | Typical fix it prints |
| :--- | :--- | :--- |
| Node answers | `/health` over the **pinned** TLS certificate with the phone's own token, and the same PhoneCluster version as the Master | `pc tls pin <node> --from-probe`, `pc sync --node <node>`, re-pair |
| Test app via ingress | A throwaway echo service (`pc-selftest`, port 18799, `--app-port` to change) is deployed to each worker and must answer a random path through the Master's ingress relay | Phone too hot / low on RAM, port in use, Docker not usable |
| Job round trip | `echo <random token>` runs on every node and the token comes back | `pc status` (hot, busy or cordoned phone) |
| Worker restart (`--reboot-test`) | One worker's daemon is restarted with `pc sync --node` (SSH); it must come back as a new process, with its services running and the test app answering again | `pc ssh <node>`, Termux:Boot |
| Test app removed | The test app is removed from every phone it reached, also after a failure or Ctrl-C | `pc selftest --cleanup --node <node>` |
| Backups writable | The Master writes and deletes a small file in its backup folder; each phone reports a writable folder with free space | `pc auto-update config --master-backup-dir/--worker-backup-dir` |

It is safe on a running cluster: apart from the `pc-selftest` service (always removed) it changes
nothing. `cluster.json`, app records and your ingress routes are never written; the relay it uses
listens on 127.0.0.1 only, for the few seconds of the test. Add `--json` for a machine-readable report.

---

## Advanced: USB Transport and Tier 2 Install (`pc onboard`)

`pc onboard` covers the cases `pc adb setup` leaves out: workers that talk to the Master over the USB cable itself (ADB peer mesh or Layer-3 RNDIS), installing a Debian 13 chroot, ACC battery limits and reboot verification. Run it straight from your Master:

1. Walk through the 1-page **[Android Pre-Flight Checklist](ANDROID_PREFLIGHT.md)** (or the full **[Android Beginner Guide](ANDROID_BEGINNER_GUIDE.md)** if you are unlocking/rooting/flashing a phone for the first time, plus **[Tested Hardware Playbook](DEVICES.md)** for device-specific notes).
2. Plug the phone into your Master over USB and run:
   ```bash
   pc onboard usb --dry-run                 # Preview full 8-stage plan
   pc onboard usb --verify-reboot           # Onboard + 5-layer hands-free reboot verification
   pc onboard dual --wifi-host 192.168.1.50 # Dual-Plane (USB control + 5 GHz Wi-Fi data)
   pc onboard --repair usb1                 # Resume/fix an interrupted onboarding
   pc onboard --upgrade-tier2 usb1          # Upgrade rooted Termux phone to Debian 13 ARM64 chroot
   pc node remove usb1 --purge-udev         # Cleanly remove a node & clean up udev rules
   ```
   *(Or run the thin wrapper `./scripts/onboard_device.sh usb --verify-reboot`.)*

If you prefer the manual Wi-Fi / legacy step-by-step setup (e.g., no USB cable available), follow Sections 1–5 below.

---

## 1. Install the 3 Core Android Apps (From the EXACT Same Source)

On **every** phone, install these three free apps from **F-Droid** (recommended) or all three from **GitHub Releases**:

1. **Termux** — native ARM64 Linux shell & package manager
2. **Termux:Boot** — launches your cluster daemon automatically on reboot
3. **Termux:API** — reads battery level & temperature without root

> **Critical rule:** Never install Termux from Google Play, and never mix F-Droid with GitHub/Play builds — signature mismatches silently break `Termux:API` and `Termux:Boot`.

After installing on each phone:
- Open **Termux:Boot** once manually (registers its Android boot receiver).
- Go to **Settings → Apps → Battery Optimization** and set **Unrestricted** for **Termux**, **Termux:Boot**, and **Termux:API**.
- On **Xiaomi / MIUI**: search Settings for **Background autostart** and enable it for **Termux** and **Termux:Boot**.

---

## 2. One-Click ADB Fleet Prep (From Your PC)

Enable **Developer Options → USB Debugging** on each phone, connect them to your PC (one by one or all at once via USB hub), and run:

```bash
./scripts/setup_all_via_adb.sh
```

What this script automates for you:
- Reads each phone's model, codename, Android version, RAM, and Wi-Fi IP.
- Automatically ranks your best **Master phone (`node0`)** — preferring higher RAM and faster UFS flash over slower eMMC devices (like Redmi Note 9 `merlin`).
- Applies the **Phantom Process Killer** fix:
  - **Android 7–11:** not affected.
  - **Android 12:** runs `set_sync_disabled_for_tests persistent` first, then `max_phantom_processes 2147483647`.
  - **Android 13:** sets `settings_enable_monitor_phantom_procs false`.
  - **Android 14+:** reminds you to enable *Developer Options → Disable child process restrictions*.
- Whitelists Termux apps from Android Doze (`dumpsys deviceidle whitelist`).
- Bonus: if you place the 3 F-Droid `.apk` files in an `./apks/` folder before running, it installs them automatically onto every connected phone!
- Generates `config/cluster.json` with a fresh random `auth_token`.

**Reboot each phone** after running the script so the Phantom Process Killer setting takes effect, and reserve their Wi-Fi IPs as **static DHCP leases** in your router.

---

## 3. One-Line Termux Install on Each Phone

Open Termux on each phone and run:

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash
```

The installer:
- Clones PhoneCluster into `~/phonecluster` and checks out the newest verified `vX.Y.Z` release, or updates an existing checkout the same way (see [Updating Safely](#6-updating-safely)). No repository file is checked out before the chosen ref passes its checks.
- Installs `openssh`, `termux-api`, `python`, `jq`, `tmux`, `git` (pass `--with-compute` for `clang`, `cmake`, `distcc`, `openmpi`, `htop`).
- Creates global `phonecluster` and short `pc` commands in PATH.
- Starts `sshd` on port `8022` and sets up `~/.termux/boot/00-start-cluster.sh` (with `termux-wake-lock`).
- Offers to run `pc wizard` on your Master phone.

**Pin the release (recommended).** Install the same reviewed version on every phone by fetching the installer from that tag and pinning the code to it. Replace `v1.2.3` with a tag from the Releases page:

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/v1.2.3/install.sh | PHONECLUSTER_REF=v1.2.3 bash
```

`PHONECLUSTER_REF` (or `--ref`) also accepts a commit id. A ref of 7 to 64 hex digits is always read as a commit id, never as a tag or branch of that name. Until the first release is published, the plain one-liner uses the tip of `main` and prints a `WARNING`; pin a commit you have reviewed with `PHONECLUSTER_REF=<commit>` to avoid that.

---

## 4. Sync & Verify Your Cluster

Copy your generated `config/cluster.json` to the Master phone or run `pc wizard` there to discover workers. Preview the first worker, then deploy to that worker from the Master.

```bash
# Use the worker ID shown by pc status
pc sync --node-id node1 --dry-run
pc sync --node-id node1 --setup-keys

# Run automated diagnostics
pc doctor

# Check unified "one PC" resources (add --watch for live refresh)
pc status --watch

# Print your auth_token to unlock controls in the browser
pc token

# Start the accessible Web Control Center
pc dashboard
```

The preview lists the selected endpoints and planned restart. Sync stages and verifies the received code archive before extracting it. It works on up to four phones at once and reports them one after another; if one fails, the phones already started are finished and no more are started. Verify the canary's health and run a small job before syncing more workers. Repeat `--node-id` to select several nodes or use `--skip-node` with the local controller ID for a fleet sync.

Open `http://<master-phone-ip>:8080` in any browser on your Wi-Fi! Paste your token from `pc token` into the top bar and click **Unlock** (check **Remember** if you're on your own personal device).

---

## 5. Adding Another Phone Anytime (15 Seconds — Secure Auto-Search!)

Shortest path: `pc adb setup` with the phone attached, or `pc pair` and then `pc join <code>` on the phone (see [section 0](#0-add-a-phone-in-2-minutes)). The steps below are the same pairing done by hand.

PhoneCluster stays **completely silent on Wi-Fi** by default so strangers cannot discover or join your cluster. To add another Android phone safely:

1. **On your Master phone:** Open a temporary 2-minute Pairing Window:
   - In the Web Control Center → **6. Phones, Safety & Doctor** → click **Open Pairing Window (2 min)**, OR run `pc pair` in terminal.
   - Note the **6-digit PIN** (e.g. `482-917`) and **Master Fingerprint** (`A4F2-91C8`).
2. **On the new phone (Termux):** Run the one-line installer (or `pc join` if already installed):
   ```bash
   curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash
   ```
   Choose **2) Worker phone** → accept **Auto-search Wi-Fi for your Master phone** → verify the fingerprint → type the **6-digit PIN**.
3. **Done!** Under the hood, PhoneCluster runs a 2048-bit Diffie-Hellman encrypted exchange, verifies mutual PIN proofs, mints a **unique least-privilege token** just for that phone, saves its `0600` config, sets up Termux:Boot, starts the worker daemon, and immediately closes the pairing window!

*(If your router blocks Wi-Fi broadcast or you're pairing over Tailscale, run `pc join --master <master-ip>:8080` or `:8767` instead.)*

---

## 6. Updating Safely

Update the Master phone, then push the same code to the workers:

```bash
pc update --dry-run     # fetch, verify and list the incoming commits without switching
pc update --sync        # switch to the newest release, then sync it to the workers
pc update --ref v1.2.3  # or a specific tag or commit id (also read from PHONECLUSTER_REF)
```

Before switching, PhoneCluster:
- verifies a signed tag with `git tag -v` and a signed commit with `git verify-commit`, and refuses an invalid signature;
- treats a signature from a key the phone does not trust (for example GitHub's key on commits merged on github.com) like no signature, with a warning;
- for an unsigned ref, allows only a fast-forward of what is installed, and prints the incoming commits and a diff summary first;
- refuses a release tag that moved on GitHub, and a checkout with local edits to tracked files.

If a check fails, the checkout is left as it was and `pc update` exits with an error. Re-running the installer on an installed phone updates it the same way. When that update is refused, the installer keeps the current version and finishes the install. If you set `PHONECLUSTER_REF` or required signatures, it stops with an error instead.

If your checkout is already ahead of the newest release (for example it was installed from `main` before releases existed), `pc update` leaves it in place. It moves to the next release that includes your commit.

**Require signed releases.** Releases are `vX.Y.Z` tags signed with the maintainer's own key
(see [release keys](release-keys/README.md)). Trust that key once on each phone, after comparing
its fingerprint with the one the maintainer published:

```bash
pc update trust-key https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/docs/release-keys/maintainer.pub \
  --fingerprint SHA256:<published fingerprint> --require-signed
pc update            # moves to the newest verified release
pc update status     # "SIGNED release vX.Y.Z" or "UNSIGNED commit ..." (pc doctor shows the same)
```

`--require-signed` is stored in the checkout (`pc update require-signed on|off`); `pc update` and
re-runs of `install.sh` then install a ref only when a trusted key verifies it. Unsigned refs and
refs signed by other keys (including GitHub's merge key) are refused. Without it, those are
treated as unsigned and must fast-forward the current checkout. `PHONECLUSTER_REQUIRE_SIGNED=1`
or `--require-signed` turn the requirement on for one run.

**Rolling back.** A signed older release can be selected with `pc update --ref <tag>`. Moving back to an older *unsigned* release is refused automatically. Review it, switch by hand, then sync:

```bash
git -C ~/phonecluster checkout --detach v1.2.2
pc sync
```

---

## Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Background jobs die with `[Process completed (signal 9)]` | Android 12+ Phantom Process Killer | Re-run `./scripts/01_adb_prep.sh` and **reboot** the phone. |
| `termux-battery-status` hangs or times out | Termux and Termux:API installed from different stores, or Battery Optimization enabled | Uninstall both and reinstall all 3 apps from F-Droid; set Battery Optimization to Unrestricted. |
| `pc discover` finds 0 phones | Router AP/Client Isolation enabled, or worker daemons not running | Disable AP Isolation in router Wi-Fi settings, or enter static phone IPs manually in `pc wizard`. |
| Phone shows `PAUSED (overheated)` | Temperature reached `40.0 °C` | Stand phones vertically with air gaps. Running jobs continue. The worker accepts new jobs again at `37.0 °C`. |
| `HTTP 401 unauthorized` | The worker's local credential differs from its entry on the Master. | Run `pc sync` on the Master. If it reports shared or missing credentials, follow the [credential migration steps](SECURITY.md#migrating-a-cluster-that-used-shared-credentials). |
| `WARNING: No PhoneCluster release tags (vX.Y.Z) exist yet` | No release has been published, so the installer used the tip of `main` | Expected until the first release. Pin a commit you reviewed with `PHONECLUSTER_REF=<commit>`. `pc update status` shows "UNSIGNED commit" until then. |
| Update refused: `not a fast-forward of the current checkout` | `origin`'s history was rewritten, or the ref is an older unsigned release | Ask the maintainer what changed. To go back on purpose, see **Rolling back** in [section 6](#6-updating-safely). |
| Update refused: `could not be verified against a trusted key` | Signed releases are required (`--require-signed`), and the release is signed by a key this phone does not trust | Trust the maintainer's key with `pc update trust-key` ([section 6](#6-updating-safely)). Do not work around the check. |
| Update refused: `signature ... is invalid` | The commit or tag was changed after it was signed, or its key was revoked | Do not install it; check the repository on GitHub. |
| Update refused: `refusing the ambiguous ref` | A tag or branch named like the commit id you pinned points to a different commit | Treat it as tampering and ask the maintainer. Do not delete the tag to get past the check; pin a commit or signed release you have reviewed. |
| Update refused: `origin moved a release tag` | A published tag was changed on GitHub | Ask the maintainer. Delete the local tag (`git -C ~/phonecluster tag -d <tag>`) only once you trust the new one. |
| Update refused: `has local changes to tracked files` | Files in `~/phonecluster` were edited, or a Master on another version synced its code over this checkout | Discard the edits (`git -C ~/phonecluster checkout -- .`) or keep updating this phone from the Master with `pc sync`. |

## Zero-Trust Auto-Updates & Profile Backup Save Locations

PhoneCluster includes an opt-in **Zero-Trust Canary Auto-Updater** and **Persistent Profile Vault** so updates never break running apps like `homestack`, `minecraft-paper`, or custom profiles in `apps/custom/`.

### 1. Choose Your Profile Save Location
Configure where pre-update and manual snapshots are stored (`both` default, `master`, `worker`, or `storage_node`):

```bash
# Default: store snapshots on BOTH Master and each Worker phone
pc auto-update config --backup-target both \
  --master-backup-dir ~/.phonecluster/backups \
  --worker-backup-dir ~/.phonecluster/backups

# Test path safety, writability, and free disk space before enabling
pc auto-update probe-backup ~/.phonecluster/backups --role master

# Optional: store on a dedicated cluster storage worker
pc auto-update config --backup-target storage_node --backup-storage-node node2

# Manual backup, listing, and verified restore anytime
pc apps backup
pc apps backups
pc apps restore <snapshot_id>
```

### 2. Enable Signed-Tag Canary Auto-Updates (Opt-In)
```bash
# Point to an external OpenSSH allowed_signers file (chmod 600, outside repo)
pc auto-update config --enable --schedule daily --window 02:00-05:00 \
  --require-signed-tags --allowed-signers /etc/phonecluster/allowed_signers \
  --canary-node node1

# Preview without applying changes
pc auto-update run --dry-run

# Install rootless user systemd timer (recommended)
pc auto-update install-timer --schedule daily

# Or hardened non-root system timer + APT post-upgrade hook (Raspberry Pi / Debian Master)
sudo bash scripts/install_autoupdate_timer.sh --system --user-account pi --schedule daily
sudo bash scripts/install_apt_hook.sh --user-account pi
```

### 3. Manage in the Web Control Center
Turn on dashboard login (`pc dashboard-login on`, or start the dashboard with `--require-auth`) to unlock Auto-Update and the Profile Backup Vault (**Settings**) and Alerts, Node Cordon/Drain and Stack controls (**Advanced tools → Phones & alerts**):

```bash
pc dashboard --require-auth
```

---

## 24/7 Operations Pack (Alerts, Battery Guard, Encrypted Vault, Cluster-as-Code & Router/VPN)

### 1. Push Alerts & Dead-Man's Switch (`pc alerts`)
PhoneCluster includes a zero-dependency alerting engine supporting `ntfy` (remote or self-hosted `ntfy-alerts` profile), Telegram Bot API, Discord webhooks, generic HMAC-SHA256 JSON webhooks, and a dead-man's switch heartbeat (`Healthchecks.io` / `Uptime Kuma`):

```bash
pc alerts enable \
  --ntfy-url https://ntfy.sh/my-phonecluster \
  --deadman-url https://hc-ping.com/<uuid> \
  --min-severity warning --cooldown 300
pc alerts test
pc alerts history
```

With the self-hosted `ntfy-alerts` app, alerts need its publish token: `pc alerts config --ntfy-url http://<phone>:8094/<ALERTS_TOPIC> --ntfy-token <NTFY_ALERTS_TOKEN>`, both from `pc apps credentials ntfy-alerts`. Subscribe in the ntfy phone app with the `NTFY_ADMIN_USER` login.

Alerts automatically trigger on node offline/recovered transitions, thermal throttle/auto-pause, battery swell-risk / critical discharge, USB freeze watchdog actions, and canary auto-update failures/rollbacks.

### 2. Battery Swell-Risk Guard & Node Cordon / Drain (`pc node`)
Worker `/health` reports Linux `/sys/class/power_supply/battery/` voltage (`voltage_mv`), current (`current_ma`), cycle count, and capacity wear (`wear_pct`). The Master detects unhealthy kernel battery states, charging over-temperature (`>= 42°C` while `CHARGING`), sustained high float voltage (`>= 4250 mV` for `> 12h` at `>= 95%`), and critical discharge (`<= 15%` while discharging), firing alerts, triggering `safety.battery_webhook_url`, and optionally auto-cordoning the node.

```bash
pc node cordon node1 --reason "swapping cable"
pc node drain node1 --dry-run          # preview managed app migrations
pc node drain node1 --target node2     # cordon and move eligible apps
pc node uncordon node1
```

#### Moving Home Assistant or another app with persistent data

Sync the updated worker code to both phones and let the workers restart. The example moves Home Assistant from `node1` to `node2`. Substitute your node IDs. The master records the saved placement and the app's public port throughout the move.

```bash
pc apps move homeassistant --from-node node1 --to node2 --dry-run
pc apps move homeassistant --from-node node1 --to node2 --prepare
```

Preparation registers a stopped destination. The source continues serving its existing routes. Supply any custom credential overrides again at preparation with `--env KEY=VALUE`. The master retains ordinary environment settings and regenerates its own managed credentials from the cluster key. A move uses the source worker's effective port mappings.

1. Make an application-consistent backup. For a live database or an app that controls devices, stop writes and quiesce the old instance before the final backup or starting the restored copy. For a supervised Home Assistant instance you can use `pc apps stop homeassistant --node node1`.
2. Transfer and restore the app data using the method appropriate to the app and adapters. For the built-in Home Assistant profile the Tier 3 container's `/config` mount is under `~/phonecluster/docker-data/homeassistant/config` on the worker by default. Tier 2 uses `/srv/phonecluster/homeassistant/config` inside Debian. Preserve file ownership and include the hidden `.storage` directory when restoring a config directory. Adapt USB device assignments and node-specific settings as needed.
3. If you want to inspect the restored app before switching traffic, run `pc apps start homeassistant --node node2` and check its worker address. Then run `pc apps move homeassistant --finish`. Finish starts a still-staged destination, checks its service status, its declared TCP health port and enabled app-owned TCP route targets, and switches the saved routes together. Normal cleanup retains the source data.

A running dashboard switches the ports by itself, and the source is then removed. When the CLI still reports `awaiting_ingress`, a port could not be confirmed and the source is still registered. Click **Reload Config from Disk** in the running dashboard, or restart the separately running `pc ingress serve` process. Repoint any untagged manual route listed for verification. Check the original public address for a known restored entity or setting, then run `pc apps remove homeassistant --node node1`. UDP protocols and application contents require an application-level check. Existing TCP sessions can remain connected to their original upstream until they close.

If a destination check fails, correct the reported problem and retry `--finish`. Before routes have switched, cancel with `pc apps move homeassistant --cancel` and restart the old service if you stopped it. A retry or cancellation is tied to the staged instance's deployment ID. After a successful cutover with a source cleanup error, inspect the old worker and retry the node-specific removal shown by the CLI.

Profiles declaring Docker data mounts require the explicit restore steps by default. Custom profiles can set `"move_requires_restore": true` for native data and `false` for a disposable deployment. `pc node drain` and `pc stack apply` report apps that need operator restoration. A profile without persistent state can still move in one command.

#### Deploying an app again

Each app exists once in the cluster. `pc apps deploy <app>` again keeps it on its phone and keeps the settings you gave
before: `--env`, passwords, `--allow-from`, `--no-expose` and limits. New values replace old ones. `--reset-settings` forgets
them all. An app that keeps data also keeps its version; only `pc apps upgrade` changes that.

With `--node <other phone>`, an app without data starts there and its old copy is removed, also later if that phone is off now.
An app with data is refused, because it would start empty: move it as shown above, or add `--start-empty` to leave the data
on the old phone. If a deploy fails, the version that ran before runs again. On a phone without free space nothing is changed.

After a deploy, `pc` looks for up to 15 seconds whether the app stays up and answers on its port (`--no-wait` skips that).
`pc apps ps` says below its table why an app does not run and what to do.

### 2b. Scheduled, Verified Backups and Automatic Failover (`pc backup`, `pc failover`)

The Master daemon (`pc dashboard`, or its systemd service) can back up every app's data on a schedule, prove
each backup restores, and react when a phone dies. Both are **off** until you add them to `cluster.json`.
Short-lived commands such as `pc status` never move apps; only the running dashboard does.

#### Scheduled backups

```json
"backups": {
  "enabled": true,
  "schedule": "daily",
  "at": "02:30",
  "retention": 7,
  "verify": "daily",
  "apps": {
    "homeassistant": {"schedule": "hourly", "retention": 24, "expect_files": ["docker-data/config/configuration.yaml"]},
    "scratch-notes": {"enabled": false}
  }
}
```

| Setting | Meaning |
|---|---|
| `schedule` | `hourly`, `daily`, `weekly` or `off`. `at` is the local time (for `hourly`, only the minutes count); `weekday` (`mon`..`sun`) picks the day for `weekly`. |
| `retention` | Archives kept per app. The newest archive that passed its check is never deleted. |
| `verify` | How often the newest archive is test-restored again. Every new archive is checked once straight after it is made. |
| `include` | `stateful` (default: apps whose profile keeps data) or `all`. Per app, `"enabled": true/false` overrides it. |
| `stale_after_hours` | Alert when the last good backup is older than this (default: twice the schedule plus one hour). |
| `expect_files` | Per app: patterns (relative to the app's data, e.g. `docker-data/*.db`) that must be in every backup. |
| `target_dir` | Where archives go. Default: `<auto_update.master_backup_dir>/apps/<app>/`. |
| `container_test` | `true` (cluster-wide or per app) also starts each checked backup in a throwaway container on the Master. Off by default. `container_test_settle_sec` (default 20) is how long it must keep running; `container_test_pull: false` stops it from downloading images. |

What happens on each run:

1. The worker packs the app's data in memory (the same bounded collector as the Profile Vault, capped by
   `auto_update.max_app_backup_mb`) and streams it to the Master over pinned TLS with that phone's own token.
2. The Master checks the archive's checksum, encrypts it when `auto_update.encrypt_backups` is on, and writes it
   once, mode `0600`. Backups always land on the Master: a copy kept only on the phone it protects is useless
   when that phone dies. [Offsite copies](#offsite-copies-pc-backup-offsite) protect them from the Master dying.
3. If the app's files have not changed since the last archive, nothing is written; the run is still recorded
   as a success. With the status file only rewritten when something changes, an idle cluster barely touches the SD card.
4. Verification restores the app's files into a private throwaway folder (never over the live app) and checks
   that the archive opens, every file matches the manifest's SHA-256, the app's settings are there, apps with
   data really contain data files, `expect_files` match, each restored file reads back correctly, and SQLite
   databases pass `PRAGMA integrity_check`. The result is stored as **last verified**.

5. With `container_test` on, the restored copy is then started in a throwaway container on the Master using the
   app's own image, mounts and saved settings. It runs with **no network**, so it cannot talk to real devices or
   clients while the live app runs elsewhere. The data goes into the container's own temporary volumes, and the
   container and volumes are removed afterwards. The check passes if the copy keeps running for
   `container_test_settle_sec` or reports healthy. It fails, with the app's last log lines, if it exits or reports
   unhealthy: for example a database that refuses its restored files. It is reported as *skipped*, not failed, when the
   Master has no Docker or Podman, the app has no container version, or the image is not built for the Master's CPU
   (an ARM-only image on an x86 Master). It needs the image on the Master, so the first check may download it.

Failures, failed checks and backups older than `stale_after_hours` raise alerts (`pc alerts`). A failed run is
retried after `retry_after_min` (default 30) minutes. A phone that is offline is not asked for a backup.

```text
$ pc backup status
Scheduled backups: ON
APP            NODE   SCHEDULE  STATE  LAST BACKUP                    SIZE     LAST VERIFIED
-------------  -----  --------  -----  -----------------------------  -------  -----------------------------
homeassistant  node1  hourly    OK     2026-12-16 12:00 (4 min ago)   18.2 MB  2026-12-16 12:00 (4 min ago)
mosquitto      node2  daily     OK     2026-12-16 02:30 (9 h ago)     6.1 KB   2026-12-16 02:30 (9 h ago)
whoami         node2  off       OFF    never                          -        never
```

```bash
pc backup run                  # back up every deployed app that keeps data, now
pc backup run homeassistant    # just one app
pc backup verify homeassistant # test-restore its newest backup now
pc backup verify               # check every app's newest backup
pc backup verify /path/to/snap-....tar.gz   # check one archive file (the older archive-level check)
```

**Removed apps.** Removing an app keeps its backups, because they may be the last copy of its data. `pc backup status` and the
dashboard list them. When the same app is installed again, new backups replace each other as usual, and one good copy of each
earlier installation stays. `pc backup delete <app>` shows such old copies and deletes them after you have typed the app's name.
It never deletes a backup of the app that is installed now.

The dashboard shows the same per-app table, including last backup and last verified time, under
**Apps → Backups & failover**, with **Back up now** and **Check** buttons per app (these need the dashboard token).
**See backups** lists every copy of an app: which ones can be restored, which failed their check or were never checked,
which belong to an earlier installation, and which are also offsite. The line under the table shows the offsite place,
the last copy and any problem, with buttons to copy everything now and to test the connection. Set the place up on the
Master with `pc backup offsite config`.

#### Offsite copies (`pc backup offsite`)

All backups are on the Master. If its SD card dies, they are gone. `pc backup offsite` keeps encrypted copies
somewhere else: on a USB drive or network folder (`local`), on an SFTP server or storage box (`sftp`), or in S3
storage such as Backblaze B2, Cloudflare R2, Wasabi, MinIO or Garage (`s3`). It sends each new backup by itself, reads
every copy back, keeps the newest 7 per app (`--keep`), and never deletes files it did not record as its own.

```bash
# 1. The key that encrypts the copies. Skip this if you already have one.
pc auto-update backups init-key ~/.phonecluster/backup.key --enable-encryption

# 2. Where the copies go: one of these
pc backup offsite config --type local --path /mnt/usb-backup/phonecluster
pc backup offsite config --type sftp --host u12345.your-storagebox.de --port 23 --user u12345 \
  --path phonecluster --ssh-key ~/.ssh/storagebox
pc backup offsite config --type s3 --endpoint https://s3.eu-central-003.backblazeb2.com \
  --region eu-central-003 --bucket my-backups --access-key-id 0031234   # asks for the secret

# 3. Save the key somewhere else, then try it out
pc backup offsite key
pc backup offsite test
pc backup offsite push
```

> **Save the key.** It exists only on the Master. If the Master dies, nobody can open the copies without it, and nobody
> can recover it for you. `pc backup offsite key` shows it as 14 short groups for your password manager or a sheet of
> paper. The reminder stays until you have confirmed that. After a new key, save that one too.

- **Local drive:** it must be mounted. If it is unplugged, nothing is written, because the empty folder is on the SD
  card. Folders outside `/mnt`, `/media` and your home folder need an entry in `auto_update.extra_backup_roots`.
- **SFTP:** log in once by hand as the user that runs the dashboard (`sftp -P 23 u12345@...`), compare the fingerprint
  with the one your provider shows, and answer `yes`. An unknown or changed host key is refused. Only an SSH key
  without a passphrase works, no password.
- **S3:** make a private bucket and an access key for that bucket alone (list, read, write, delete). Cloudflare R2 uses
  `--region auto`. If your bucket keeps old versions (the default at Backblaze), set its lifecycle to keep only the last
  one, or deleted copies still cost money. For storage at home without a certificate add `--allow-http on`.
- Anyone who can see the storage learns the names of your apps and when they were backed up, but not what is in them.
- Copies wait during a power cut. After an error they are tried again, first after 5 minutes, then less often.
  `pc backup offsite status` and **Needs attention** show errors and copies that are more than a day behind.
- `pc backup sync` is the older command. It copies a folder as it is, without encrypting or checking it.

**The Master's own settings go along.** Phones, apps, logins, routes, custom profiles, scheduled jobs, alerts, stored
secrets, the certificate authority and the phones' certificates are stored with the backups, always encrypted, a few
minutes after you change something. With them and the backup key a new machine becomes the Master again: see
[The Master broke](#the-master-broke). `pc doctor` and **Needs attention** tell you when there is no usable copy, when it
is only on the Master's own disk, or when you have not saved the key yet. Whoever has a copy **and** the key controls your
cluster, so keep them apart. To leave the settings out: `pc backup offsite config --include-settings off`.

**Upgrading an existing cluster.** Preserve an independent tested copy first. Upgrade the
workers and Master together, then run `pc backup run <app>` and `pc backup verify <app>`
for each data-bearing app. A worker must confirm collection in the embedded manifest.
An unreadable, changing or oversized file fails that backup attempt. Fix file access,
quiesce writes or review `auto_update.max_app_backup_mb` before retrying. Collection
checks cannot guarantee a transactionally consistent database snapshot.

Old archives lack proof of complete collection and installation identity. Keep them for
offline recovery. They cannot qualify for failover, even by snapshot ID. A new backup
assigns an ID to an existing installation. Normal moves and updates preserve it. Removing
and installing the same app again starts a separate backup history for restore selection.
The retention limit applies to each installation, and one copy of every earlier one is kept.

Even a manually selected snapshot needs its own successful verification. A legacy
record with only one verified ID can vouch for that ID alone. Verification checks
and snapshot metadata must match the current installation. Preserve old volumes
before restoring. A restore refuses to merge files with a nonempty directory or a
volume used by another app. Allow enough space for a complete staged copy.

#### The Master broke

The SD card died, or the Pi did. The phones and their apps keep running meanwhile. You need the place with the
[offsite copies](#offsite-copies-pc-backup-offsite) and the backup key you saved. The new machine may have another name
and address. Leave the old Master turned off.

```bash
# 1. Install PhoneCluster on the new machine
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --master --non-interactive --service

# 2. Open a new terminal, plug in and mount the drive with the copies, then type the key when asked
pc master restore --from /mnt/usb-backup/phonecluster

# 3. Look whether all is well
pc doctor
```

If the copies are not on a drive or in a folder, name the place in step 2 instead:

```bash
pc master restore --type sftp --host u12345.your-storagebox.de --port 23 --user u12345 \
  --path phonecluster --ssh-key ~/.ssh/storagebox
pc master restore --type s3 --endpoint https://s3.eu-central-003.backblazeb2.com \
  --region eu-central-003 --bucket my-backups --access-key-id 0031234   # asks for the secret
```

For SFTP the new machine needs an SSH key that the server accepts, and one login by hand first, as described above.
A WebDAV share works like a drive once it is mounted.

The command prints what is left to do, for example `pc sync --node node0` if the Master should run apps itself.

- **Phones that are off** are told as soon as they return. Nothing to do on them.
- **The key is wrong or the copy is damaged:** nothing is changed. A damaged copy is passed over for the one before it.
- **It was interrupted:** run the same command again, and type `replace` if it asks.
- **This machine already has a cluster:** the command shows it and asks. The replaced files stay in
  `config/before-settings-...`.
- **The old Master comes back to life:** the phones refuse it, and it stops its schedules, alerts and backups by itself.
  Turn it off. If you want it back in charge after all, run `pc master takeover` on it.
- **Phones with an older PhoneCluster** cannot refuse the old Master. Never let both run, and update them with
  `pc sync --setup-keys`.
- **Apps that ran on the old Master itself** are listed with the command that brings each one back from its backup.

##### An app whose phone is gone as well

```bash
pc backup offsite list                                           # what is stored
pc backup offsite pull homeassistant <snapshot id from the list> # fetched, decrypted, test-restored
pc failover restore homeassistant --to node2 --snapshot <snapshot id>
```

The usual rules for a restore apply: the old phone must be off, and the new one must not have data of that app yet.

##### Without a copy of the settings

Then the new Master cannot tell which installation a backup belongs to, so it does not restore it by itself. Add your
phones again. The generated logins depend on `app_secret_key`: if you saved the old `cluster.json`, put that key into the
new one *before* you deploy anything, or the apps cannot log in to their own data. Then restore by hand, with the app from
the same template and on the same kind of phone:

```bash
pc backup offsite key --enter ~/.phonecluster/backup.key         # type in the key you saved
pc backup offsite config --type ...                              # the same place as before
pc apps deploy homeassistant --node node2 && pc apps stop homeassistant --node node2
pc backup offsite pull homeassistant <snapshot id> --extract-to ~/restore-ha
# Empty ~/phonecluster/docker-data/homeassistant on the phone, copy the contents of ~/restore-ha/docker-data
# into it, and check who owns the files (see "Moving Home Assistant or another app" above). Then:
pc apps start homeassistant --node node2
```

#### Automatic failover

```json
"failover": {
  "enabled": true,
  "grace_sec": 300,
  "min_failed_polls": 3,
  "recovery_sec": 120,
  "return_action": "remove",
  "auto_restore_max_age_hours": 48,
  "apps": {
    "homeassistant": {"mode": "auto_restore", "fencing": "operator"},
    "zigbee2mqtt": {"mode": "pinned"}
  }
}
```

A phone counts as **down** only after it has been unreachable for `grace_sec` seconds **and** missed
`min_failed_polls` health polls in a row. One successful poll in between resets both, so a reboot or a Wi-Fi blip
does nothing. If more than half of the workers (`max_down_fraction`, default `0.5`) vanish at once, the Master
assumes its own network is down, moves nothing and sends one "Failover on hold" alert. Phones switched off on
purpose by the charge loop are left alone. A Master restart starts every timer again.

A worker that replies with an HTTP error, fails TLS validation or returns an unreadable
health response is unavailable for new work. These responses cannot authorize a move.
An incident stays open until the expected deployment reports that it is running.
If the Master cannot confirm a deployment or undo a failed placement, check
`pc failover status` and `pc apps ps` on both sides. A pending destination blocks
automatic retries. Verify which copy owns the data before any manual recovery.

Use `pc failover reconcile <app>` to check an interrupted operation. For an unchanged
source placement, the destination inventory must be complete and contain no such
service. This check cannot prove the original worker has stopped. If placement was
already committed, the command requires both inventories and exactly the expected
running destination instance. It refuses to guess when evidence is missing.

Pause automation and verify independently that the earlier request has finished,
the data and routes are correct, and there is a single authoritative copy. Inspect
any staged files. Only then use `pc failover reconcile <app> --yes` to repeat the
checks and clear the interrupted operation. Neither command starts, stops or removes
worker services or data. Reconciliation does not replay the failed move.

The dashboard does the same in two steps: **Check both copies** on the Health page or under **Apps → Backups &
failover** (needs dashboard login). Step 1 names the two phones and shows what the check found. Step 2 clears the
incident after you tick what you checked yourself, and only if it is still the incident you were shown.

Moves and restores wait in a queue. Right before one runs, the Master checks again and skips it if the phone answers
again, the app was redeployed or its settings changed, its mode changed (for example to `pinned`), or failover was
turned off. If more phones went offline in the meantime, the move waits and runs once fewer are offline.

When a phone is down, each app on it is handled by its mode:

| Mode | Default for | What happens |
|---|---|---|
| `auto` | apps without persistent data | Redeployed on the best other phone with the normal placement rules (cordoned, quarantined, overheated or too-full phones are skipped). Its saved settings, environment, ingress ports and friendly `.home.arpa` hostnames go with it. |
| `manual` | apps with data | Not moved. A critical alert names the newest verified backup and the exact command to restore it elsewhere. |
| `auto_restore` | opt-in | Restored automatically on another phone from the newest **verified** backup, if it is younger than `auto_restore_max_age_hours`. Apps that keep data also need `"fencing": "operator"` (see below). Otherwise it falls back to `manual` and the alert says why. |
| `pinned` | opt-in | Never moved (for example an app wired to a USB stick on that phone). It comes back with the phone. |

For a profile with `move_requires_restore`, a plain `auto` override resolves to `manual`.
Use `auto_restore` only after testing a fresh backup and the fencing procedure.

**Fencing.** A phone that only *looks* offline (its Wi-Fi dropped, but it still runs) keeps its copy of the app
running until it comes back. Then two copies run at once, and the old one's changes since the backup are kept
aside on that phone. For an app that keeps data, automatic restore therefore runs only when you add
`"fencing": "operator"` to its settings. This is a promise that an independent control
prevents the original instance from writing, such as a storage system that revokes its
write lease. A failed health check alone cannot provide fencing. Leave the app in
manual mode if you cannot guarantee a single writer.

```text
$ pc failover status
Automatic failover: ON (acts after 300s and 3 missed polls; old copies on returning phones: remove)
NODE   NOW
-----  --------------------------------
node1  UNREACHABLE (timed out)
node2  reachable
...
WAITING: 'homeassistant' is down with node1 (since 6 min ago).
  Newest verified backup: snap-20261216T020000Z-scheduled-to-homeassistant (10 h ago).
  Restore it elsewhere:   pc failover restore homeassistant --to node2
```

```text
$ pc failover restore homeassistant --to node2
Plan: bring 'homeassistant' back on node2 (it was on node1, which is offline).
  Data: backup snap-20261216T020000Z-scheduled-to-homeassistant taken 2026-12-16 02:00 (10 h ago).
  WARNING: anything 'homeassistant' saved after 2026-12-16 02:00 will NOT be in the restored copy.
  The old copy on node1 is not deleted: when that phone returns it is stopped and its data kept.
Type 'yes' to restore: yes
Done: 'homeassistant' now runs on node2, 214 files restored.
```

`pc failover restore` refuses while the app's phone is still reachable (use `pc apps move` then), so it can never
start a second live copy. Restores keep the backup's tier, because data layouts differ between Docker and
Debian. `--snapshot <id>` picks an older backup; `--yes` skips the question for scripts.

**When the dead phone comes back**, its supervisor may start the old copy on boot. On the very first successful
poll, before the phone even counts as back, the Master stops and unregisters every old copy of an app that moved
away (`return_action: "remove"`, the default). Their data stays on that phone in case you need something from it. With
`"stop"`, or when the copy found is not the one the Master expected, it is only stopped and you remove it with
`pc apps remove <app> --node <node>` after checking. Apps that stayed (`manual` with no restore, `pinned`) simply run
again there and their "waiting" entry clears once the phone has been back for `recovery_sec`.

Every step is recorded in `config/failover_state.json`, sent as an alert, listed by `pc failover events`, and shown
in the dashboard under **Apps → Backups & failover**. A waiting app there has a **Restore on <node>…** button that
shows the same data-loss warning and asks you to type the app name. It only works with dashboard login on
(`pc dashboard-login on`), because restoring moves an app between phones.

### 2c. Power Cuts (`pc ups`)

New clusters have this on. For a cluster made earlier, run `pc ups config --enable` once.

**How a power cut is recognised.** One unplugged phone is not a power cut. The Master acts when more than half of the
phones that were charging run on battery (`--share`), for at least a minute (`--grace`). If the Master hangs on a UPS
that speaks NUT, name it with `--ups ups@localhost` and its word counts too; on a laptop, the charger does.

**What happens then**, on each phone by its own battery level:

| Battery | Running |
|---|---|
| Right after the grace period | Heavy apps pause (transcoding, AI models, slicers) |
| Below 60% (`--pause-below`) | The other apps pause too, except those in `--keep` |
| 15% (`--floor-pct`) | Everything stops cleanly, databases last |

Failover, scheduled backups and app updates wait during the cut and for ten minutes afterwards, so nothing is moved
away from a phone that is about to come back.

**When the power is back**, a phone's apps start again once it charges and is above 20% (`--resume-at`): databases and
the MQTT broker first, the rest a few seconds apart. Apps you had stopped yourself stay stopped.

**If the Master is gone too**, each phone keeps the settings and does the same on its own: it stops its apps at the
floor and starts them again after it has charged for two minutes. A phone that was switched off hard starts its apps
in the right order at boot, and falls back to a second copy of its app list if the first one was damaged.

```bash
pc ups status            # state, battery and time left per phone, paused apps
pc ups plan              # the order in which apps would be paused
pc ups resume            # start paused apps now, without waiting
pc ups config --auto-resume off          # keep them paused until you say so
pc ups config --keep vaultwarden,adguard-home
```

What it cannot do: a phone whose battery reached 0% may stay in Android's charging screen when the power returns (see
the [Android guide](ANDROID_BEGINNER_GUIDE.md)), and a phone without a battery stops the moment the power does. Put
the Master, the router and the USB hub on a small UPS if apps must stay reachable during a cut.

### 2d. Upgrade a Deployed App, and Go Back (`pc apps upgrade`)

`pc update` brings newer app versions into the catalog. Apps that already run stay on their version until you say so.

```bash
pc apps upgrade                    # what runs, and what the catalog has
pc apps upgrade postgres --dry-run # the steps, without doing them
pc apps upgrade postgres           # do it
pc apps upgrade --all              # every outdated app, one after another
pc apps rollback postgres          # back to the version before the last upgrade
```

In the dashboard, an outdated app shows **Update available** under **Apps**. **More → Version** opens the same window for every container app.

What happens:

1. The phone downloads the new version while the old one keeps running.
2. An app that keeps data is backed up to the Master, and that backup is checked. If either fails, nothing is changed. `--skip-backup` leaves this out; then there is no way back to the old data. The backup is made while the app runs, like the scheduled ones.
3. The new version replaces the old one on the same phone, with the same settings, logins, limits, ports and routes.
4. The Master waits up to 5 minutes (`--wait SECONDS`) until it stays up, answers on its port and passes its own health check.
5. If it does not, the phone puts back exactly what ran before.

**Big steps** need `--allow-major`, or a second click in the dashboard, and `--all` leaves them out: the app keeps data and the first number of its version changes, below 1.0 also the second, or the size of the step cannot be told. The new version often cannot read the old files then. Read the app's release notes first; many databases need an export and import.

**An app that runs `latest`**, or a whole line such as `postgres:16`, may already be newer than the version the catalog names. The phone compares the two images and never goes back to an older one: `pc apps upgrade` then refuses. Deploying an app with data again always keeps the version that runs; only `pc apps upgrade` changes it.

An upgrade is refused during a power cut, during an unfinished move or failover of the app, and when its phone is off, too hot or has less than 1 GB of free storage. `--all` stops at the first app that fails.

Exit codes: `0` done or nothing to do, `1` failed and needs you, `2` refused and nothing changed, `3` the new version did not work and the old one runs again.

If the Master stops in the middle, run `pc apps upgrade <app>` to finish or `pc apps rollback <app>` to go back. Both look at what the phone really runs first.

#### Put the data from before an upgrade back

Going back changes the version, never the files. The old version then sees what the new one left. If it cannot read that, put the backup from before the upgrade back. The result of the upgrade names the snapshot. Changes made after that backup are lost.

1. Stop the app: `pc apps stop postgres`
2. On the Master, in the PhoneCluster folder, unpack the snapshot. This checks it, and decrypts it if needed:

   ```bash
   umask 077
   python3 -c "import sys; from phonecluster.config import load_config; from phonecluster.master import MasterController; b = MasterController(load_config()).app_backups; a = [x for x in b.store().load()['apps'][sys.argv[1]]['archives'] if x['snapshot_id'] == sys.argv[2]][0]; open('before.tar.gz', 'wb').write(b.read_archive_plain(a))" postgres <snapshot>
   tar -xzf before.tar.gz appdata/postgres/docker-data
   ```
3. Copy `appdata/postgres/docker-data` to the phone, for example with `scp -r`. On the phone, set the current files aside, put the copy in their place as `~/phonecluster/docker-data/postgres`, and give it the same owner:

   ```bash
   cd ~/phonecluster/docker-data
   sudo mv postgres postgres.after-upgrade
   mv ~/docker-data postgres
   for d in postgres/*; do sudo chown -R --reference="postgres.after-upgrade/${d#postgres/}" "$d"; done
   ```
4. Start the app: `pc apps start postgres`. Delete `postgres.after-upgrade` and the unpacked copy when everything works.

### 3. Declarative Cluster-as-Code (`pc stack`)
Export a 100% secret-free `cluster-stack.json` suitable for Git, preview drift, and rebuild a cluster idempotently:

```bash
pc stack export -o cluster-stack.json
pc stack plan -f cluster-stack.json
pc stack apply -f cluster-stack.json --restore-latest-backup --yes
```

### 4. Authenticated At-Rest Encryption for Profile Vault Backups
Protect snapshots with Encrypt-then-MAC (`PBKDF2-HMAC-SHA256` key derivation + `AES-256-CBC` via anonymous pipe FD + `HMAC-SHA256` verified before decryption, `.tar.gz.pcenc`):

```bash
# Keyfile MUST live outside the git repository with 0600 permissions
pc auto-update backups init-key /etc/phonecluster/backup.key --enable-encryption
pc apps backup
```

### 5. Router & VPN Isolation Templates (`pc net-config`)
Generate copy-pasteable MikroTik RouterOS `/ip firewall filter` isolation rules or WireGuard `wg0.conf` server + client templates exposing only Master Dashboard + active Ingress ports:

```bash
pc net-config mikrotik --vlan-subnet 10.50.0.0/24 -o mikrotik-cluster.rsc
pc net-config wireguard --endpoint vpn.example.com:51820 -o wireguard-cluster.conf
```

> **Important Android VLAN Reminder:** On a no-WAN Cluster VLAN, disable Android's captive portal drop check on worker phones with `adb shell settings put global captive_portal_mode 0`, and if Worker Source-IP Allowlist is enabled in the dashboard's Network section, allowlist **both** the Master's USB gateway IP and LAN IP.

### 6. Container Hardening & New Curated ARM64 Stacks (`apps/`)
Tier 3 Docker profiles enforce `--security-opt no-new-privileges:true` by default and support `cap_drop`, `read_only`, `tmpfs`, `pids_limit`, and `run_as_worker_user` (run the container as the worker's own user, for images with a fixed non-root user that must write their data folder). Audit live containers anytime with `pc apps audit` or `pc doctor`.

New curated 24/7 profiles and stacks (all ARM64-verified, zero port collisions):
- **Privacy & Sync:** `vaultwarden` (`:8222`), `syncthing` (`:8384`, `:22000`, `:21027/udp`), `privacy-vault-stack`
- **Lightweight Ops:** `beszel-hub` (`:8092`), `ntfy-alerts` (`:8094`), `ops-watch-stack`
- **Knowledge & Docs:** `memos-notes` (`:5230`), `linkding-bookmarks` (`:9092`), `stirling-pdf` (`:8096`), `knowledge-stash-stack`
- **Media & Gaming:** `mediamtx-cam-hub` (`:8555` RTSP / `:8886` HLS / `:8887` WebRTC), `minecraft-network-stack` (`redis-cache` + `minecraft-paper` `:25566` + `velocity-proxy` `:25565`)

---

## 8. Friendly HTTPS Hostnames (`.home.arpa:9443`), Android 16 AVF & postmarketOS/Nura

### Friendly Local HTTPS Hostnames & Isolated Forward-Auth
1. Initialize the offline Local Cluster CA once: `pc ingress tls init`.
2. Register a friendly hostname on the reserved unprivileged HTTPS port **`9443`** (never `443` inside unprivileged daemons, and never `8443` which belongs to `code-server`):
   ```bash
   pc ingress hostname-add grafana node1:3002 --require-cluster-login
   pc ingress dns-rewrites   # Export AdGuard Home .home.arpa DNS rewrites
   pc ingress portless-docs  # Optional nftables 443 -> 9443 redirect instructions
   ```
   > **Note:** Enable `--require-cluster-login` only on browser web UIs — leave it OFF for non-browser API/sync clients (`radicale`, `obsidian-livesync`, `restic-rest-server`) and raw TCP protocols (MQTT, Minecraft, RTSP).

### Android 16 AVF Worker (`Tier 2b` — Unrooted Debian VM)
Inside Android 16's built-in Linux Terminal (`crosvm` Debian VM), run:
```bash
bash scripts/08_android16_avf_setup.sh --check
```
Enable inbound port `8765/tcp` in Android 16 Terminal **Port Control** (or join the VM to Tailscale/WireGuard) so the Master can reach it across Android's NAT.

### postmarketOS / Nura Worker (`Tier 3p` — Mainline Linux 6.x + OpenRC)
Run the strict POSIX setup script (compatible with BusyBox `ash`, no `bash` needed):
```sh
sh scripts/09_postmarketos_node_setup.sh --check
```
Verify `rc_cgroup_mode="unified"` in `/etc/rc.conf` and `rc-update add docker default` for native non-Snap Docker containers.
