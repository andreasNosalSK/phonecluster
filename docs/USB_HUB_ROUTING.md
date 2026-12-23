# USB 3.0 Hub Routing (Zero-Wi-Fi Multi-Phone Cluster)

Connect **2 to 6+ phones** into a single **powered USB 3.0 hub** so they communicate with your Master and directly with each other over wired USB — **with Wi-Fi completely turned OFF**.

## Quick Setup (Wireless vs USB 3.0 Hub)

You can pick **Wireless (Wi-Fi/LAN)** or **USB 3.0 Hub (Zero Wi-Fi)** directly in three places:
- **Guided CLI Wizard:** `pc wizard` (choose `[u] USB 3.0 Hub` at Step 5, or jump straight in with `pc wizard --transport usb`)
- **Web Dashboard:** Open **Advanced tools → Phones & alerts** and click **🔌 USB hub (no Wi-Fi)** in the **Add a phone** card for 1-click scan, setup, peer-link verification, and Auto-Heal Watchdog control.
- **Interactive Menu:** Run `pc` → press `u` (**USB 3.0 Hub Manager**).

### Built-In Quality-of-Life Features
- **Automatic Dashboard Watchdog:** `pc dashboard` automatically runs an in-process ADB USB auto-heal watchdog whenever ADB USB phones are configured (pass `--no-usb-watchdog` to disable), so cable reconnects and phone reboots recover automatically without a second terminal.
- **Mixed OS Auto-Detection:** `pc usb-hub setup --mode adb --auto-detect --write-config` probes each phone over ADB to detect Ubuntu Touch (SSH port `22`, user `phablet`) vs Android Termux (SSH port `8022`) and warns if a phone is discharging on an underpowered hub.
- **Peer-to-Peer Verification:** `pc usb-hub verify` (or the **Verify Hub & Peer Links** button in Advanced tools → Phones & alerts) tests Master↔Phone latency, ADB tunnels, and live Phone↔Phone connectivity across all USB workers.
- **Automatic Peer Discovery Env Vars:** Every job on a USB hub phone receives `PHONECLUSTER_USB_MODE` (`adb` or `rndis`), `PHONECLUSTER_USB_HUB_NODES`, and `PHONECLUSTER_USB_PEERS` (sibling RNDIS IPs or ADB peer-mesh `127.0.0.1:<port>` endpoints).
- **Boot Persistence:** `pc usb-hub systemd-unit --mode adb` (or `--mode rndis`) generates a ready-to-enable `systemd` unit for Raspberry Pi / Linux Master hosts.

---

## Hardware Reality Check (Read First!)

1. **You MUST connect the hub's upstream port to a USB Host:**
   - USB is a strict **Host → Device** tree, not a peer-to-peer Ethernet switch. Plugging 4–6 phones into a standalone USB hub with nothing on the upstream port will **not** connect them.
   - Connect the hub's upstream USB 3.0 cable to your **Master Host**:
     - **Recommended:** Raspberry Pi 4 / 5, Raspberry Pi Zero 2 W (via OTG), or any Linux mini-PC / laptop.
     - **Possible for 2–3 phones:** A Master phone in USB-C OTG Host mode using a USB-C PD pass-through hub (for 4–6 phones, a dedicated Pi/PC host is far more stable and avoids mobile OTG endpoint limits).
2. **Use a POWERED USB 3.0 Hub (external PSU, 12V/3A–5A):**
   - 4–6 phones draw ~15–30 W combined; an unpowered hub will brown out and drop USB connections.
   - Bonus: USB 3.0's 5 Gbps upstream link avoids congestion across 4–6 USB 2.0 (480 Mbps) phones, delivers **< 1 ms latency** (vs 5–20 ms Wi-Fi jitter), eliminates Wi-Fi interference, and trickles gentle charging current (500–900 mA/port) that runs cooler for 24/7 batteries!

```mermaid
flowchart LR
    Host["Master Host (Pi / Linux PC)<br/>PhoneCluster Dashboard :8080<br/>USB Hub Router (10.77.x.1 / ADB)"]
    Hub["Powered USB 3.0 Hub<br/>(External 12V/3-5A PSU)"]
    Host ===|"USB 3.0 Upstream (5 Gbps)"| Hub
    Hub ---|"usb1 · 10.77.1.2"| P1["Phone 1 (Wi-Fi OFF)"]
    Hub ---|"usb2 · 10.77.2.2"| P2["Phone 2 (Wi-Fi OFF)"]
    Hub ---|"usb3 · 10.77.3.2"| P3["Phone 3 (Wi-Fi OFF)"]
    Hub ---|"usb4..6 · 10.77.4-6.2"| P4["Phones 4–6 (Wi-Fi OFF)"]
```

---

## Choosing Between the Two USB Hub Modes

| Feature | Mode 1: **ADB USB Hub Mesh** (`--mode adb`) | Mode 2: **Layer-3 `/30` USB Subnet Router** (`--mode rndis`) |
| :--- | :--- | :--- |
| **Root required?** | **No** (works on unrooted Android & Ubuntu Touch with ADB) | Master Host `sudo` + Phone `sudo` (built-in on Ubuntu Touch!) |
| **Best for** | 4–6 unrooted Android Termux phones | **Ubuntu Touch + Snap Docker / Swarm**, OpenMPI, full IP/UDP |
| **Subnet collisions?** | **Impossible** (multiplexed by unique USB serial) | **Solved automatically** (`10.77.<k>.0/30` per phone by MAC) |
| **Phone-to-phone traffic** | Automatic `adb forward` + `adb reverse` peer port mesh | Full IPv4 routing across `10.77.0.0/16` via Master Host |
| **WAN Isolation** | 100% air-gapped (optional `adb reverse` to Network Guard `:8888`) | 100% air-gapped by default (optional `--nat-wan` or Network Guard) |

---

## Mode 1: Zero-Root ADB USB Hub Mesh (4–6 Phones)

Ideal for unrooted Android phones (or Ubuntu Touch with USB debugging enabled):

```bash
# 1. Inspect attached USB phones
pc usb-hub scan

# 2. Set up worker forwards (18761..18766), SSH forwards (18021..18026),
#    Network Guard reverse (:8888), and phone-to-phone peer mesh, and save to cluster.json:
pc usb-hub setup --mode adb --write-config

# 3. Keep tunnels automatically healed across phone reboots / cable reconnects:
pc usb-hub serve
```

Use `--remote-ssh-port 8022` when enrolling new Termux phones and `--remote-ssh-port 22` for Ubuntu Touch. Use `--dry-run` on the setup command to preview the assignments. Setup writes the inventory after all ADB tunnel commands succeed. The watchdog reads it on each pass and restores tunnels for enrolled phones. A disconnected phone keeps its node ID and ports. Run setup again to enroll another phone.

Setup and the watchdog keep matching routes and report ports occupied by a different route. Inspect `adb forward --list` and `adb -s SERIAL reverse --list` if a conflict appears. Free the specific obsolete mapping or choose unused ports for the new assignment, then retry setup.

For an existing ADB inventory, connect the previously enrolled phones once and rerun setup with the correct device listener ports. This records the device-side ports separately from the ports on the controller. Then use `pc sync` to send worker configs over the SSH forwards and run `pc status` to verify the workers before disabling Wi-Fi. If setup reports multiple serials for an old entry, verify the physical phone and correct its `usb-serial:` tag before rerunning setup.

Now turn **Airplane Mode / Wi-Fi OFF** on all worker phones!
- Master controls every phone over USB (`127.0.0.1:18761..18766`).
- Phones reach each other's `distcc`, `llama-rpc`, `llama-api`, `mqtt`, and `ha` ports over USB via the reversed mesh ports (`25000+`).
- If Master Network Guard is enabled (dashboard → Advanced tools → Network, gateway & USB), phones reach allowlisted Docker Hub / PyPI / GitHub domains through Master over `adb reverse` (`127.0.0.1:8888`) with zero Wi-Fi!

---

## Mode 2: Layer-3 IP-over-USB `/30` Subnet Router (Best for Ubuntu Touch + Snap Docker!)

Every Ubuntu Touch phone defaults to the **same** USB gadget IP (`10.15.19.82/24` on `usb0`/`rndis0`), and Android tethering defaults to `192.168.42.129/24` — causing instant routing collisions when 2–6 phones share one USB hub.

PhoneCluster fixes this cleanly by assigning each phone (sorted stably by MAC address) its own dedicated `/30` subnet (`10.77.<k>.0/30`):

- **Phone 1:** Host `10.77.1.1/30` ↔ Phone `10.77.1.2/30`
- **Phone 2:** Host `10.77.2.1/30` ↔ Phone `10.77.2.2/30`
- **Phone 3..6:** Host `10.77.<k>.1/30` ↔ Phone `10.77.<k>.2/30`

### Step 1: Configure the Master Host (Raspberry Pi / Linux PC)
```bash
# Preview first with --dry-run, then run with sudo:
sudo bash scripts/07_usb_hub_router.sh setup-rndis
```
This disables NetworkManager default-route hijacking on the USB interfaces, assigns `10.77.<k>.1/30`, enables `net.ipv4.ip_forward=1`, and adds a scoped `FORWARD` rule allowing **`10.77.0.0/16 <-> 10.77.0.0/16`** (phones talk directly to Master and to every sibling phone while staying air-gapped from WAN!).

### Step 2: Configure Each Ubuntu Touch / Linux Phone
Run the printed command on each phone (`<k>` = 1..6):
```bash
# On Phone #1:
sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh phone-setup 1

# On Phone #2:
sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh phone-setup 2
```

### Step 3: Save Into `config/cluster.json` & Verify
```bash
pc usb-hub setup --mode rndis --write-config
pc status
pc docker status      # Manage Snap Docker containers across all USB-connected phones!
pc docker swarm-init  # Optional Docker Swarm over USB (10.77.x.2)!
```

Verify phone-to-phone communication directly over USB with Wi-Fi OFF:
```bash
pc run --target usb1 "ping -c 2 10.77.2.2"
```

---

## Mode 3: Dual-Plane Split (USB Control + Wi-Fi Data) with Automatic Failover & Auto-Recovery

Get the best of both worlds: **low-latency wired USB** (`10.77.<k>.2` RNDIS or ADB forward) for Master control, health checks, SSH, and job dispatch, while keeping **high-speed 5 GHz Wi-Fi** (`192.168.1.20x`) for heavy data workloads (`distcc`, `llama.cpp --rpc`, OpenMPI, Docker Swarm, and Cross-Tier Service Mesh)!

### Setup (Master + Ubuntu Touch / Linux Phones)
```bash
# 1. On Master Host — configure /30 USB control subnets with loose rp_filter=2 for Dual-Plane:
sudo bash scripts/07_usb_hub_router.sh setup-rndis --dual-plane

# 2. On each Ubuntu Touch / Linux phone — configures USB control (/30) WITHOUT touching Wi-Fi default route:
sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh phone-setup 1 --dual-plane
sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh phone-setup 2 --dual-plane

# 3. Pair USB control & Wi-Fi data endpoints in cluster.json and enable Dual-Plane mode:
pc transport set-node node1 --usb-host 10.77.1.2 --wifi-host 192.168.1.201
pc transport set-node node2 --usb-host 10.77.2.2 --wifi-host 192.168.1.202
pc transport mode dual_plane

# 4. Tune hysteresis thresholds & verify both planes:
pc transport config --probe-interval 10 --failover-threshold 2 --recovery-threshold 2 --probe-timeout 2.0
pc transport probe
pc transport status
```

### How Hysteresis Failover & Auto-Recovery Work
- **Normal (`dual_plane`):** Control (`GET /health`, `/exec`, `/jobs`, `/config`, `pc ssh`) flows over **USB**; Data workloads (`DISTCC_HOSTS`, `--rpc`, OpenMPI, Docker Swarm, Service Mesh URLs) flow over **Wi-Fi**.
- **Wi-Fi drops (`failover_usb_only`):** After `failover_threshold` consecutive failed Wi-Fi probes (default `2`), data traffic fails over to **USB** automatically (no flapping on single dropped packets).
- **USB drops (`failover_wifi_only`):** After `failover_threshold` consecutive failed USB probes, control traffic fails over to **Wi-Fi** automatically.
- **Auto-Recovery (`dual_plane`):** Once the recovered plane passes `recovery_threshold` consecutive healthy probes (default `2`), PhoneCluster automatically restores **Dual-Plane Split** and logs the transition in **Advanced tools → Network, gateway & USB → Dual-Plane Transport & Automatic Failover** (and `pc transport status` / `pc top`).

---

## Mode-Aware USB Hardening, Isolation & Freeze Recovery

PhoneCluster includes defense-in-depth USB security and reliability tooling that automatically adapts to each phone's topology (`rndis`/`ncm` Layer-3 `/30` vs `adb` Peer Mesh) while keeping the Master daemon **non-root (`NoNewPrivileges=yes`)** with zero `sudo`.

### 1. Deterministic Serial-Pinned Interfaces (`75-phonecluster-usb.rules`)
USB network interface names (`usb0`, `usb1`, `enp0s...`) can shuffle on hub reconnect or reboot if not pinned by hardware USB serial.

```bash
# Preview the generated rules and systemd template unit (safe, no root required):
pc usb-hub pin-udev --dry-run

# Apply /etc/udev/rules.d/75-phonecluster-usb.rules + phonecluster-usb@.service:
pc usb-hub pin-udev --apply
```

**How it works safely:**
- Numbered **`75-phonecluster-usb.rules`** so it executes strictly *before* systemd's `80-net-setup-link.rules` predictable-naming rule.
- Emits **two distinct udev rules** per Layer-3 phone:
  1. `ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="...", ATTR{serial}=="...", TEST=="power/control", ATTR{power/control}="on"` (disables USB autosuspend on the USB device node).
  2. `ACTION=="add", SUBSYSTEM=="net", SUBSYSTEMS=="usb", ATTRS{idVendor}=="...", ATTRS{serial}=="...", NAME="pcusb<idx>", ENV{NM_UNMANAGED}="1", TAG+="systemd", ENV{SYSTEMD_WANTS}="phonecluster-usb@pcusb<idx>.service"` (uses the explicit pinned name — never `%k` — so `phonecluster-usb@.service` always configures the renamed interface).
- For **`adb`-mode** nodes, PhoneCluster applies only the USB autosuspend-off rule and never creates unused `pcusb*` network rules.
- Every vendor ID (`^[0-9a-fA-F]{4}$`) and USB serial (`^[A-Za-z0-9._:-]{4,64}$`) is strictly validated before writing any udev or USBGuard rule.

### 2. Persistent Phone-Side `/30` IPs Without ADB
When a Layer-3 phone's USB gadget resets or reboots, the phone's `usb0`/`rndis0` interface can revert to its default IP (`10.15.19.82` or `192.168.42.129`) even while the Master keeps `10.77.<k>.1/30`.

Install a persistent phone-side reconciler so the phone re-applies its `/30` address automatically on every USB reconnect **without needing ADB enabled**:
```bash
# On each Ubuntu Touch / Tier-2 Linux phone (one-time):
sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh phone-setup 1 --persist

# Or generate/push from Master (supports --dual-plane & Wi-Fi fallback):
pc usb-hub persist-phone usb1 --dry-run
pc usb-hub persist-phone usb1 --apply
```
- **Ubuntu Touch / Linux:** installs `/etc/udev/rules.d/85-phonecluster-phone-usb.rules` + `/usr/local/libexec/phonecluster-phone-usb-reconcile.sh`.
- **Rooted Android (Tier 2 Magisk/KernelSU):** installs `/data/adb/service.d/99-phonecluster-usb.sh` and triggers a non-blocking reconciler.
- **Dual-Plane Wi-Fi Fallback:** if a Dual-Plane node's USB `/30` drops while Wi-Fi is still healthy, Master can send an authenticated, pinned-TLS `POST /usb/reconcile-ip` over Wi-Fi to recover the phone's USB IP without touching the cable.

### 3. Strict IPv4 + IPv6 USB Isolation (`table inet phonecluster_usb`)
By default, Linux assigns IPv6 link-local (`fe80::/64`) addresses to every `pcusb*` interface — allowing an unhardened worker to bypass IPv4-only `iptables` rules over IPv6 and reach Master's Dashboard (`:8080`) or SSH (`:22`).

```bash
# Preview the nftables ruleset (strictly scoped to pcusb*):
pc usb-hub isolate --dry-run --allow-ntp

# Apply IPv4 + IPv6 isolation (recommended for air-gapped USB phones — includes NTP):
pc usb-hub isolate --apply --allow-ntp

# Optional allowances:
#   --allow-ntp        Master UDP/123 (CRITICAL on air-gapped USB phones for TLS/HMAC clock sync!)
#   --allow-dns        Master UDP+TCP/53 (if Master runs AdGuard Home / local DNS)
#   --allow-mqtt       Master TCP/1883 (if Master hosts Mosquitto broker)
#   --allow-discovery  Master UDP/8766
#   --allow-swarm      Allow lateral pcusb* <-> pcusb* Docker Swarm ports (2377/7946/4789)
pc usb-hub isolate --status
pc usb-hub isolate --remove     # also deletes the saved rules, so they stay off after a reboot
```
- Lives in its own dedicated **`table inet phonecluster_usb`** — never flushes host, `ufw`, or Docker tables, and never touches `eth0`, `wlan0`, `docker0`, or VPN interfaces.
- Drops **all IPv6** traffic on `pcusb*` (`meta nfproto ipv6 ... drop`).
- Preserves `ct state established,related accept` so Master-initiated requests to workers always work.
- Automatically permits Master's **Network Guard proxy port** (only when `gateway.enabled` is true) and drops all other unsolicited phone→Master inbound traffic (`:22`, `:8080`, etc.).
- Blocks lateral `pcusb* -> pcusb*` traffic by default unless `--allow-swarm` is explicitly enabled.
- Automatically falls back to dedicated `PHONECLUSTER_USB_IN` / `PHONECLUSTER_USB_FWD` chains in `iptables` + `ip6tables` if `nft` is unavailable.

> **Air-Gapped Clock Sync Note:** Worker HMAC-SHA256 request signing enforces a strict `±60s` replay window and TLS verifies certificate validity. On phones with Wi-Fi OFF, pass **`--allow-ntp`** and run `chrony` or `systemd-timesyncd` on the Master so phones stay time-synced over USB.

### 4. Mode-Switch-Safe USBGuard BadUSB Policy
Protect the Master host against a compromised phone re-enumerating as a rogue USB keyboard (**BadUSB HID**) or malicious USB flash drive (**Mass Storage**), while remaining resilient to Android/Ubuntu Touch PID changes across charging / RNDIS / NCM / ADB mode switches:

```bash
# Preview generated /etc/usbguard/rules.conf and inspect preserved devices:
pc usb-hub usbguard generate --dry-run

# Audit active policy rule ordering:
pc usb-hub usbguard audit

# Apply with mandatory lockout-safe timed rollback (auto-reverts after 60s unless confirmed):
pc usb-hub usbguard generate --apply --test-seconds 60
```
**Strict Rule Precedence:**
1. **Top-priority BadUSB rejects** for every enrolled phone serial: explicitly rejects `03:*:*` (HID keyboards/mice) and `08:*:*` (Mass Storage) *before* any allow rule.
2. **Host hardware preservation:** preserves root hubs, external USB hubs, attached host USB Ethernet adapters, attached interactive USB keyboards (printing a prominent console-lockout warning), and attached **mounted USB backup/storage drives** (itemized by mountpoint and serial).
3. **Mode-switch-safe phone allows:** matches `id <vid>:* serial "<serial>"` (wildcarding product ID across mode switches) with network gadget interfaces (`02:0d:*`, `02:06:*`, `0a:00:*`, `e0:01:03`, `ef:04:01`). ADB (`ff:42:01`) is always allowed for `adb`-mode nodes and excluded for Layer-3 nodes unless `--allow-adb` is passed.
4. **Default-reject** at the end blocks unknown plugged devices.

### 5. Socket-Isolated, Lock-Aware USB Freeze Watchdog (`NoNewPrivileges=yes`)
USB gadgets on older phones can occasionally wedge after days of uptime. PhoneCluster's opt-in USB Freeze Watchdog (`"usb_watchdog": {"enabled": false}` by default) recovers hung USB links **without running the Master daemon as root and without `sudo`**:

```bash
# Inspect live USB driver/cable telemetry and watchdog status:
pc usb-hub watchdog status

# Print the systemd socket-activated privileged helper units and install steps:
pc usb-hub watchdog install-helper

# The helper runs as root, so it only imports a root-owned PhoneCluster install
# (default /opt/phonecluster, which also contains the helper script):
bash scripts/build_deb.sh
sudo apt install ./dist/phonecluster_*_all.deb
sudo groupadd --system phonecluster && sudo usermod -aG phonecluster "$USER"
# Save the two printed units under /etc/systemd/system/ (root:root 0644), then:
sudo systemctl daemon-reload && sudo systemctl enable --now phonecluster-usb-recover.socket
```

Turn the opt-in watchdog on in **Advanced tools → Network, gateway & USB → USB Hardening** (needs dashboard login: `pc dashboard-login on`), or set it in the Master's `cluster.json` and restart the dashboard:

```json
"usb_watchdog": {"enabled": true, "usb_fail_threshold": 4, "cooldown_sec": 300, "max_resets_per_hour": 3, "allow_uhubctl": false}
```
**Safety & Privilege-Separation Guarantees:**
- **Batteryless phones.** Set `no_battery` on every phone powered by its USB port alone.
  The watchdog and privileged helper independently refuse a power cycle and explicit
  power-off for that serial, even if forced. Non-power recovery and power-on remain
  available. Update the root-owned helper and its package as well as the Master.
  Keep `allow_uhubctl` disabled while versions differ.
- **Update Lock Deferral:** Automatically pauses all recovery while `.phonecluster/update.lock` is held by `pc auto-update`, rollback, or Profile Vault backup/restore.
- **Unplugged Detection (`device_absent`):** Checks `/sys/bus/usb/devices/` first; if a phone's USB serial is physically absent, logs `device_absent` and never attempts blind resets.
- **Root helper runs only root-owned code:** The service starts `python3 -I` on the helper with `--package-root /opt/phonecluster`, and the helper refuses to start as root if that tree (or any parent directory, or `__pycache__`) is owned or writable by a non-root user. The PhoneCluster account therefore cannot turn its own checkout into root code execution.
- **Zero `sudo` (`SO_PEERCRED`):** The unprivileged Master connects to `/run/phonecluster/usb-recover.sock` (`SocketMode=0660`, `SocketGroup=phonecluster`). `scripts/phonecluster-usb-recover.py` inspects the kernel-verified peer UID/GID via `SO_PEERCRED`, enforces a `4096`-byte JSON cap, and **re-validates `{node_id, serial}` against `cluster.json`** before running any whitelisted action (`shell=False`).
- **Mode-Aware 3-Stage Escalation:**
  - *Stage 1:* `adb` nodes run `adb reconnect` + forward/reverse tunnel re-apply; Layer-3 `/30` nodes attempt pinned-TLS Wi-Fi `POST /usb/reconcile-ip` (Dual-Plane) or bounce `pcusb<idx>` via `ip link` + `/30` re-apply.
  - *Stage 2:* Sysfs soft re-enumeration (`authorized` `0` → `1`) only after verifying the sysfs device serial still matches the enrolled phone.
  - *Stage 3 (Opt-in `allow_uhubctl: true` ONLY):* Hub port power cycle via `uhubctl`.
- **Raspberry Pi & Storage Safety Guard for `uhubctl`:** Before running Stage 3, PhoneCluster inspects the USB hub topology and **hard-refuses** any hub that is ganged/non-PPPS, shares a host USB Ethernet chip (`smsc95xx`, `lan78xx`, `r8152`, `asix`, `ax88179_178a` — common on Raspberry Pi 3/4), or shares a mounted USB root/backup drive! Verify your external powered hub supports per-port power switching (`uhubctl` lists `ppps`) before enabling `allow_uhubctl`.

### 6. Dashboard & `pc doctor` Audits
- Open **Advanced tools → Network, gateway & USB → USB Hardening, Link Health & Watchdog** for live USB driver badges (`cdc_ncm`/`cdc_ether` preferred; `rndis_host` informational), USB speed, `power/control`, RX/TX error spikes, one-click previews of `75-udev` / `nftables` / `USBGuard` / `Socket Helper`, and Watchdog policy controls (mutating controls return **`HTTP 403`** unless the dashboard runs with `--require-auth`).
- Run **`pc doctor`** to audit `75-phonecluster-usb.rules`, USB driver/cable error spikes, IPv4/IPv6 isolation (plus air-gapped NTP check), USBGuard BadUSB rule precedence, `~/.android/adbkey` permissions (`0600`), and mode-aware ADB posture.

## USB Radios on the Hub: Zigbee, Z-Wave and LoRa for Apps on the Phones

In the hub setup the Master is the USB host, so a Zigbee coordinator, Z-Wave stick or LoRa module
plugged into the hub belongs to the Master. A phone cannot open it directly. Most of these radios are
USB serial devices, though, and the software that drives them accepts a serial port over TCP. So the
Master shares the stick's serial port on a TCP port, and Home Assistant or Zigbee2MQTT on any phone
connects to it.

```bash
pc serial-bridge list                                  # adapters on the Master, e.g. /dev/serial/by-id/usb-ITead_Sonoff_...
pc serial-bridge add zigbee /dev/serial/by-id/usb-ITead_Sonoff_Zigbee_3.0_USB_Dongle_Plus_...-if00-port0
pc serial-bridge service --apply                  # keeps it running, also after reboots and re-plugs
pc usb-hub isolate --apply                        # only if you use USB isolation: opens the bridge port to the phones
```

Then point the app at the Master's address as the phones see it (`10.77.<k>.1` in RNDIS mode, the
Master's LAN IP on Wi-Fi):

| App | Setting |
|---|---|
| Home Assistant ZHA | Add the Zigbee integration, choose to enter the radio path manually: `socket://<master-ip>:6638` and the radio type (EZSP for Sonoff -E / SkyConnect, ZNP for Sonoff -P / CC2652) |
| Zigbee2MQTT | `pc apps deploy zigbee2mqtt --env ZIGBEE2MQTT_CONFIG_SERIAL_PORT=tcp://<master-ip>:6638 --env ZIGBEE2MQTT_CONFIG_SERIAL_ADAPTER=ember` (or `zstack`) |
| Z-Wave JS UI | `pc apps deploy zwave-js-ui --env ZWAVE_PORT=tcp://<master-ip>:6639` (add the stick as a second bridge with `--port 6639`; `smart-home-radios-stack` deploys it with Mosquitto and Zigbee2MQTT) |
| LoRa / Meshtastic serial modules | Any app that takes a TCP serial port; add the module with its baud rate, e.g. `--baud 9600` |

**Seeing it:** the dashboard's **Apps** tab has a **USB radios on the Master** card. It shows each shared stick, whether it
is plugged in, which phone's app is using it, the traffic, and refused connections. It has copy-ready settings for Home
Assistant and Zigbee2MQTT, **Share** buttons for sticks that are not shared yet, and **Stop sharing** (sharing and
stopping need dashboard login: `pc dashboard-login on`). The Zigbee2MQTT and Home Assistant deploy forms offer the
shared stick, `pc serial-bridge list` shows the same live status, and `pc top` shows a one-line summary at the bottom.
Bridges added or removed (dashboard or CLI) start or stop within a few seconds; the service never needs a restart.

How the bridge behaves:
- **One owner per radio.** Only one app can talk to a radio at a time. A new connection replaces the
  previous one, so a restarted Zigbee2MQTT or Home Assistant is never locked out by its own stale connection.
- **Only cluster nodes can connect.** The port has no login, so the bridge accepts only the cluster's
  own nodes and the Master itself (loopback, used by ADB-mode tunnels). Add more with `--allow IP|CIDR`.
- **Unplug and re-plug are handled.** When the stick disappears the app is disconnected, and the bridge
  reopens the stick as soon as it is back. Using the `/dev/serial/by-id/...` name (`add` picks it for
  you) keeps working when the tty number changes.
- **ADB mode (Mode 1):** phones reach the Master through ADB tunnels. Add a reverse tunnel for the
  bridge port on each phone: `adb -s <serial> reverse tcp:6638 tcp:6638`, then use `127.0.0.1:6638` on the phone.
- Some Ember/EZSP sticks need hardware flow control: `pc serial-bridge add zigbee <device> --rtscts`.
- Keep the link stable: a Zigbee network does not like its coordinator connection dropping, so a wired
  hub link is better than Wi-Fi. A network-native coordinator (SLZB-06, TubesZB) skips USB entirely.
