# Workloads & Automation Cookbook

PhoneCluster turns all your phones into one unified pool for parallel scripts, compiling, local AI, and smart-home automation.

---

## 1. Parallel Scripts & Batch Jobs (`pc map`)

### Run a file of shell commands across all cool, ready phones
Create `jobs.txt` (one command per line; `#` lines ignored):
```bash
echo "Task A on $PHONECLUSTER_NODE_ID"
python3 -c "print(sum(range(5_000_000)))"
ffmpeg -i input1.mp4 -c:v libx264 out1.mp4
```
Dispatch across the entire cluster with automatic thermal throttling & failover:
```bash
pc map --jobs-file jobs.txt --retries 2 --output-jsonl results.jsonl
```
Choose a new `--output-jsonl` path for every batch, or pass `--resume` to continue an interrupted batch (already-succeeded task indices are skipped and remaining results are appended):
```bash
pc map --jobs-file jobs.txt --output-jsonl results.jsonl --resume
```

### Auto-Bootstrapping Script Dependencies (`# pc-requires:`) & Tier 2 Chroot Execution
Add a `# pc-requires:` comment in the first 30 lines of any inline Python or shell script to auto-install missing packages on the worker (Python packages install into a cached per-worker job venv; `apt:` and `pkg:` check installation idempotently):
```python
# pc-requires: pip:requests apt:jq
import requests
print(requests.__version__)
```
Run ad-hoc commands inside a rooted Android/LineageOS Tier 2 Debian 13 ARM64 chroot directly from Master:
```bash
pc run --target tier:2 --chroot "cat /etc/debian_version && uname -m"
```

The worker caps captured output and clips it further when JSON encoding would exceed the response limit. The resulting text includes a truncation marker. Write full logs or binary results to files when you need to retain the complete output.

### Ship & run a local Python or Bash script (zero manual `scp`!)
Edit your script once on the Master phone (or paste it in the Web Control Center → **2. Run & Parallel Jobs**):
```bash
pc map \
  --script examples/sample_job.py \
  --args-file examples/sample_args.txt \
  --output-jsonl prime_results.jsonl
```
Every job automatically receives cross-tier context environment variables:
- `PHONECLUSTER_NODE_ID` (e.g. `node0`, `node1`, `node2`)
- `PHONECLUSTER_TASK_INDEX` (`0`, `1`, `2`, ...)
- Live cross-tier service endpoints discovered across every phone (`PHONECLUSTER_MQTT_HOST`, `PHONECLUSTER_MQTT_URL`, `PHONECLUSTER_HOMEASSISTANT_URL`, `PHONECLUSTER_ADGUARD_URL`, `PHONECLUSTER_LLAMA_API_URL`, `PHONECLUSTER_POOL_COMPUTE_HOSTS`, `PHONECLUSTER_POOL_SERVICES_HOSTS`, `PHONECLUSTER_POOL_DOCKER_HOSTS`, etc.)

### Scheduled jobs (`pc cron`)

```bash
pc cron enable
pc cron add nightly-clean '0 3 * * *' --kind command --command 'rm -rf ~/scratch/*'
pc cron add backup_verify '30 4 * * *'
pc cron list
```

- Schedules are in the Master's local time, which `pc cron list` names. A nightly job runs once a night, also when the clock changes. The dashboard on the Master starts the jobs, so it must be running. It notices new jobs by itself.
- A command runs on the coolest phone that may take work, for up to 5 minutes. `pc cron list` and the dashboard (Advanced tools → Phones & alerts → Advanced) show the exit code and the end of its output.
- A job that is still running is not started a second time. Jobs that are due during a power cut run once when the power is back (needs `pc ups`).
- A failed job sends an alert if [alerts](SETUP_GUIDE.md#1-push-alerts--dead-mans-switch-pc-alerts) are on.

Built-in jobs run on the Master:

| Job | What it does | Fails when |
| :--- | :--- | :--- |
| `health_check` | Checks that every phone in service answers and may take work | a phone is off, too hot or low on battery |
| `backup_verify` | Restore test for the newest backup of every installed app, like `pc backup verify` | a backup is damaged, or there is none yet |
| `storage_audit` | Free space, mounts and log size of the Master | the disk is almost full or read-only |
| `digest_audit` | Counts which container images in the catalog have a fixed version | a profile is unreadable |
| `standby_sync` | Sends the settings, certificates and secrets, encrypted, to the standby Master | none is set up, or it cannot be reached |

---

## 1B. Mixed-Tier Heterogeneous Clusters (Tier 1 + Tier 2 + Tier 3 as One System)

You can mix different phone OS tiers inside a single `config/cluster.json` (see [`examples/mixed_cluster.example.json`](../examples/mixed_cluster.example.json)):
- **Tier 1 (`compute` pool)** — Unrooted Termux phones for parallel Python/Rust scripts, `llama.cpp`, `distcc`.
- **Tier 2 (`services` pool)** — Rooted Native Debian 13 ARM64 chroot phones for Mosquitto MQTT, AdGuard Home DNS, Zigbee2MQTT, Tailscale/WireGuard.
- **Tier 3 (`docker` pool)** — Custom Kernel + Droidspaces phones for Docker containers (Home Assistant Container, microservices).

### Automatic Workload Routing
By default, `pc run`, `pc map`, the web terminal (dashboard → Advanced tools → Terminal), and `pc top` (`x` key) use `--target auto`:
- Commands containing `docker`, `podman`, `k3s`, `kubectl` route **strictly** to **Tier 3 (`docker`)** — never failing on unrooted Termux phones.
- Commands containing `apt`, `mosquitto_pub`, `systemctl`, `adguardhome`, `psql`, `redis-cli` route **strictly** to **Tier 2 (`services`)** (or Tier 3 Debian).
- General compute, Python, compilers, and `llama.cpp` prefer **Tier 1 (`compute`)** and automatically **spill over** to cool Tier 2/3 phones if Tier 1 is busy or thermally throttled.

You can also target any group explicitly:
```bash
pc pools                                            # Inspect all Tier/Pool capacities
pc run --target tier:1 "python3 benchmark.py"       # Tier 1 Termux pool only
pc run --target tier:2 'mosquitto_pub -h "$PHONECLUSTER_MQTT_HOST" -p "${PHONECLUSTER_MQTT_PORT:-1883}" ${PHONECLUSTER_MQTT_PASSWORD:+-u "$PHONECLUSTER_MQTT_USERNAME" -P "$PHONECLUSTER_MQTT_PASSWORD"} -t test -m hi'
pc run --target tier:3 "docker ps"                  # Tier 3 Docker pool only
pc run --target pool:docker "docker compose ps"     # Target by pool name
```

### Cross-Tier Service Discovery & Pipelines
Phones on different tiers communicate without hardcoded IPs:
```bash
pc services                         # Table of live services across all tiers
eval "$(pc services --env)"         # Export $PHONECLUSTER_MQTT_HOST, $PHONECLUSTER_HOMEASSISTANT_URL, etc.
pc services --hosts                 # Paste into AdGuard Home DNS Rewrites or /etc/hosts (mqtt.cluster, ha.cluster...)
pc pipeline examples/cross_tier_pipeline.json   # Run Tier 1 -> Tier 2 -> Tier 3 chained workflow
```
In pipelines, every step automatically receives `$PHONECLUSTER_PREV_STDOUT`, `$PHONECLUSTER_STEP_{N}_STDOUT` (all earlier steps), `$PHONECLUSTER_PREV_NODE`, `$PHONECLUSTER_PREV_TIER`, and all live `$PHONECLUSTER_*` service URLs! You can also build and run pipelines visually without writing JSON in **dashboard → Advanced tools → Batch & pipelines (visual pipeline builder)**.

---

## 2. Distributed C/C++ Compiler PC (`distcc`)

Make sure every phone runs the same `clang` version (`pkg install clang distcc` on Termux or `apt install clang distcc` on Debian 13).

1. Start `distccd` across all ready phones in one command (or click **Start All** in Web UI → **Workloads**):
   ```bash
   pc run --target all "bash ~/phonecluster/scripts/05_workload_helpers.sh distcc-start 192.168.1.0/24"
   ```
2. Dynamically export `DISTCC_HOSTS` containing **only** currently cool, healthy phones:
   ```bash
   eval "$(pc distcc-env)"
   echo "$DISTCC_HOSTS"
   make -j16 CC="distcc clang" CXX="distcc clang++"
   ```

---

## 3. Local AI (`llama.cpp` — Data Parallel vs. RPC Pooling)

### Fastest on 4 GB phones: Data-Parallel Compact Models
Because LLM decode speed is memory-bandwidth bound (~7–9.5 GB/s effective CPU decode on older LPDDR4X phones), running compact quantized models **independently per phone** gives far higher total throughput than splitting one large model over Wi-Fi:
- `Qwen2.5-1.5B-Instruct Q4_K_M` (~1.1 GB RAM, ~6.4–8.6 tok/s per phone)
- `Gemma 4 E2B` (~1.4 GB RAM)
- `Llama 3.2 3B Q4_0` (~2.0 GB RAM, ~3.5–4.8 tok/s per phone)

Use `pc map` to process batches of prompts across all 3 phones concurrently!

### Pooling RAM Across Phones (`llama.cpp` RPC)
Use RPC on a trusted, isolated network. Build compatible versions on the inference host and each worker.

1. Compile `llama.cpp` with `-DGGML_RPC=ON` on each phone:
   ```bash
   git clone https://github.com/ggml-org/llama.cpp ~/llama.cpp
   cmake -S ~/llama.cpp -B ~/llama.cpp/build -DGGML_RPC=ON
   cmake --build ~/llama.cpp/build -j
   ```
2. Use **Start RPC Workers** in the dashboard, or explicitly select a worker. The helper accepts `ggml-rpc-server` and older builds named `rpc-server`.
   ```bash
   pc run --target node1 'bash ~/phonecluster/scripts/05_workload_helpers.sh llama-rpc-start ~/llama.cpp 50052'
   ```
   llama.cpp RPC has no authentication, so `rpc-server` binds `127.0.0.1` and a PhoneCluster guard owns port `50052`. The dashboard button lets every cluster node through; a manual `pc run` start admits only the Master and the phone itself unless you pass extra IPs/CIDRs as the 4th argument (`... llama-rpc-start ~/llama.cpp 50052 0.0.0.0 192.168.1.50`).
3. Verify that the inference host can reach the workers. The generated flag lists direct addresses and excludes ADB control forwards. If the inference host is not a cluster phone (for example a desktop PC), add its IP to `"network": {"llama_rpc_clients": ["192.168.1.50"]}` in the Master's `cluster.json` and restart the RPC workers. Rejected clients are logged in `~/phonecluster/logs/llama-rpc-50052.log` on each worker.
   ```bash
   if RPC_FLAG="$(pc llama-rpc)"; then
     ~/llama.cpp/build/bin/llama-cli -m model-q4_k_m.gguf ${RPC_FLAG} -p "Summarize distributed computing."
   fi
   ```
4. Use **Stop All** to stop services started by the helper. Upgrade the workers before using this action so it can reach phones during a job or thermal block.

### One big model, split over several phones automatically

If a model does not fit in the memory of one phone, PhoneCluster can put some of its layers on other phones. `phonecluster/model_split.py` reads the header of the model file (not the whole file), picks the fewest phones with enough free memory, and makes normal supervised apps from the result:

- `<name>` runs on the **head** phone. It stores the model file, computes the first layers and answers the chat page and OpenAI-compatible API on port 8117, with a generated key (`pc apps credentials <name>`).
- `<name>-part-1`, `<name>-part-2`, ... lend the memory of the other phones and compute the layers they hold.
- `<name>-stack` starts them all on the planned phones.

```bash
pc apps split https://huggingface.co/<owner>/<model>/resolve/main/<file>.gguf
```

This only shows the plan: which phones it would use and what each needs. Add `--deploy` to start it, and `--ctx 4096` for longer conversations.

**This adds memory, not speed.** The phones work one after another, so an answer takes at least as long as on one phone that had enough memory. If the model fits on one phone, the planner says so and does not split it. A smaller model on one phone is almost always the better choice; split only when you want the bigger model.

#### What was measured

Tested with llama.cpp b13681 in containers on one x86 laptop that was busy with other work, not on real phones. Each container had a hard memory limit and no swap, and the file cache was emptied first. The ARM64 build of the same version exists but was not run.

| Test | Result |
| --- | --- |
| SmolLM2 360M Q8 (386 MB file), whole, limit 256 MB | Stopped by the memory limit while loading (with memory mapping off) |
| The same model, whole, no tight limit | 526 MB used |
| The same model over a head and 3 parts, 256 MB each | Works. Parts peaked at 147, 148 and 187 MB. The head used 42 MB plus file cache up to its limit |
| Answers at temperature 0, whole and split | Identical text, for 2 prompts with this model and 2 with Qwen3 0.6B Q4_0 |
| Qwen3 0.6B, one CPU core per container | Whole: about 16 to 21 tokens/s. Split over 4: 11 to 12. Split with the link limited to 300 Mbit/s and about 1 ms round trip: 9 |

| Network use | Amount |
| --- | --- |
| Loading | The size of the layers on the other phones, once per start. SmolLM2 sent 287 MB in about 9 seconds at 300 Mbit/s. An 8B model with 2.5 GB on other phones needs at least 70 seconds |
| Per generated token, 3 parts | About 45 KB (SmolLM2) and 50 KB (Qwen3), in about 120 small packets |
| Per generated token if the output matrix were on a part | About 236 KB (SmolLM2), because a number for every word in the vocabulary comes back. So it stays on the head |

At 300 Mbit/s, 50 KB take about 1.5 ms. On a phone that needs 300 ms or more per token, the USB link is therefore not the slow part. The phone processors are.

#### When a phone goes away

llama.cpp cannot continue without one of its parts. It either stops at once or waits forever. The start script (`scripts/apps/llama_split_start.sh`) handles both:

- The app on a part restarts: the running answer is lost, and the head loads the model again. This took 8 seconds in the test with a small model.
- A part disappears without a goodbye (cable pulled, phone off): the head notices that no step finishes (after 5 minutes, or about a minute when data stays unanswered), stops the server and waits. When the phone is back, it loads the model again without help.
- The head disappears: a part notices the new connection behind the dead one and starts over for it.

An idle head sends itself a one-word request every 10 minutes. It keeps the connections open and finds a lost phone before you do.

#### Limits

- **RPC has no login and is not made for open networks.** Each part's port has an `allow_from` list with only the addresses of the head's phone, and no port on the Master. Other apps on the head's phone can still reach it, and the traffic is not encrypted. The planner therefore needs phones that can enforce `allow_from`: Tier 3, or Tier 2 with Podman.
- If the head's phone gets another IP address, the parts refuse it. Give it a fixed address, or plan the split again. The same goes for moving one of the apps by hand.
- The phones need IPv4 between them. llama.cpp RPC does not connect to IPv6 addresses.
- The published llama.cpp images are built without RPC. Every phone downloads the official release build of the same version instead (20 to 25 MB, checked against a fixed SHA-256). Do not mix versions.
- The head needs free storage for the whole model file. A broken download continues, and the file is checked against its SHA-256.
- Only single-file GGUF models without a login. Not supported: embedding and encoder models, picture or speech parts, and families that keep a running state (Mamba, RWKV, Jamba, Falcon-H1, Granite hybrid, LFM2, Qwen3-Next). Other families were not all tried.
- One conversation at a time.
- The layer cache of llama.cpp (`-c` on the parts) is not used. It only stores tensors larger than 10 MB, which leaves out part of a typical model, needs that space on every phone, and a file cut off by a power loss would be loaded without a check. Loading again over USB is slower but safe.

---

## 4. OpenMPI Parallel Computing

```bash
pc mpi-hostfile -o ~/hosts.mpi
mpirun --hostfile ~/hosts.mpi -np 16 ./my_mpi_program
```

---

## 5. Automated 24/7 Battery Guard Webhook (Home Assistant / Smart Plug)

For unrooted Termux phones running 24/7, set `safety.battery_webhook_url` in `config/cluster.json`:

```json
"safety": {
  "max_temp_c": 40.0,
  "resume_temp_c": 37.0,
  "battery_low_pct": 45,
  "battery_high_pct": 60,
  "battery_webhook_url": "http://192.168.1.201:8123/api/webhook/phonecluster_battery"
}
```

The guard requests `charge_off` at or above 60% while charging and `charge_on` at or below 45% while discharging. An overheated phone or a hazardous battery reading takes priority at any charge level. The guard requests `charge_off` and reports `thermal_throttle` or `battery_hazard`. After a battery hazard, it continues to request power off as needed until a fresh `GOOD` reading. Automatic restoration requires that health reading, a valid temperature below the high threshold, and an open thermal gate. Verify that your phone reports both health and temperature before relying on automatic restoration. The thermal gate blocks new jobs. Jobs already running continue.

When webhook delivery fails, the guard retries on the first check at least 30 seconds later if the reading still calls for the same event. After successful delivery it observes `webhook_cooldown_sec` for repeated events. A change in requested charger direction is sent immediately on the next check.

```json
{
  "event": "charge_off",
  "node_id": "node1",
  "message": "Battery at 62% (CHARGING) >= 60%. Cut charger power...",
  "battery_pct": 62,
  "battery_status": "CHARGING",
  "temp_c": 34.2,
  "timestamp": 1795450000
}
```

### Example Home Assistant Automation (Toggle Wi-Fi Smart Plug)

Each entry in `chargers` pairs a node ID with its dedicated plug. Use the node IDs and switch entities that match your wiring.
```yaml
alias: PhoneCluster 24/7 Battery Guard
mode: queued
variables:
  chargers:
    node1: switch.node1_charger
    node2: switch.node2_charger
trigger:
  - platform: webhook
    webhook_id: phonecluster_battery
    local_only: true
condition:
  - condition: template
    value_template: "{{ trigger.json.node_id in chargers }}"
action:
  - choose:
      - conditions: "{{ trigger.json.event == 'charge_off' }}"
        sequence:
          - service: switch.turn_off
            target:
              entity_id: "{{ chargers[trigger.json.node_id] }}"
      - conditions: "{{ trigger.json.event == 'charge_on' }}"
        sequence:
          - service: switch.turn_on
            target:
              entity_id: "{{ chargers[trigger.json.node_id] }}"
```

---

## 6. Unified Apps, Cross-Tier Service Supervisor, Master Ingress & Custom Thermal Controls

Deploy long-running apps and multi-service stacks across Tier 3 (Ubuntu Touch Snap Docker), Tier 2 (rooted Debian 13 chroot), and Tier 1 (Termux) with automatic RAM/thermal placement, restart backoff, rolling logs, and zero-pip TCP/UDP Master Ingress:

```bash
# Browse starter & engineering expansion catalog by category or keyword
pc app catalog --category engineering
pc app catalog --category printfarm
pc app catalog --search vhdl

# Run parallel engineering & FRI UNIZA simulation sweeps (`examples/simulations/`)
pc map --script examples/simulations/reliability_tmr_mc.py --repeat 4 --output-jsonl tmr.jsonl
pc map --script examples/simulations/discrete_event_queue.py --repeat 4 --output-jsonl queue.jsonl

# Smart-place & deploy an app or ordered stack (auto-exposes configured ports via Master Ingress)
pc apps deploy homestack
pc apps deploy minecraft-paper --env EULA=TRUE --env MEMORY=2G
# Services without a login (Wyoming speech, Kiwix): only the listed hosts may connect (Tier 3 + Master Ingress)
pc apps deploy kiwix-offline-wiki --allow-from 192.168.1.0/24

# Show the per-cluster logins generated at deploy time (MQTT, Redis, code-server, Grafana, ...)
pc apps credentials homestack

# Manage supervised services & bounded logs
pc apps ps
pc apps logs minecraft-paper --tail 200
pc apps restart minecraft-paper
pc apps remove minecraft-paper

# Import a custom JSON app/stack profile with 2-step security review (saved under apps/custom/)
pc apps import my-app.json            # Step 1: audit warnings, commands & ports
pc apps import my-app.json --yes      # Step 2: confirm and save

# Master Dynamic TCP & UDP Ingress Router (SSRF-locked to registered cluster nodes)
pc expose 25565 node1:25565 --proto tcp
pc expose 30000 node2:30000 --proto udp
pc expose 10200 node2:10200 --allow-from 192.168.1.20   # Drop every other source on connect
pc ingress list
pc ingress serve                      # Headless foreground router (also runs automatically inside `pc dashboard`)
pc unexpose 25565 --proto tcp

# Cluster & Per-Node Thermal Gates (live worker sync + Li-Po safety warnings)
pc thermal status
pc thermal set --block 42 --resume 38 --pause-running 46
pc thermal set --node node1 --block 44 --resume 40 --pause-running 48
pc thermal set --node node1 --clear-override

# Tier 2 Magisk boot persistence (rooted Android/LineageOS)
sudo bash scripts/install_tier2_boot_hook.sh --node-id node2 --dry-run
```

---

## 7. Ready-to-Use Templates (Print Farm, Mechatronics, Embedded, Electrical & Observability)

All templates work with PhoneCluster's secure-by-default services (generated app logins via `pc apps credentials <app|stack>`, password-authenticated Mosquitto, `TUYA_BRIDGE_TOKEN` bearer auth, per-service `APP_API_TOKEN`s for the bundled services' write APIs, and pinned worker TLS via `pc tls status --probe`):

Jobs and pipeline steps receive those service tokens as JSON in `$PHONECLUSTER_APP_TOKENS` (for example `json.loads(os.environ['PHONECLUSTER_APP_TOKENS'])['vibration-fft-analyzer']`), and send them as `Authorization: Bearer <token>`. The Master adds them only when it dispatches a job, never to the dashboard's public endpoints.

### 1-Click Engineering & Lab Stacks (`apps/`)
- **3D print farm**: `pc apps deploy unified-printfarm-stack` (start here; `printlab-complete-stack` with air safety and MQTT, `printfarm-starter-stack` on one phone, `klipper-fleet-stack` or `bambu-local-farm-stack` as alternatives, `fdm-monster` for existing OctoPrint/Klipper printers). Add-on: `printfarm-slicer-studio-stack` (browser slicing). See the [Print Farm Guide](PRINTFARM_UNIFIED_GUIDE.md#which-one-should-i-use).
- **Print-lab air safety**: `pc apps deploy printlab-smart-home-stack` next to a farm (Mosquitto + Air Quality Guardian with Home Assistant discovery + print watcher), or `printfarm-ai-stack` for a single printer without a farm.
- **Mechatronics & Robotics Lab**: `pc apps deploy mechatronics-robotics-lab-stack` — Mosquitto + Node-RED PLC Lab + 3-Axis Vibration FFT + ROS 2 / Foxglove Edge.
- **Electrical & Embedded Lab**: `pc apps deploy electrical-embedded-lab-stack` — Mosquitto + DSP Signal Workbench + CAN-Bus Automotive Lab + Engineering JupyterLab.
- **FRI Student DevKit / DB / Observability / AI**: `fri-student-devkit-stack`, `db-student-stack`, `observability-stack`, `ai-workshop-stack`.
- Retrieve every generated login in one command: `pc apps credentials <stack-name>`.

### Cross-Tier Pipeline Templates (`examples/pipelines/` & dashboard Batch & pipelines)
Run with `pc pipeline <file>` or load directly in **dashboard → Advanced tools → Batch & pipelines (starter templates)**:
- [`examples/cross_tier_pipeline.json`](../examples/cross_tier_pipeline.json) — Tier 1 Compute → Tier 2 Authenticated MQTT → Tier 3 Docker.
- [`examples/pipelines/printfarm_health_and_air_audit.json`](../examples/pipelines/printfarm_health_and_air_audit.json) — Print-Lab Fleet & Air-Quality Hub check → Authenticated MQTT audit + Tier 3 `go2rtc` status.
- [`examples/pipelines/mechatronics_vibration_and_plc.json`](../examples/pipelines/mechatronics_vibration_and_plc.json) — 3-Axis Vibration FFT burst → Klipper Input Shaper recommendation → Authenticated MQTT for Node-RED PLC.
- [`examples/pipelines/embedded_can_dsp_regression.json`](../examples/pipelines/embedded_can_dsp_regression.json) — DSP Butterworth IIR design + CAN-Bus ECU bitfield decode verification.
- [`examples/pipelines/materials_fea_and_thermal_report.json`](../examples/pipelines/materials_fea_and_thermal_report.json) — Tier 2 solver toolchain readiness + Tier 1 simulation sweep + thermal audit.
- [`examples/pipelines/cluster_tls_and_security_audit.json`](../examples/pipelines/cluster_tls_and_security_audit.json) — Verify worker `openssl`/TLS cert readiness and service auth across every node.

### Hardware, PLC, Smart-Home, Camera & Metrics Templates (`examples/`)
- **ESPHome (`examples/esp32/`)**:
  - `esphome_air_monitor_scd41_ens160_sfa40.yaml` — Fused SCD41 + ENS160 + SFA40 air monitor (`pc apps credentials mosquitto`).
  - `esphome_fan_pwm_and_slowpwm.yaml` — 25 kHz EC/DC PWM & slow-PWM SSR exhaust fan controller.
  - `esphome_filament_dryer_and_enclosure.yaml` — Filament drybox & printer enclosure SHT40/door/heater monitor with thermal runaway cutoff.
  - `esphome_adxl345_vibration_node.yaml` — Mechatronics & 3D printer ADXL345 vibration RMS + stepper-motor temperature telemetry node.
- **Node-RED PLC (`examples/nodered/`)**:
  - `mechatronics_plc_and_printlab_flows.json` — Importable flows wired to `${MQTT_USERNAME}` / `${MQTT_PASSWORD}` and `Authorization: Bearer ${TUYA_BRIDGE_TOKEN}` for Print-Lab air alerts/override, Tuya DPS control, Vibration FFT monitoring, and CAN-Bus ECU alarms.
- **Home Assistant (`examples/homeassistant/`)**:
  - `printlab_bridge_automations.yaml` — Bidirectional fleet, occupancy, and manual-override yield bridge.
  - `printlab_lovelace_dashboard.yaml` — Generic Lovelace dashboard card layout for Print-Lab air quality, fume anomaly, filament moisture, exhaust control, and sanitizer safety.
- **Cameras & Observability (`examples/go2rtc/`, `examples/prometheus/`)**:
  - `examples/go2rtc/go2rtc.example.yaml` — Multi-printer MJPEG/RTSP/Bambu/USB camera config for `go2rtc-camera-hub` + `printfarm-ai-watcher`.
  - `examples/prometheus/prometheus.example.yml` — Prometheus scrape config targeting `air-quality-ai-guardian` (`:8182/metrics`) and cluster exporters.

### Parallel Simulation Templates (`examples/simulations/` & `pc map`)
- `pid_motor_tuning_sweep.py` (Mechatronics DC motor / robotic joint PID tuning sweep, zero external deps)
- `thermal_enclosure_pid_sim.py` (Print Farm enclosure thermal & VOC purge mass-balance sweep, zero external deps)
- `reliability_tmr_mc.py`, `discrete_event_queue.py`, `solar_microgrid_sweep.py`, `fea_cantilever_sweep.py`, `vhdl_regression_sweep.py`, `spice_monte_carlo.py`, `lammps_sweep.py`.
