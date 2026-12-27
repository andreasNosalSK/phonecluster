# REST & Discovery API Reference

All HTTP payloads are UTF-8 JSON. Master dashboard endpoints marked *Bearer* require:
```http
Authorization: Bearer <auth_token>
```
Worker endpoints use pinned TLS and signed requests; see [Transport and authentication](#transport-and-authentication).

---

## 1. Worker Agent API (Default Port `8765`, pinned TLS)

### Transport and authentication
- **TLS with certificate pinning.** Each worker serves a self-signed certificate that it creates with the `openssl` command on first start (`~/.phonecluster/tls/`). Clients verify it by the SHA-256 fingerprint of the certificate (DER), stored per node as `tls_fingerprint` in the Master's `cluster.json`. There is no CA and no hostname check, so the same pin works for Wi-Fi, RNDIS USB, and ADB-forwarded `127.0.0.1` endpoints. The Master checks the pin before sending any request bytes and refuses a mismatch. TLS 1.2 is the minimum.
- **Plain HTTP during migration.** The same port also answers plain HTTP (the worker looks at the first byte of each connection) until `network.require_worker_tls` is on; then plain-HTTP clients get `426 Upgrade Required` with a JSON `error`. The Master itself uses plain HTTP only for nodes with `legacy_http: true` and for endpoints on its own machine (loopback or its own addresses, never ADB forwards).
- **Request signing on top of TLS.** The Master sends `Authorization: PC-HMAC-SHA256 ts=<unix seconds>,nonce=<16-64 hex>,sig=<hex>`, where `sig = HMAC-SHA256(node_token, "PC-V1|<METHOD>|<path>|<ts>|<nonce>|<sha256(body) hex>")`. Workers allow 60 s of clock skew and accept each nonce once. A legacy `Authorization: Bearer <node_token>` is accepted unless `network.require_signed_requests` is on.
- **Checking a worker by hand.** The fingerprint from `openssl s_client -connect 192.168.1.202:8765 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256` must match `pc tls status` on the Master and `pc tls show` on the phone.
- **Config fields.** Per node: `tls_fingerprint` (64 hex digits; the `AB:CD:...` form is accepted on input) and `legacy_http` (boolean, default `false`). Cluster-wide: `network.require_worker_tls` (boolean, default `false`).

### `GET /health` *(Auth required)*
Returns live node telemetry, thermal/RAM readiness, active jobs, and detected local services.
```json
{
  "node_id": "node1",
  "role": "worker",
  "os_env": "termux",
  "cpu_cores": 8,
  "load_1m": 0.42,
  "mem_total_mb": 3512,
  "mem_available_mb": 1920,
  "battery_pct": 54,
  "temp_c": 34.5,
  "battery_status": "DISCHARGING",
  "overheated": false,
  "ready_for_jobs": true,
  "not_ready_reasons": [],
  "active_jobs": 0,
  "max_concurrency": 2,
  "tools": {"python3": true, "distccd": true},
  "services": {"sshd_8022": true, "distccd_3632": true, "llama_rpc_50052": false},
  "service_features": ["port_allow_from"],
  "tls": {
    "enabled": true,
    "fingerprint_sha256": "79fe7fc9ed2d2cdc70924ff2caf76e613eb94cef7a8965d1c20e1470cf11c083",
    "plain_http_allowed": true
  }
}
```
`tls` is informational. The Master trusts only its pinned fingerprint, never this field. `service_features` lists what this worker's service supervisor can enforce; the Master places a deploy with `allow_from` only on workers listing `port_allow_from`.

### `GET /jobs` *(Auth required)*
Returns `{"active": [...], "recent": [...]}` for jobs on this phone.

### `POST /exec` *(Auth required)*
Executes a shell command or staged inline script inside a new process group (`start_new_session=True`).

- **Shell command payload:**
  ```json
  { "command": "uname -a", "timeout_sec": 120 }
  ```
- **Inline script payload (automatically written to a temporary file, executed, and deleted):**
  ```json
  {
    "script_content": "import sys; print(sys.argv[1])",
    "script_name": "task.py",
    "interpreter": "python3",
    "args": ["hello"],
    "timeout_sec": 120
  }
  ```
- **Responses:**
  - `200 OK`: `{"job_id", "node_id", "returncode", "timed_out", "cancelled", "duration_sec", "stdout", "stderr"}`
  - `503 Service Unavailable`: Node is overheated, low on RAM, or at `max_concurrency` (signals Master to re-route the job).

### `POST /cancel` *(Auth required)*
Terminates a running job's entire process group (`SIGTERM` → `SIGKILL`):
```json
{ "job_id": "map-0004" }
```

### `GET /services` *(Auth required)*
Lists all worker-supervised services (`name`, `adapter`, `status` [`running`|`stopped`|`restarting`|`thermal_paused`|`failed`], `pid_or_id`, `restarts`, `uptime_sec`, `ports`, `persistent_dir`, `autostart`, `ram_mb_reserved`, `thermal_pausable`, `ingress_relay_from`). A service with restricted ports also has `port_guards` (one entry per guarded port: `proto`, `port`, `loopback_port`, `bind`, `allow_from`, `relay_from`, `listening`, `denied_connections`, `last_denied_from`) and, when the phone's Docker setup lets LAN hosts reach containers directly, `guard_warnings`.

### `POST /services/deploy` *(Auth required)*
Validates and deploys a supervised service using `tier3_docker` (Snap-confined under `~/phonecluster/docker-data/`), `tier2_debian` (Debian 13 ARM64 chroot), or `tier1_termux`. Enforces Snap confinement, blocks `--privileged` / `docker.sock` / `cap_add: ALL`, persists metadata to `~/.phonecluster/services.json`, and attaches exponential restart backoff + rolling logs.

A port may carry a source allowlist, `"ports": [{"proto": "tcp", "internal": 10200, "expose": 10200, "allow_from": ["192.168.1.20"]}]`, plus the top-level `"ingress_relay_from"` (the Master's addresses, admitted on ports that have `expose`). Only `tier3_docker` with bridge networking accepts it: the container is published on `127.0.0.1` and a guard opens the real port. `tier2_debian`, `tier1_termux` and `network_mode: "host"` answer `400` with the reason ([details](SECURITY.md#source-allowlists-for-ports-without-a-login-allow_from)).

For `tier3_docker` the worker downloads the image before it stops the running version. If the download fails or takes longer than 270 seconds, it answers HTTP 500 and leaves the installed version alone. A slow download goes on in the background, so a later deploy continues from there.

A worker answers before its apps are up. An app that still waits for its start after a worker restart has the status `restarting` and `starting: true`, here and in `managed_services` of `GET /health`.

**Upgrades** (`service_features` lists `app_upgrade`): with `"upgrade": {"from_deployment_id", "deployment_id", "keep_env", "known_env"}` a `tier3_docker` deploy replaces exactly that deployment (409 when another one runs) and takes the new 32-character hexadecimal `deployment_id` from the Master. The worker keeps what it replaced, also across a restart, until the next deploy, `rollback` or removal; `GET /services` shows it as `previous` (`deployment_id`, `image`). `keep_env` names settings whose values only the phone has. `null` keeps every password-like value that the new definition would change or drop, except the names in `known_env`. The reply lists the kept names, never the values.

### `POST /services/prefetch` *(Auth required)*
Downloads up to 32 images in the background, one after another: `{ "images": ["docker.io/library/redis:7-alpine"] }`. The Master sends this for the later apps of a template while the first ones start. It answers at once with `queued`. On battery the worker queues nothing.

With `"wait_sec": 0-60` it starts the downloads, waits that long at most and adds `"images": {"<image>": {"state": "present|downloading|error", "error": "..."}}`. Ask again to go on waiting. Older workers ignore the field and send no `images`.

### `POST /services/<name>/action` *(Auth required)*
Controls a deployed supervised service:
```json
{ "action": "start|stop|restart|remove", "purge_data": false }
```
For container apps, `check` asks the engine and the app's TCP port right now: `{"check": {"deployment_id", "state", "restarts", "health", "port": {"port", "answers"}, "paused"}}`. `rollback` puts back what the last upgrade replaced. It needs `to_deployment_id` (the `previous` one) and a new `deployment_id`, and answers 409 when the worker no longer has it.

### `POST /services/deploy-new` and `POST /services/<name>/action-if-current` *(Auth required)*

The move command uses `deploy-new` to reserve a stopped destination with the same manifest as `deploy` and an optional `move_id` of 32 lowercase hexadecimal characters. An existing registration returns HTTP 409. The response and `GET /services` include `deployment_id` and `bootstrap_pending`. The first start runs the install steps after the operator has restored the application data.

The conditional action takes the same fields as a service action and requires the `if_deployment_id` string from the worker's service list. A changed instance returns HTTP 409. An updated worker reports an empty ID for a registration created before IDs were introduced. A fresh registration receives a new ID.

### `POST /backup/restore-app-new` and `POST /services/deploy-if-absent` *(Auth required)*

Failover requires matching worker support. An unsupported route stops recovery.
The Master never falls back to a merge restore or a replacing deployment.

- `restore-app-new` accepts `app`, `archive_b64` and `archive_sha256`. The worker validates the
  archive and collection report, checks for conflicting registrations or volumes, stages all
  data in a sibling directory, reads it back and publishes to an empty destination in one rename.
  Success includes `restored`, `app`, `node_id`, `snapshot_id`, `archive_sha256` and
  `files_restored`. The count excludes metadata. The older app-restore route uses the same
  worker checks. Whole-vault recovery uses a separate path.
- `deploy-if-absent` accepts the deployment manifest plus a required 32-character lowercase
  hexadecimal `move_id`. The ID is the operation ID recorded by the Master before the request.
  The worker refuses an existing service under the same lock used for registration.
  The Master checks the worker, name, adapter, running state and deployment ID before saving ownership.
- The dashboard sends `expected_source`, `expected_snapshot` and `expected_generation` when
  confirming a restore offer. A mismatch returns HTTP 409. The background job checks the plan again.

### `GET /services/<name>/logs?tail=200` *(Auth required)*
Returns bounded rolling service logs (hard-capped at 1000 lines / 256 KB).

### `POST /config` *(Auth required)*
Live policy push from the Master (`pc push-config`). Every field is optional:
```json
{
  "target_node_id": "node1",
  "max_concurrency": 2,
  "safety": {"max_temp_c": 40.0, "resume_temp_c": 37.0},
  "network": {
    "enforce_worker_source_ip": false,
    "require_signed_requests": false,
    "require_worker_tls": true,
    "allowed_master_ips": ["192.168.1.201"]
  }
}
```
The response confirms `node_id`, `updated`, and `persisted`, plus the effective `require_worker_tls`. A worker that serves no TLS certificate keeps accepting plain HTTP, reports `"require_worker_tls": false`, and adds a `tls_warning`.

### `POST /master/claim` *(Auth required)*
Tells the phone which Master is in charge: `{"node_id", "term", "recovery_hash", "seal"}`, and from a Master at a new
address also `proof` and `ssh_pubkey`. The phone keeps the highest `term`. A signed request with a lower
`X-PhoneCluster-Term` gets `409` with `superseded_by_term` and `seal`. The dashboard does this by itself.

### `POST /config/thermal` *(Auth required)*
Updates live worker thermal thresholds (`block_temp_c`, `resume_temp_c`, `pause_running_at_c`) with enforced hysteresis (`resume_temp_c <= block_temp_c - 1.0`, `block_temp_c <= pause_running_at_c <= 95.0`), persists across restarts in `~/.phonecluster/thermal.json`, and immediately applies to the active thermal auto-pause monitor.

> **Tip:** `POST /exec` also supports optional `"chroot": true` + `"chroot_path"` for ad-hoc Tier 2 Debian chroot commands, and `# pc-requires: pip:pkg apt:pkg pkg:pkg` headers inside inline scripts for automatic dependency bootstrapping.

---

## 2. Master Web Control Center API (Default Port `8080`)

| Endpoint | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /` | None | Accessible btop-inspired HTML/CSS/JS Control Center + Web Terminal. Has an `ETag`; answers `304` to a matching `If-None-Match`, as does the full `GET /api/apps/catalog`. The page loads its script from `/pwa/app-<hash>.js`, which browsers keep and which gets a new name with every update |
| `GET /api/live` | None | Single-request combined `summary`, `jobs`, and `history` (sparklines) payload, gzipped if the client accepts it. Sampled every 4 s while somebody asks for it or something is happening, otherwise every 15 s; `X-PhoneCluster-Sample-Age` gives its age. With `?history=new` and the last answer's `ETag` in `If-None-Match`, `history` may bring only the points since that answer: then it has `added: true`, and `keep` says how many points to keep per line |
| `GET /api/metrics` | None | Time-series ring buffer (last 60 samples) for cluster & per-node CPU/RAM/Temp/Net |
| `GET /api/status` | None | From the live sample, at most 8 s old. Unified cluster summary + per-node health + non-secret safety thresholds + per-node Master→worker transport (`worker_tls`, see [Master→worker TLS controls](#masterworker-tls-controls)) |
| `GET /api/jobs` | None | Live active & recent jobs across every configured phone |
| `GET /api/doctor` | None* | Live local + remote diagnostic & battery safety audit |
| `GET /api/workloads` | None* | Live `distcc_hosts`, `llama_rpc`, `mpi_hostfile`, Home Assistant URLs, Docker nodes, plus `services_info` |
| `GET /api/services` | None* | Live cross-tier Service Mesh (`pools`, `services`, `env` vars, and `.cluster` `dns_hosts`) |
| `GET /api/gateway/status` | None* | Optional Master Network Guard status, policy config, stats, presets, and recent audit events |
| `GET /api/network/audit` | None* | Full Master/Worker network hardening audit, Raspberry Pi & AdGuard detection, open ports, and firewall/AdGuard guides |
| `GET /api/discover` | None* | Runs a 2-second UDP LAN scan and returns discovered phones |
| `GET /api/auth/verify` | Bearer | Validates an `auth_token` before unlocking UI controls |
| `GET /api/settings` | Bearer | Returns full safety settings including `battery_webhook_url` |
| `POST /api/exec` | Bearer | Run a single command (`target`: `auto` default, `tier:1\|2\|3`, `pool:<name>`, `best`, `all`, or `node_id`) |
| `POST /api/terminal/exec` | Bearer | Run an interactive Web Terminal command with smart auto-routing & persistent `cwd` (`cd` support) |
| `POST /api/map` | Bearer | Run a parallel batch of shell commands or inline script + args (supports `target` & `workload_hint`) |
| `POST /api/pipeline` | Bearer | Execute a multi-step cross-tier pipeline chaining outputs (`PHONECLUSTER_PREV_STDOUT` & `PHONECLUSTER_STEP_{N}_STDOUT`) across Tier 1/2/3 |
| `POST /api/services/custom` | Bearer | Register a custom service (`name`, `url`) in the Cross-Tier Service Mesh and save atomically |
| `POST /api/services/custom/remove` | Bearer | Remove a custom service from the Service Mesh |
| `POST /api/services/probe` | Bearer | Measure TCP reachability & latency to a registered Service Mesh endpoint |
| `POST /api/gateway/settings` | Bearer | Enable/disable Master Network Guard, change policy (`allowlist`/`monitor`/`block_all`), edit domains/ports |
| `POST /api/gateway/allow-domain` | Bearer | One-click approve a blocked domain into the Network Guard allowlist |
| `POST /api/gateway/quarantine` | Bearer | Instantly quarantine or unblock a worker phone on the Master Network Guard proxy |
| `POST /api/gateway/logs/clear` | Bearer | Clear Network Guard traffic audit counters and log ring buffer |
| `POST /api/gateway/check-isolation` | Bearer | Probe workers directly (bypassing proxy) to verify router WAN firewall blocking |
| `POST /api/network/profile` | Bearer | Apply a 1-click security profile (`standard`, `airgap_workers`, or `lockdown`) |
| `POST /api/network/hardening` | Bearer | Configure `dashboard_require_auth`, `enforce_worker_source_ip`, `require_signed_requests`, `require_worker_tls`, `lan_subnet`, and `adguard_url`. Turning `require_worker_tls` on returns `409` with `not_pinned` while any node, same-host ones included, has no pinned certificate. Fields not sent keep their values |
| `POST /api/jobs/cancel` | Bearer | Cancel a running job on a specific `node_id` |
| `POST /api/workloads/action` | Bearer | Start/stop `distcc` or `llama-rpc` across all ready phones (RPC workers bind `127.0.0.1` behind a guard that admits only cluster nodes and `network.llama_rpc_clients`) |
| `POST /api/nodes/add` | Bearer | Add a discovered or manual worker phone (with optional `tier` & `pool`) into `config/cluster.json`. The response's `worker_tls` shows it as not pinned and `next_step` says how to pin it (`pc sync`, pairing, or the TLS panel) |
| `POST /api/nodes/update` | Bearer | Update a phone's `tier` (`0..3`), `pool`, `max_concurrency`, `weight`, `notes`, or Dual-Plane `usb_host`/`wifi_host`/ports in `config/cluster.json` |
| `POST /api/nodes/remove` | Bearer | Remove a worker phone from `config/cluster.json` (Master protected) |
| `POST /api/tls/pin` | Bearer | Pin a node's worker certificate (`pc tls pin`): `{"node_id", "fingerprint"}` typed from `pc tls show` on the phone, or `{"node_id", "local": true}` for a worker on the Master's own machine. Clears `legacy_http` |
| `POST /api/tls/unpin` | Bearer | Forget a node's pinned certificate (`pc tls unpin`); the Master then refuses it |
| `POST /api/tls/allow-http` | Bearer | Plain-HTTP legacy fallback (`pc tls allow-http`): `{"node_ids": [...]}` or `{"unpinned": true}`. Pinned nodes are skipped. The response carries a `warning` |
| `POST /api/tls/deny-http` | Bearer | Remove the plain-HTTP fallback (`pc tls deny-http`): `{"node_ids": [...]}` or `{"all": true}` |
| `GET /api/transport` | Bearer | Live Dual-Plane transport mode, hysteresis thresholds, per-phone USB/Wi-Fi health & latency, and failover/recovery event log |
| `POST /api/transport/config` | Bearer | Switch transport `mode` (`dual_plane`/`auto`/`usb_only`/`wifi_only`) and configure hysteresis thresholds (`probe_interval_sec`, `failover_threshold`, `recovery_threshold`, `probe_timeout_sec`, `auto_failover`, `auto_recover`) |
| `POST /api/transport/probe` | Bearer | Actively probe both USB & Wi-Fi planes across all nodes (or one `node_id`) |
| `POST /api/transport/failover` | Bearer | Pin a dual-plane node (`node_id`, `plane`: `usb`/`wifi`/`auto`) or trigger immediate recovery (`action: "recover"`) |
| `GET /api/pair/hello` | Open Window | Public DH hello (`dh_pub`, `salt`, `session_id`, `fingerprint`) ONLY while a pairing window is open (`403` when closed) |
| `POST /api/pair/complete` | Open Window | Completes 2048-bit DH + PIN mutual-proof handshake and returns Encrypt-then-MAC enrollment bundle (5-attempt lockout). `metadata.tls_fingerprint` (covered by `client_proof`) becomes the node's pinned worker certificate; the bundle echoes it back |
| `GET /api/pair/status` | Bearer | Returns active pairing window PIN, fingerprint, countdown, attempts left, and recently paired nodes |
| `POST /api/pair/open` | Bearer | Opens a temporary pairing window (`ttl_sec`, `max_devices`) and starts the temporary UDP `8766` pairing beacon |
| `POST /api/pair/close` | Bearer | Immediately closes any active pairing window and stops the UDP beacon |
| `POST /api/settings` | Bearer | Update thermal (`max_temp_c`, `resume_temp_c`, `pause_running_at_c`) & 24/7 battery safety settings and save atomically |
| `POST /api/settings/test-webhook` | Bearer | Send a test JSON POST to the configured battery/smart-plug webhook URL |
| `GET /api/thermal` | Bearer | Cluster thermal gate, Li-Po warning status, per-node live temperatures, overrides, and worker-reported limits |
| `POST /api/thermal` | Bearer | Update cluster or per-node (`node_id`) thermal limits (or `clear_override: true`), save atomically, and live-sync to worker(s) |
| `GET /api/apps/catalog` | Bearer | List built-in (`apps/`) and user-imported (`apps/custom/`) app & stack profiles. Without a filter the list leaves out `adapters`, `env_defaults` and `healthcheck`; `?search=` or `?category=` returns them, and `/api/apps/info` explains one app |
| `GET /api/apps/info?name=<profile>[&node_id=<id>][&tier=1\|2\|3]` | Bearer | What `pc apps info` shows: ports, tiers, generated login names (never their values), the deploy steps, and where it would be placed right now (`placement`, one entry per app or stack service). `404` for an unknown profile |
| `GET /api/auth/status` | None | `{"login_required", "forced_by_flag", "enable_command", ...}`: whether dashboard login is on. Never returns a token |
| `GET /api/apps/deployed` | Bearer | List supervised services across reachable nodes. Use `?node_id=<id>` to query one phone. Invalid or repeated IDs return 400, an unknown node returns 404, and an unavailable or malformed inventory returns 502. An empty list with 200 means the selected phone reported no services. Simultaneous requests for the same phone share one worker call (never cached afterwards). |
| `GET /api/topology` | Bearer | The cluster map: `phones` (status, `usb` or `wifi`, temperature, battery, memory), `apps` with their state, and `links` from each app to the apps it needs (`ok: false` when the needed app does not run). From Master records and the last health data; no phone is asked, and no settings or addresses are returned |
| `GET /api/phone/details?node_id=<id>` | Bearer | What the phone page shows, from Master records only (no worker is contacted): `recovery` (per app on that phone: the backup a restore would use, last attempt and check, and whether automatic failover would bring it back, or why not) and `connection` (control/data path, last good probe per link, fallback cause, last recovery time and a timeline of transport and USB watchdog events). Invalid or repeated IDs return 400, an unknown node 404. |
| `GET /api/reliability` | Bearer | What **Apps → Backups & failover** shows: `backups`, `failover`, `offsite` (`null` when offsite copies are not available), running `jobs`, and `can_restore` (dashboard login is on) |
| `GET /api/backup/snapshots?app=<name>` | Bearer | The backups kept for one app, newest first: `snapshot_id`, `created_at`, `size_bytes`, `node_id`, `encrypted`, `current_installation`, `offsite_synced_at` and `state`: `ready` (passed its restore test and may be restored), `unchecked`, `failed` (with `check_error` for the last check), `earlier` (another installation of the app), `unusable` (completeness not proven) or `missing` (file gone or changed size). No file paths or hashes. An unknown app returns 404, an unreadable index 503 instead of an empty list |
| `POST /api/backup/run`, `POST /api/backup/verify` | Bearer | Back up one app (`{"app"}`), or test-restore its newest backup, in the background. Returns 202, or 409 while a job of that app runs |
| `GET /api/apps/logs` | Bearer | Fetch bounded rolling logs for a deployed service (`?name=<app>&node_id=<id>&tail=200`) |
| `POST /api/apps/deploy` | Bearer | Deploy an app or ordered stack with RAM/thermal/tier-aware placement and optional Master Ingress exposure; optional `allow_from` (list of IPs/CIDRs) restricts every published port and is refused where it cannot be enforced. An app that is deployed again keeps its earlier settings unless `reset_settings` is `true`. `409` with `code: "data_elsewhere"`: the app's data is on another phone than `node_id`; `start_empty: true` starts it there without that data. `notes` in the answer says what was kept or removed |
| `POST /api/apps/credentials` | Bearer | Show the generated logins (`{"name": "<app or stack>"}`) derived from the Master-only `app_secret_key`, e.g. the MQTT password; never included in the unauthenticated `GET` endpoints |
| `POST /api/apps/action` | Bearer | `start`, `stop`, `restart`, or `remove` a deployed supervised service (cleans up Ingress routes on `remove`) |
| `GET /api/apps/upgrades` | Bearer | Deployed apps compared with the catalog: `apps` (`app`, `node_id`, `running_image`, `target_image`, `stateful`, `up_to_date` (`null` = cannot tell), `update_available`, `downgrade`, `major`, `reason`, `last`, `rollback`) and `jobs`, the upgrades started from the dashboard with their `state`, `phase` and `message`. A phone is asked only when the Master's record does not name the image |
| `POST /api/apps/upgrade` | Bearer | `{"app": "<name>", "dry_run": false, "allow_major": false, "skip_backup": false}`. `dry_run` answers 200 with the steps, or 409 with the reason why not now. Otherwise it needs dashboard login (403 without) and answers 202: it runs in the background, and `GET /api/apps/upgrades` shows how it goes. 409 while another job of that app runs |
| `POST /api/apps/rollback` | Bearer | `{"app": "<name>", "dry_run": false}`: back to the version before the last upgrade, in the same way |
| `POST /api/apps/import` | Bearer | 2-step security review (`dry_run: true` → `dry_run: false`) custom profile import into `apps/custom/` (64 KB body cap) |
| `POST /api/apps/split-compose` | Bearer | What `pc apps split <compose file>` does. `{"mode": "preview", "compose", "env", "name", "memory": {part: MB}, "skip": [part], "own_folders", "skip_files"}` saves nothing and returns `plan_id`, `fits` and `parts` (phone, memory, connections, open ports, names of generated logins). `env` is the text of a `.env` file; it is never logged or returned. `env_file:` and other files named in the YAML are reported, not opened. Then `{"mode": "save"\|"deploy", "plan_id", "overwrite", "allow_latest"}` carries out that plan. `409` with `code`: `plan_changed` (a part no longer fits on its phone, nothing was started, the new plan is in `plan`), `plan_unknown` (older than 30 minutes, or the Master restarted: preview again), `busy`, `exists`, `no_room` |
| `POST /api/apps/split-model` | Bearer | The same for a `.gguf` model: `{"mode": "preview", "url", "name", "ctx", "sha256"}`, then the `plan_id`. Reads only the head of the file, over HTTPS and from public addresses only, for at most 60 seconds. `needs_sha256: true` means that the site does not tell the checksum. 16 KB body cap |
| `POST /api/apps/profile/delete` | Bearer | Delete a custom profile from `apps/custom/` |
| `GET /api/ingress` | Bearer | List active Master Dynamic TCP & UDP Ingress routes with live connection/session/byte counters, `allow_from`, and `denied_connections` |
| `POST /api/ingress/expose` | Bearer | Start & persist a Master TCP/UDP Ingress route (SSRF-restricted to registered cluster nodes; blocks reserved ports); optional `allow_from` limits which peers it accepts |
| `POST /api/ingress/unexpose` | Bearer | Stop & remove a Master TCP/UDP Ingress route (`listen_port`, `proto`) |
| `GET /api/gateway/presets` | Bearer | List built-in Network Guard domain allowlist presets (GitHub, PyPI, Docker, Snap, PaperMC/Minecraft, Home Assistant, etc.) |
| `POST /api/gateway/presets` | Bearer | One-click `add` or `remove` a domain allowlist preset in `config/cluster.json` |

### Master→worker TLS controls

The Web Control Center shows and manages the [pinned-TLS transport](#transport-and-authentication) the way `pc tls` does. Each node in `GET /api/status` and `GET /api/live` (`summary.nodes[]`) has a `worker_tls` object:
```json
{
  "mode": "tls",
  "label": "pinned TLS",
  "encrypted": true,
  "planes": {"wifi": "tls"},
  "fingerprint": "79fe7fc9ed2d2cdc70924ff2caf76e613eb94cef7a8965d1c20e1470cf11c083",
  "fingerprint_short": "79FE:7FC9:ED2D:2CDC",
  "fingerprint_display": "79:FE:7F:C9:...",
  "legacy_http": false,
  "same_host": false
}
```
- `mode` is `tls` (pinned), `legacy-http` (explicit plain-HTTP fallback), `local-http` (same machine as the Master, never an ADB forward), or `unpinned` (the Master refuses it). When a node has several planes, the least secure one wins.
- `unpinned` nodes carry `error`, the message the Master gives when it refuses them (`... Run pc sync (or re-pair the phone) to pin it ...`). `legacy-http` nodes, and `local-http` nodes while `network.require_worker_tls` is on, carry a `warning`.
- `summary.worker_tls` holds `require_worker_tls`, `counts` per mode, and the node IDs in `not_pinned`, `legacy_http`, and `require_blockers` (every node without a pin).

The `POST /api/tls/*` endpoints save `cluster.json` atomically under the config lock and roll back on failure. If the file changed on disk (for example after `pc sync`), they return `409`; click **Reload Config from Disk** and retry. They never read a certificate over the network: `pin` takes only a fingerprint the user typed after checking `pc tls show` on the phone, or with `local: true` this machine's own worker certificate from `~/.phonecluster/tls/` (refused with `400` for nodes that are not on this machine). Responses:

| Endpoint | Response |
| :--- | :--- |
| `pin` | `{"node_id", "status": "pinned" \| "changed" \| "unchanged", "fingerprint", "fingerprint_display", "previous", "legacy_http_cleared", "source": "typed" \| "local", "worker_tls"}` |
| `unpin` | `{"node_id", "status": "unpinned" \| "unchanged", "previous", "worker_tls"}`, plus `warning` when `network.require_worker_tls` is on |
| `allow-http`, `deny-http` | `{"legacy_http", "changed": [...], "skipped_pinned": [...], "now_refused": [...], "nodes": {"<id>": <worker_tls>}}`; `allow-http` adds a `warning` that plain HTTP is readable by anyone on the same Wi-Fi |

Errors: `400` for a missing `node_id`, an invalid fingerprint, or both `fingerprint` and `local`; `404` for an unknown node (nothing is changed); `409` for `local: true` without a certificate on this machine, or a config conflict.

---

## 3. Zero-Config UDP LAN Discovery (Port `8766`)

- **Probe (Master broadcasts to `<subnet>.255:8766` and `255.255.255.255:8766`):**
  ```json
  { "type": "phonecluster_discover_v1", "ts": 1795450000 }
  ```
- **Reply (Each running worker unicasts back to probe sender):**
  ```json
  {
    "type": "phonecluster_announce_v1",
    "node_id": "node1",
    "role": "worker",
    "worker_port": 8765,
    "ssh_port": 8022,
    "ssh_user": "u0_a250",
    "os_env": "termux",
    "cpu_cores": 8,
    "mem_total_mb": 3512
  }
  ```
- **Security:** `auth_token` is never sent over UDP.

---

## 4. Worker TLS Helper (`python3 -m phonecluster.workertls`)

A stdlib-only helper that `pc sync` runs on phones over SSH. It does not load the full CLI.

| Command | Output |
| :--- | :--- |
| `ensure [--node-id ID] [--tls-dir DIR]` | Creates the worker certificate if missing (needs `openssl`) and prints one JSON line: `{"available": true, "fingerprint": "<64 hex>", "created": false, "cert_path": "..."}`, or `{"available": false, "error": "..."}`. Always exits `0`. |
| `show [--tls-dir DIR]` | Prints the fingerprint as `AB:CD:...`; exits `1` if there is no certificate yet. |
| `record --config PATH --node-id ID --fingerprint FP` | On the Master: pins `FP` for `ID` in `cluster.json` and clears `legacy_http`. Prints `{"status": "pinned" \| "changed" \| "unchanged", "previous": "..."}`. |

The same operations are available as `pc tls show`, `pc tls pin`, `pc tls status [--probe]`, `pc tls allow-http` / `deny-http`, and `pc tls require on|off`, and in the Web Control Center ([Master→worker TLS controls](#masterworker-tls-controls)).

## Zero-Trust Auto-Update & Profile Backup Vault Endpoints

### Worker API (Pinned TLS + HMAC-SHA256)
- `POST /config/power` — The Master's power-cut settings for this phone (saved, so they also apply while the Master is off). `GET /health` reports them as `power_guard`, with the apps it holds.
- `POST /update/apply` — Verify HMAC-signed, replay-guarded (`±300s`) code-only manifest, verify SHA-256 digests in `~/.phonecluster/staging/`, back up overwritten code to `~/.phonecluster/backups/prev-code/`, and atomically swap files without touching protected state (`config/`, `apps/custom/`, `services.json`, `thermal.json`, `docker-data/`, TLS keys).
- `POST /update/reload` — Reconcile `services.json` and `thermal.json` from disk non-destructively (keeps independent Tier 3 Docker containers and healthy supervised processes running).
- `POST /backup/probe` — Validate a worker backup path (confinement, no symlinks, Tier 3 `$HOME` guard) and report writability & free disk MB.
- `POST /backup/snapshot` — Create a SHA-256-verified `.tar.gz` snapshot of `services.json`, `thermal.json`, and bounded persistent app data (`store_local` and/or `return_archive_b64`).
- `POST /backup/receive` — Verify and atomically store an incoming snapshot archive on a designated `storage_node` (`0600`). Deletes the oldest snapshots beyond `keep_backups`, except those in `protected_snapshot_ids`.
- `POST /backup/restore` — Verify SHA-256 manifest, reject tar-slip/symlinks/devices, restore worker configs/app data, and reconcile services.

### Dashboard API (`/api/autoupdate/*`)
Read-only routes require a valid Master Bearer token; **all mutating routes require Same-Origin + Bearer token AND `dashboard_require_auth=true` (`--require-auth`), otherwise returning `HTTP 403 Forbidden`**:
- `GET /api/autoupdate/status` — Auto-update config, anti-downgrade floor, blocked refs, security alerts, worker TLS summary, and `dashboard_require_auth` flag.
- `GET /api/autoupdate/backups` — List recorded Profile Vault snapshots newest-first.
- `POST /api/autoupdate/probe-path` — Test Master or Worker backup path safety and free disk space.
- `POST /api/autoupdate/config` *(403 unless `--require-auth`)* — Validate and persist `auto_update` settings & Profile Save Locations.
- `POST /api/autoupdate/backup` *(403 unless `--require-auth`)* — Trigger an immediate coordinated Profile Vault snapshot.
- `POST /api/autoupdate/run` *(403 unless `--require-auth`)* — Run a zero-trust canary update (supports `dry_run`, `ref`, `force`).
- `POST /api/autoupdate/rollback` *(403 unless `--require-auth`)* — Roll back Master and Workers to a previous version (and optionally restore snapshot state).
- `POST /api/autoupdate/restore` *(403 unless `--require-auth`)* — Restore Master & Worker profiles from a recorded snapshot ID.
- `POST /api/autoupdate/unblock` *(403 unless `--require-auth`)* — Remove a previously rolled-back tag from `blocked_refs`.

## Mode-Aware USB Hardening & Watchdog Endpoints

### Worker API (Pinned TLS + HMAC-SHA256)
- `POST /usb/reconcile-ip` — Re-applies the phone's dedicated Layer-3 `/30` USB interface IP and routes locally (used by Dual-Plane Wi-Fi fallback and `pc usb-hub persist-phone` when USB drops without ADB). Validates CIDR/gateway arguments strictly (`shell=False`).

### Dashboard API (`/api/usb-hardening/*`)
Read-only routes require a valid Master Bearer token; **all mutating routes require Same-Origin + Bearer token AND `dashboard_require_auth=true` (`--require-auth`), otherwise returning `HTTP 403 Forbidden`**:
- `GET /api/usb-hardening/status` — Live USB security audit (per-node mode, serial/VID, pinned `pcusb*` interface, sysfs driver/speed/`power/control`/RX-TX error counters, `75-udev`, `nftables` IPv4/IPv6 isolation, `USBGuard` BadUSB precedence, socket helper readiness) plus Freeze Watchdog config, update-lock state, and recent recovery events.
- `GET /api/usb-hardening/preview?kind=udev|nft|usbguard|helper` — Generates read-only preview artifacts (`75-phonecluster-usb.rules` + `phonecluster-usb@.service`, `table inet phonecluster_usb`, `/etc/usbguard/rules.conf`, or `phonecluster-usb-recover.{socket,service}`).
- `POST /api/usb-hardening/watchdog/config` *(403 unless `--require-auth`)* — Validates and atomically persists `usb_watchdog` policy (`enabled`, `usb_fail_threshold`, `cooldown_sec`, `max_resets_per_hour`, `allow_uhubctl`, `poll_interval_sec`, `dual_plane_wifi_reconcile`) and starts/stops the watchdog.
- `POST /api/usb-hardening/watchdog/run` *(403 unless `--require-auth`)* — Runs a single immediate USB freeze watchdog pass (respects `update.lock`, `device_absent`, `intentionally_powered_off`, cooldown, and hourly reset caps).

---

## 5. v1.0 Observability, Phone-Native, Resilience & Friendly HTTPS Endpoints

### Worker Extensions
- `GET /health` includes `host_facts` (model, memory page size, whether memory limits work, weak power supply, SD card), which `pc doctor` turns into advice.
- `GET /health` now also includes `platform` (normalized `arch`, `init_system`, `docker_flavor`, `tier_variant`) and `needs_secret_hydration` (apps requiring Master secret re-push after worker reboot).
- `POST /services/<name>/hydrate-secrets` *(Signed/Pinned TLS)* — Injects transient resolved `secret://` env values (via bare `-e KEY` + subprocess `env=` on Tier 3 Snap Docker or ephemeral `0600` tmpfs on Tier 2) without persisting plaintext values to `services.json`.

### Dashboard Read Endpoints *(Bearer auth required; `/pwa/*` static shell is public)*
- `GET /pwa/{manifest.json,icon.svg,mobile.css,sw.js,register.js,app-<hash>.js}` — 100% offline LAN mobile PWA assets (Service Worker is strictly network-only for `/api/*`, non-`GET`, and `Authorization` requests).
- `GET /api/logs/recent` & `GET /api/logs/stream` — Bounded RAM merged cluster log snapshot and SSE stream (max 4 concurrent clients, exits immediately on server shutdown, secret-redacted).
- `GET /api/power` — Live cluster wattage (reusing `battery_guard.extract_battery_details()` + optional LAN-SSRF-validated smart plug), rolling Wh/day, and estimated monthly energy cost.
- `GET /api/phone-native/status` — Status for `ups_guard`, `charge_loop`, `wan_failover`, and `phone_sensors`.
- `GET /api/secrets` — Metadata ONLY (`name`, `version`, `sha256_prefix`, `updated_at`; **never plaintext values**).
- `GET /api/storage/volumes[?quota_mb=<float>]` — Per-app persistent volume disk usage (`volumes`, `nodes_checked`, `nodes_skipped`, `warnings`, `total_bytes`, `total_mb`, `supported`); each entry has `age_sec`: large folders are not counted again for every request; validates optional positive finite `quota_mb` and gracefully returns `supported: false` with empty lists when volume collection is unavailable.
- `GET /api/selftest` — Current or last cluster self-test run status (`running`, `started_at`, `finished_at`, `dry_run`, `node`, `ok`, `passed`, `failed`, `skipped`, redacted `steps`, `error`).
- `GET /api/sensors[?node_id=<id>]` — Sanitized per-node hardware sensor bridge status (`camera`, `imu`, `oled`, enabled/running state, redacted `scheme://host:port` target; never exposes credentials, env tokens, or local script paths).
- `GET /api/bench` — Current or last quick benchmark run status (`running`, `started_at`, `finished_at`, `mode`, `node`, `ok`, bounded `results`, `error`).
- `GET /api/cron` — Scheduled jobs with their last result: `last_ok`, `last_error`, `last_returncode`, `last_duration_sec`, `last_output` (the last 500 characters, passwords hidden), `last_node_id` (empty for jobs that run on the Master), `running` (`since`, `node_id`, or `null`), and the last runs in `history`. Schedules are in the Master's local time, named in `timezone`.
- `GET /api/standby`, `GET /api/ingress/hostnames`, `GET /api/ingress/dns-rewrites`.

### Dashboard Mutating Endpoints *(All enforce CSRF + Bearer + HTTP 403 unless `--require-auth`)*
- `POST /api/ups/resume` — Start the apps that a power cut paused, without waiting for the batteries.
- `POST /api/failover/restore` — Bring an app of an offline phone back on another phone. `confirm` must be the app name.
- `POST /api/failover/reconcile` — "Check both copies" after an interrupted failover. `{"app", "confirm": false}` checks the records and the phones, changes nothing and returns `operation_id`, `owner`, `from_node` and `target`. `{"app", "confirm": true, "expected_operation_id"}` repeats the checks and clears the incident, only if it is still that operation. Neither changes a phone. A refused check returns 409 with the reason.
- `POST /api/backup/offsite/push` — Copy the backups of one app (`{"app"}`) or of all (`{}`) offsite in the background (202). 409 when offsite copies are not set up or a copy is already running.
- `POST /api/backup/offsite/test` — Test the offsite place: `{"ok", "steps", "error"}`. Answers within 25 seconds.
- `POST /api/ups/config` (only the settings you send change), `POST /api/charge-loop/config`, `POST /api/charge-loop/toggle`, `POST /api/wan-failover/config`
- `POST /api/cron/trigger` & `POST /api/cron/pause` *(Whitelisted built-in maintenance jobs ONLY; arbitrary shell cron jobs are strictly CLI-only)*. `trigger` returns the result of the job, with `ok: false` when it failed. A job that takes longer than 20 seconds answers 202 with `ok: null`; its result is in `GET /api/cron` later. A job that is already running returns 400.
- `POST /api/selftest` — Start a guarded background cluster self-test (`{"dry_run": true|false, "node": "<optional node_id>"}`, default `dry_run: true`). Returns `202 Accepted`, or `409 Conflict` while another self-test is running.
- `POST /api/bench` — Start a guarded safe quick benchmark (`{"mode": "ping"|"cpu"|"usb_vs_wifi", "node": "<optional node_id>"}`; long thermal soak and flash wear runs are rejected with `400`). Returns `202 Accepted`, or `409 Conflict` while another benchmark is running.
- `POST /api/ingress/hostname/register` & `POST /api/ingress/hostname/remove` *(Shared SNI-strict HTTPS listener defaults to unprivileged reserved port `9443`, never `443` or `8443`; per-host isolated `__Host-pc_app_auth` forward-auth cookies with WebSocket/streaming passthrough)*
