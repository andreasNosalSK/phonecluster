# PhoneCluster Security Architecture & Threat Model

PhoneCluster is built with **security first**: adding a new phone on your Wi-Fi takes ~15 seconds without typing IP addresses, while ensuring strangers on the same network cannot discover your cluster, sneak in as rogue workers, sniff secrets, or take over your phones.

---

## 1. Stealth-by-Default LAN Posture

- **Workers are completely silent on UDP by default.** Running phones do **not** advertise their hostname, SSH username, OS, or specs on UDP port `8766` unless you explicitly pass `--discover`.
- **Pairing is CLOSED by default.** Both `/api/pair/hello` and `/api/pair/complete` reject all requests (`HTTP 403`) outside an explicit, short-lived Pairing Window opened by the authenticated Master owner (`pc pair` or dashboard → Advanced tools → Phones & alerts).
- **On-demand temporary beacon:** Only while a 2-minute Pairing Window is open does the Master answer UDP `8766` pairing searches (`phonecluster_pair_search_v1`) with non-sensitive info (`cluster_name`, `pair_port`, `session_id`, visual `fingerprint`, seconds remaining). The instant a phone finishes pairing (or the timer expires), the beacon stops and the cluster goes completely silent again.

---

## 2. How Secure One-Tap Pairing Works (`pc pair` + `pc join`)

Every pairing handshake uses pure Python 3 standard-library cryptography (zero pip dependencies):

1. **Ephemeral 2048-bit Diffie-Hellman (RFC 3526 MODP Group 14):**
   - Both Master and new phone generate fresh ephemeral 256-bit private exponents (`a`, `b`) and exchange 2048-bit public values (`A`, `B`).
   - Both sides strictly validate the peer's public key lies in the prime-order `Q = (P-1)/2` subgroup (`pow(pub, Q, P) == 1`), preventing small-subgroup attacks.
   - **Why this matters:** A passive Wi-Fi sniffer sees `A`, `B`, and ciphertext, but cannot compute the shared secret `S = g^(ab) mod P` — so they **cannot decrypt the enrollment bundle AND cannot offline brute-force the 6-digit PIN**.
2. **Key Derivation (PBKDF2-HMAC-SHA256, 100,000 iterations):**
   - Derives three independent 256-bit keys `(k_auth, k_enc, k_mac)` bound to `(6-digit PIN, DH shared secret S, random 128-bit salt, session_id)`.
3. **Mutual Authentication (Anti-Stranger & Anti-Spoofed-Master):**
   - The new phone displays the Master's 8-hex visual fingerprint (`A4F2-91C8`) so you can confirm you're talking to your own Master phone.
   - The new phone sends `client_proof = HMAC-SHA256(k_auth, "client"|session_id|A|B|metadata)`.
   - Wrong PIN attempts incur a `1s` delay and decrement a strict **5-attempt counter** — after 5 wrong guesses, the pairing session self-destructs immediately.
   - The Master returns `server_proof = HMAC-SHA256(k_auth, "server"|session_id|A|B|metadata)`. The new phone **verifies `server_proof` BEFORE writing any config or SSH key**, blocking fake/rogue Master spoofing.
4. **Encrypted Token Delivery (Encrypt-then-MAC):**
   - The onboarding bundle is encrypted using `HMAC-SHA256` counter-mode (`k_enc`) and authenticated with `HMAC-SHA256` (`k_mac`) over `(AAD || nonce || ciphertext)`. Decryption verifies the MAC in constant time before decrypting.
5. **Worker TLS Certificate Pinning:**
   - The joining phone creates its worker TLS certificate first and sends the SHA-256 fingerprint in its pairing `metadata`. `client_proof` covers that metadata, so an attacker who swaps in their own fingerprint breaks the proof and the pairing fails. The Master stores the fingerprint as the node's `tls_fingerprint` and echoes it inside the encrypted bundle. See [section 8](#8-encrypted-master-to-worker-control-api-pinned-tls).

---

## 3. Least-Privilege Per-Node Token Isolation

- Every newly paired worker receives its **own unique 256-bit `node_token`** (`NodeConfig.auth_token`).
- Worker phones **never** receive the Master's admin `auth_token` or any other worker's token!
- Both `pc join` and `pc sync` write a **worker-scoped `config/cluster.json`** (`0600` permissions, atomic `os.replace()`) containing only that worker's own token.
- `pc init-config`, `pc wizard`, and the dashboard's **Add** control generate a separate credential for each new worker. Run `pc sync` on the Master to deliver those credentials over SSH.
- If a worker phone is ever lost, stolen, or retired:
  - It **cannot** control the Master dashboard, Terminal Control, or other workers.
  - Clicking **Remove** in the Web UI immediately cuts it off with zero impact on the rest of your cluster.

### Migrating a cluster that used shared credentials

If sync reports that workers need individual credentials, stop the Master dashboard and any running gateway. On the Master, run `pc token --rotate` once. This rotates the previously shared administrator token and replaces missing or shared worker tokens. Existing unique worker credentials are preserved.

From the Master, run `pc sync --skip-node <master-id>` with the actual local master ID. It delivers the saved credentials and restarts the remote workers. If a phone is offline, retry sync when it returns. After active jobs finish, restart the local worker if enabled, the dashboard, and any separate gateway. Unlock the dashboard with the new token and confirm the local worker appears in `pc status`. For a non-default config path, pass `--config PATH` before each subcommand.

Use `pc push-config --node-id node1 --require-persisted --json` when a rollout requires a saved safety policy on a specific worker. The controller checks the worker's acknowledgment. The worker checks that its config on disk still matches its ID, role, and credential before saving. A credential change on disk calls for a worker restart. Check the saved settings after restarting the canary.

---

## 4. Dashboard Login, Brute-Force Limits & Shared Wi-Fi

The dashboard has two levels of protection. Both use the Master `auth_token` (the "dashboard token"):

| | Login OFF (default) | Login ON |
| :--- | :--- | :--- |
| View status, phones, temperatures (`/api/live`, `/api/status`, `/api/jobs`, ...) | anyone on your network | token needed |
| Deploy, terminal, batch jobs, pairing, settings, logs, logins | token needed | token needed |
| Auto-update, backups/restore, UPS/charge-loop/WAN failover, HTTPS hostnames, cron triggers | locked (`HTTP 403`) | token needed |

**Turn login on** (recommended on any shared, dorm or campus network):

```bash
pc dashboard-login on       # sets "dashboard_require_auth": true in cluster.json
pc dashboard-login show     # prints the token; paste it under "Log in" at the top of the dashboard
pc dashboard-login status   # shows the setting, the systemd service flag, the token's last 4 characters and the URL
```

- A running dashboard reloads `cluster.json` and applies the change on its next request; no restart is needed. The
  header shows **🔒 Login on** / **⚠ Login off**, and **Settings → Dashboard login** has the same on/off switches
  (changing it from the web needs the token).
- `pc dashboard --require-auth` (and `pc dashboard install-service --require-auth`) keep login on for that process even
  if `cluster.json` is edited, reloaded, or changed from the web UI; `pc dashboard-login off` cannot override it.
- `pc dashboard-login rotate` replaces the token (the same as `pc token --rotate`): workers that shared the old token get
  their own first, then run `pc sync` as described in [section 3](#3-least-privilege-per-node-token-isolation).
  Browsers that saved the old token must log in again.
- `pc dashboard-login off` asks for confirmation (or needs `--yes`).
- The token is kept in the browser's session storage, or in local storage when you tick **Remember**. Use **Lock** in the
  header to forget it. `GET /api/auth/status` (no token needed) only says whether login is on; it never returns the token.
- **Brute-Force Protection (`AuthRateLimiter`):** Both the Master Dashboard and every Worker daemon track failed Bearer
  auth attempts per client IP (`10` failures per `60s` → `HTTP 429 Too Many Requests` for `60s`).
- **Over the Internet / Untrusted Networks:** Never port-forward HTTP `8080` or `8765` to the public internet. Use `pc remote` instead ([Remote Access](REMOTE_ACCESS.md)): Tailscale publishing inside your tailnet, or WireGuard on the Master with one key pair per device. Both need dashboard login on. VPN clients reach only the dashboard and exposed ports, never the phones directly.

---

## 5. Optional Master Network Guard (Air-Gapping Older Unrooted Phones from WAN)

By default, all phones sit on your home Wi-Fi as LAN peers (`gateway.enabled = false`). However, older unrooted Android phones often stop receiving OS security patches — and **PhoneCluster workers do not need direct internet (WAN) access during normal operation**.

### Recommended Air-Gapped Worker Topology
1. **On your home router:** Assign static DHCP leases to all phones, then **block outbound & inbound WAN (internet)** for your older worker phones (via Router Firewall / Parental Controls / VLAN), while keeping **LAN traffic open** so workers talk freely to Master and Cross-Tier Service Mesh peers.
2. **On your Master (updated modern phone OR Raspberry Pi Zero 2 W):** Enable **Network Guard** in **dashboard → Advanced tools → Network, gateway & USB → Network Guard** (or `pc gateway --enable`).
   - Master runs a lightweight, zero-dependency, **authenticated HTTP/HTTPS (`CONNECT`) Allowlist Proxy** (default port `8888`).
   - Every worker job automatically receives `HTTP_PROXY` / `HTTPS_PROXY` (authenticated with a **separate derived per-node HMAC proxy secret** — never exposing `/exec` or admin tokens) plus `NO_PROXY` excluding `localhost`, `.cluster`, and every LAN phone IP so cross-tier MQTT / Home Assistant / AdGuard traffic stays direct on LAN.
   - **Three policy modes:**
     - `allowlist` *(Recommended · Default-Deny)* — only explicitly approved domains (e.g., GitHub, Termux/Debian repos, PyPI, HuggingFace) and ports (`80, 443`) are allowed.
     - `monitor` — logs every domain contacted by each worker so you can audit before locking down.
     - `block_all` — strict air-gap blocking all outbound WAN even through the proxy.
   - **SSRF / LAN Pivot Guard (`block_private_ips: true`):** Resolves DNS once and rejects private, loopback, link-local, and multicast IPs so a compromised old phone cannot use Master as a pivot into your router or localhost.
   - **Router Verification:** Click **Verify Router WAN Block on Workers** (or `pc gateway --check-isolation`) to confirm your router firewall genuinely blocks direct WAN on every worker.
   - **100% Optional:** Leave `gateway.enabled = false` (default) to keep zero extra ports open and zero proxy env vars injected.

### Updated Master Phone vs. Raspberry Pi / Pi Zero 2 W as Master
| Choice | Best When | Pros & Cons |
| :--- | :--- | :--- |
| **Updated Modern Android Phone as Master** *(€0 extra)* | You already have one newer phone receiving security updates (or rooted Debian 13). | Zero extra hardware, runs Dashboard + Scheduler + Network Guard unrooted on Termux; cannot run port-53 AdGuard Home or kernel `nftables` without root (router handles WAN blocking instead). |
| **Raspberry Pi Zero 2 W (~€15) / Pi 4 as Master** | **All** of your phones are old/unpatched, OR you want a zero-battery-swelling 24/7 controller with AdGuard DNS. | Runs updated 64-bit Debian 13 natively, **no Li-Po battery risk**, ~1–2 W, runs PhoneCluster Master + Network Guard + **Native AdGuard Home (single ~12 MB Go binary — NO Docker required!)** + hardened `nftables` firewall! |

### One-Command Raspberry Pi / Pi Zero 2 W Master + Native AdGuard Setup
```bash
sudo bash scripts/setup_pi_master.sh --with-adguard --with-firewall --enable-gateway
```

---

## 6. Master & Worker Deep Network Hardening (dashboard: Advanced tools → Network, gateway & USB)

- **Worker Master-IP Source Allowlist (`network.enforce_worker_source_ip`):** When enabled (1-click in the dashboard's Network section or `pc net-audit --profile lockdown`), worker daemons reject HTTP `:8765` connections from ANY IP except your Master (`HTTP 403 Forbidden`) before reading the body. Both `pc pair` and `pc sync` automatically propagate your Master's IP into each worker's scoped `cluster.json`.
- **Per-Worker Instant Quarantine & Rate Quotas:** Click **Quarantine** on any worker in the dashboard's Network section (`POST /api/gateway/quarantine`) to immediately block 100% of its outbound proxy traffic (`HTTP 403`), and cap proxy traffic per phone (`max_requests_per_min_per_node`, default `120 req/min` → `HTTP 429`) so a runaway device cannot flood a Pi Zero 2 W Master.
- **Listening-Port Attack Surface Audit (`/proc/net/tcp`):** Every online phone reports externally bound listening TCP ports; `pc net-audit` and the dashboard's Network section highlight unexpected ports and compute a 0–100 Hardening Score.
- **Browser CSRF & Security Headers:** Both Master Dashboard and Workers return `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`. Cross-origin browser `POST` requests whose `Origin` mismatches `Host` are rejected (`HTTP 403`).
- **3 One-Click Security Profiles (dashboard Network section or `pc net-audit --profile ...`):** `standard` (default direct LAN), `airgap_workers` (allowlist proxy + SSRF guard + rate quota), and `lockdown` (air-gap `block_all` + Dashboard read-auth lock + Worker Master-IP allowlist).

---

## 7. Secure-by-Default App Services (Generated Logins & Guarded Ports)

Catalog apps that open a network port no longer ship anonymous access or a shared, publicly known password:

| Service | Protection | Credential (env) |
| :--- | :--- | :--- |
| Mosquitto MQTT (`1883`) | `allow_anonymous false` + hashed `password_file`, written by [`scripts/apps/mosquitto_start.sh`](../scripts/apps/mosquitto_start.sh) | `MQTT_USERNAME` / `MQTT_PASSWORD` (label `mqtt`, shared by every bundled MQTT client) |
| Redis (`6379`) | `--requirepass`; refuses to start without a password | `REDIS_PASSWORD` |
| code-server, JupyterLab, Grafana, Postgres | Unique per-cluster secret instead of the old public `change-me-phonecluster` default | `PASSWORD`, `JUPYTER_TOKEN`, `GF_SECURITY_ADMIN_PASSWORD`, `POSTGRES_PASSWORD` |
| Webtop desktop (`3005`) | HTTP Basic auth | `CUSTOM_USER` / `PASSWORD` |
| Node-RED editor (`1880`) | Login required via a PhoneCluster-managed settings file ([`scripts/apps/nodered_settings.js`](../scripts/apps/nodered_settings.js)); refuses every login if no password was generated | `NODE_RED_USERNAME` / `NODE_RED_PASSWORD` |
| Vaultwarden (`8222`) | Signups stay off; invite users from `/admin` | `ADMIN_TOKEN` |
| Linkding (`9092`) | Initial superuser created on first start | `LD_SUPERUSER_NAME` / `LD_SUPERUSER_PASSWORD` |
| Tuya LAN bridge (`8196`) | Device registration, DPS writes, deletes, and live status need `Authorization: Bearer` | `TUYA_BRIDGE_TOKEN` (shared with the air-quality hub) |
| llama.cpp RPC (`50052`) | `rpc-server` binds `127.0.0.1`; an allowlisting guard owns the public port | Allowlist (no secret) |
| Wyoming speech services (`10200`, `10300`, `10400`), Kiwix (`8087`) | No login exists; deploy with `--allow-from` so only the hosts you name can connect ([source allowlists](#source-allowlists-for-ports-without-a-login-allow_from)) | Allowlist (no secret) |
| Air-quality hub (`8182` HTTP, `8183` TCP) | Every write (`POST`/`DELETE`; TCP `OVERRIDE`/`AUTO`/`OCCUPANCY`/`INGEST` after `AUTH <token>`) needs the token; fans, plugs and sanitizers can't be switched anonymously | `APP_API_TOKEN` |
| Print-farm watcher (`8180`), CAN lab (`8186`), vibration analyzer (`8184`) | `POST` needs `Authorization: Bearer` | `APP_API_TOKEN` (one per app) |
| SDS011 bridge, print-farm watcher → hub | Send the hub's token automatically | `AIR_QUALITY_HUB_TOKEN` |
| go2rtc (`1984` API/WebUI, `8554` RTSP) | Basic auth on the API (localhost callers too) and RTSP; `exec:` sources limited to ffmpeg; refuses to start without a password ([`go2rtc_start.sh`](../scripts/apps/go2rtc_start.sh)) | `GO2RTC_USERNAME` / `GO2RTC_PASSWORD` |
| Syncthing (`8384` GUI) | GUI login set with `syncthing generate` before serving; refuses to start without a password ([`syncthing_start.sh`](../scripts/apps/syncthing_start.sh)) | `SYNCTHING_GUI_USER` / `SYNCTHING_GUI_PASSWORD` |
| MediaMTX (`8555` RTSP, `8886` HLS, `8887` WebRTC) | Publishing and reading need a login (the API stays localhost-only) | `MTX_AUTHINTERNALUSERS_0_USER` / `_PASS` |
| Stirling-PDF (`8096`) | Login enabled with a generated initial admin | `SECURITY_INITIALLOGIN_USERNAME` / `_PASSWORD` |
| Open WebUI (`3008`), Beszel (`8092`) | First admin created headlessly on a fresh install, so the first visitor can't claim it | `WEBUI_ADMIN_EMAIL` / `WEBUI_ADMIN_PASSWORD`, `USER_EMAIL` / `USER_PASSWORD` |
| ntfy (`8094`) | Accounts required (default access `deny-all`): an admin login for the ntfy app, plus a token that can only publish to `ALERTS_TOPIC`, for `pc alerts`; refuses to start without them ([`ntfy_start.sh`](../scripts/apps/ntfy_start.sh), ntfy v2.14+) | `NTFY_ADMIN_USER` / `NTFY_ADMIN_PASSWORD`, `NTFY_ALERTS_TOKEN`, `ALERTS_TOPIC` |
| Forgejo (`3000` web, `2222` SSH) | A generated `SECRET_KEY` locks the install page, sign-up starts closed, and the admin is created on first start ([`forgejo_start.sh`](../scripts/apps/forgejo_start.sh)) | `FORGEJO_ADMIN_USER` / `FORGEJO_ADMIN_PASSWORD`, `SECRET_KEY` |
| Uptime Kuma (`3001`) | The launcher completes the setup page itself as the server starts, and stops the server if that fails ([`uptime_kuma_start.sh`](../scripts/apps/uptime_kuma_start.sh)) | `UPTIME_KUMA_ADMIN_USER` / `UPTIME_KUMA_ADMIN_PASSWORD` |
| Memos (`5230`) | Admin declared in Memos' startup configuration (Memos 26.10+), so the first sign-up gets an ordinary account ([`memos_start.sh`](../scripts/apps/memos_start.sh)) | `MEMOS_ADMIN_USER` / `MEMOS_ADMIN_PASSWORD` |
| AdGuard Home (`3053` web, `5354` DNS) | The launcher completes the setup wizard itself through AdGuard's install API as the server starts, and stops the server if that fails ([`install_adguard.sh`](../scripts/apps/install_adguard.sh) `start`) | `ADGUARD_ADMIN_USER` / `ADGUARD_ADMIN_PASSWORD` |
| File Browser (`8086`) | The database is created with the generated admin before the first start, so the `admin`/`admin` default never exists ([`install_filebrowser.sh`](../scripts/apps/install_filebrowser.sh) `start`) | `FILEBROWSER_ADMIN_USER` / `FILEBROWSER_ADMIN_PASSWORD` |
| Navidrome (`4533`) | First start creates user `admin` with the generated password | `ND_DEVAUTOCREATEADMINPASSWORD` |
| Zigbee2MQTT (`8098`) | Onboarding wizard off (`Z2M_ONBOARD_NO_SERVER`); frontend token and MQTT login generated | `ZIGBEE2MQTT_CONFIG_FRONTEND_AUTH_TOKEN`, MQTT label `mqtt` |
| Forgejo runner | Registers once from a token you supply, then runs as the worker's own user (`run_as_worker_user`) ([`forgejo_runner_start.sh`](../scripts/apps/forgejo_runner_start.sh)) | `FORGEJO_RUNNER_TOKEN` (yours) |
| Samba share (`445`) | Login required; guests cannot open the share (`smbclient -N` fails). The image's public default password is replaced by a generated one | `USER` / `PASS` |
| Restic REST server (`8000`) | `--private-repos`; before every start the launcher writes `/data/.htpasswd` from the generated password, piped into `htpasswd -B -i` (never an argument), then runs the image's own entrypoint. rest-server refuses everyone while that file is empty | `RESTIC_REST_USER` / `RESTIC_REST_PASSWORD` |
| Jellyfin (`8097`) | The launcher completes the setup wizard through Jellyfin's startup API as the server starts (request bodies on stdin), and stops the server if that fails; afterwards the startup API answers 401 ([`jellyfin_start.sh`](../scripts/apps/jellyfin_start.sh)) | `JELLYFIN_ADMIN_USER` / `JELLYFIN_ADMIN_PASSWORD` |
| FreshRSS (`8093`) | The admin is created on first start from `FRESHRSS_INSTALL` / `FRESHRSS_USER`; mobile apps use a separate API password | `FRESHRSS_ADMIN_USER` / `FRESHRSS_ADMIN_PASSWORD`, `FRESHRSS_API_PASSWORD` |
| ESPHome (`6052`) | HTTP Basic auth on devices and the API. ESPHome only honours `ESPHOME_USERNAME` / `ESPHOME_PASSWORD`; the plain `USERNAME` / `PASSWORD` the profile used before left it open | `ESPHOME_USERNAME` / `ESPHOME_PASSWORD` |
| LibreSpeed (`8095`) | No login (a speed test for everyone on the LAN); telemetry off, so no results page. Deploy with `--allow-from` to limit who can use it | `PASSWORD` (results page, unused while telemetry is off) |
| Minecraft Fabric / NeoForge / Modrinth pack (`25567`, `25568`, `25569`) | Mojang online mode (players need a real account). RCON is on for admin commands but not published; it takes only the generated password (`rcon-cli` inside the container) | `RCON_PASSWORD` |
| Mindustry (`6567` tcp+udp), OpenTTD (`3979` tcp+udp) | Open game servers for the LAN (no login, like any multiplayer game). OpenTTD's admin port is off (no admin password) and the server is not listed publicly. Mindustry runs Anuken's own `server-release.jar`, downloaded once and checked against a pinned SHA-256 before it runs ([`mindustry_start.sh`](../scripts/apps/mindustry_start.sh)). Deploy with `--allow-from` to limit who can join | none |
| Gotify (`8070`) | Admin created on first start from the generated password; sign-ups closed (`GOTIFY_REGISTRATION=false`) | `GOTIFY_DEFAULTUSER_NAME` / `GOTIFY_DEFAULTUSER_PASS` |
| MicroBin (`8071`) | The whole site needs a login (HTTP Basic), plus a separate admin login; telemetry and update checks off | `MICROBIN_BASIC_AUTH_USERNAME` / `_PASSWORD`, `MICROBIN_ADMIN_PASSWORD` |
| PrivateBin (`8072`) | No login by design: pastes are encrypted in the browser and the server only stores ciphertext. Deploy with `--allow-from` to limit who can paste | none |
| LLDAP (`3890` LDAP, `17170` web) | Admin password, JWT secret and key seed generated (LLDAP refuses to start with its defaults) | `LLDAP_LDAP_USER_PASS`, `LLDAP_JWT_SECRET`, `LLDAP_KEY_SEED` |
| MariaDB (`3306`) | Root and the `phonecluster` user get generated passwords | `MARIADB_ROOT_PASSWORD`, `MARIADB_USER` / `MARIADB_PASSWORD` |
| Transmission (`9091` web, `51413` peers) | Web UI and RPC need the generated login | `USER` / `PASS` |
| Nextcloud (`8073`) | Installed on first start with a generated admin; trusted domains limited to LAN names and private ranges | `NEXTCLOUD_ADMIN_USER` / `NEXTCLOUD_ADMIN_PASSWORD` |
| Mumble (`64738` tcp+udp) | Joining needs the generated server password; SuperUser has its own | `MUMBLE_CONFIG_SERVERPASSWORD`, `MUMBLE_SUPERUSER_PASSWORD` |
| InfluxDB (`8075`) | Set up on first start with a generated admin and API token; anonymous API calls answer 401 | `DOCKER_INFLUXDB_INIT_USERNAME` / `_PASSWORD`, `DOCKER_INFLUXDB_INIT_ADMIN_TOKEN` |
| Meilisearch (`7700`), Qdrant (`6333`) | Production mode / API key: every request needs the generated key | `MEILI_MASTER_KEY`, `QDRANT__SERVICE__API_KEY` |
| Loki (`3100`), Ollama (`11434`) | No login of their own (Loki's single-tenant mode, Ollama's API). Deploy with `--allow-from` (Loki: the Grafana phone; Ollama: Open WebUI's phone) | none |
| PhotoPrism (`2342`) | Password mode with a generated admin; anonymous API calls answer 401 | `PHOTOPRISM_ADMIN_USER` / `PHOTOPRISM_ADMIN_PASSWORD` |
| Conduit Matrix server (`6167`) | Sign-up needs the generated registration token; federation off, so it only talks to clients on your network | `CONDUIT_REGISTRATION_TOKEN` |
| Sonarr (`8989`), Radarr (`7878`), Lidarr (`8686`), Prowlarr (`9696`) | Forms login required; the API needs the generated key (anonymous and wrong keys answer 401). The web login itself is created on the first visit, so open each app right after deploying | `SONARR__AUTH__APIKEY`, `RADARR__AUTH__APIKEY`, `LIDARR__AUTH__APIKEY`, `PROWLARR__AUTH__APIKEY` |
| n8n (`5678`), Trilium (`8076`) | The owner account (n8n) or password (Trilium) is set on the first visit, so open the app right after deploying or deploy with `--allow-from`. n8n's credentials store is encrypted with a generated key | `N8N_ENCRYPTION_KEY` |
| draw.io (`8078`), LanguageTool (`8010`) | No login by design: draw.io keeps diagrams in the browser, LanguageTool only checks text you send it. Deploy with `--allow-from` to limit who can use them | none |
| Factorio (`34197`/udp), Valheim (`2456-2457`/udp) | Open game servers for the LAN, not listed publicly; no game password (Valheim's would have to be a command-line argument, which every user on the node can read). Valheim installs through Valve's SteamCMD with an anonymous login, from a bootstrap checked against a pinned SHA-256 ([`steamcmd_server.sh`](../scripts/apps/steamcmd_server.sh)) | none |
| Whoogle (`5011`), Gotenberg (`3015`) | The whole site or API needs the generated HTTP Basic login | `WHOOGLE_USER` / `WHOOGLE_PASS`, `GOTENBERG_API_BASIC_AUTH_USERNAME` / `_PASSWORD` |
| RabbitMQ (`5672` AMQP, `15672` web) | Generated admin; the `guest` account is never created | `RABBITMQ_DEFAULT_USER` / `RABBITMQ_DEFAULT_PASS` |
| pgAdmin (`5050`), flatnotes (`8079`) | Admin created on first start from the generated password | `PGADMIN_DEFAULT_PASSWORD`, `FLATNOTES_PASSWORD` / `FLATNOTES_SECRET_KEY` |
| SurrealDB (`8100`), ClickHouse (`8124`, `9004`) | Root / default user need the generated password; anonymous queries are refused | `SURREAL_PASS`, `CLICKHOUSE_PASSWORD` |
| Shlink (`8106`) | Managing links needs the generated API key; short links themselves are public by design | `INITIAL_API_KEY` |
| Komga (`25600`), Readeck (`8101`), Jellyseerr (`5055`) | The admin is created on the first visit (Jellyseerr: signs in with a Jellyfin admin), so open the app right after deploying or deploy with `--allow-from`. Until then the library and API answer 401 | none |
| RSS-Bridge (`8099`), Tika (`9998`), MeTube (`8074`), Apprise API (`8107`), static site (`8105`) | No login by design (feed generator, text extraction, yt-dlp front end, notification relay, public website). Deploy with `--allow-from` to limit who can use them | none |
| Minecraft Bedrock (`19132`/udp), Barotrauma (`27015-27016`/udp), Palworld (`8211`/udp) | Bedrock needs an Xbox sign-in. The Steam servers install through the same SteamCMD launcher as Valheim, are not listed publicly, and take passwords only from their own config files | none |
| SFTPGo (`2022` SFTP, `8111` web) | Admin created on first start from the generated password; SFTP users are created in the admin page | `SFTPGO_DEFAULT_ADMIN_USERNAME` / `_PASSWORD` |
| LiteLLM (`4000`) | Every API call needs the generated master key (`sk-` prefix, from the `:sk-key` secret format); admin UI off | `LITELLM_MASTER_KEY` |
| Technitium DNS (`5380` web, `5356` DNS) | Generated admin password (`admin`/`admin` is refused); recursion only for private networks | `DNS_SERVER_ADMIN_PASSWORD` |
| Wiki.js (`3016`), Flowise (`3017`) | The admin is created on the setup page or first visit, so finish it right after deploying or deploy with `--allow-from` | none |
| Mailpit (`8025` web, `1025` SMTP), image registry (`5013`), Chroma (`8112`), NATS (`4222`), LibreTranslate (`5012`), whoami (`8109`), httpbin (`8110`) | No login (development helpers, a registry anyone on the LAN may push to, Chroma 1.x without auth, NATS without accounts). Always deploy the registry, Chroma and NATS with `--allow-from` | none |
| Satisfactory (`7780` tcp+udp, `8890`), Garry's Mod (`27025` tcp+udp) | SteamCMD servers like the others. Satisfactory is claimed in game by the first player, who sets its admin password; Garry's Mod runs with `sv_lan 1` and takes passwords from `server.cfg` | none |
| Baby Buddy (`9227`), Calibre-Web (`9204`), Grocy (`9235`), Kanboard (`9224`), PiGallery 2 (`9201`), Shiori (`9210`), Wiki-Go (`9213`) | **Start with a login everybody knows**, and have no setting for it. The cluster login guards only their HTTPS address, not the phone's port: change the password right after deploying, or deploy with `--allow-from` | none (listed in each app's notes) |
| CommaFeed (`9211`), DocuSeal (`9221`), DokuWiki (`9209`, `/install.php`), Ghost (`9264`, `/ghost`), GoatCounter (`9253`), OpenBao (`9261`), openHAB (`9255`), SABnzbd (`9203`), Swing Music (`9202`), Wishlist (`9234`) | The first visitor sets up the app, so open it right after deploying or deploy with `--allow-from` | none |
| Jenkins (`9265`), liwan (`9254`), Ergo IRC (`9230`, `9231`), Tautulli (`9205`) | The app writes a one-time password, setup link or operator password to its log on the first start | none |
| Beaver Habits (`9232`), ezBookkeeping (`9233`), Papra (`9220`), I Hate Money (`9228`) | Anyone who reaches the port can create an account or project, and sees only their own | session keys generated |
| ActiveMQ Artemis (`9291`-`9293`), CouchDB (`9280`), DbGate (`9296`), Directus (`9267`), Firebird (`9287`), Flame (`9238`), Fusion (`9212`), GIMP (`9206`), Kafka UI (`9290`), Keycloak (`9258`), LobeChat (`9303`), LocalAI (`9300`), marimo (`9279`), MySQL (`9288`), Neo4j (`9281`), NextChat (`9302`), OpenObserve (`9252`), pgweb (`9295`), QuestDB (`9283`), rclone WebDAV (`9218`), Reposilite (`9277`), rqlite (`9286`), RSSHub (`9214`), RStudio (`9278`), SillyTavern (`9305`), SiYuan (`9208`), sqlite-web (`9297`), sshwifty (`9263`), TimescaleDB (`9285`), transfer.sh (`9217`), Versity S3 (`9215`) | Generated login or key | `pc apps credentials <app>` |
| Apache Kafka (`9289`), node and SNMP exporters (`9240`, `9241`), OpenTelemetry collector (`9248`), Pyroscope (`9250`), VictoriaTraces (`9247`), Athens (`9276`), Azurite (`9271`), Moto (`9270`), fake-gcs (`9274`) | No login (machine-to-machine ports and test stand-ins). Deploy with `--allow-from`, and keep nothing private in the stand-ins | none |
| big-AGI (`9301`), DDNS Updater (`9262`), Enclosed (`9219`), Flipt (`9269`), Glance (`9237`), Grist (`8484`), Heimdall (`9239`), Homer (`9236`), Jaeger (`9243`), Karma (`9242`), Oxigraph (`9299`), Perses (`9251`), PlantUML (`9223`), Prefect (`9268`), PsiTransfer (`9216`, admin page has a generated password), Redis Insight (`9294`), Solr (`9306`), Super Productivity (`9225`), Tasks.md (`9226`), WBO (`9222`), WireMock (`9266`), Zipkin (`9246`) | No login of their own. The cluster login guards their HTTPS address; use `--allow-from` to limit the phone's port | none |
| Element (`9229`), phpMyAdmin (`9298`) | You sign in with an account of the server behind it (your Matrix server, your database) | none |
| Cowrie honeypot (`9259`, `9260`) | Lets attackers in on purpose, to a pretend system. It runs without any rights as the worker user; keep it away from your real SSH port | none |

### How generated credentials work
- Profiles reference a secret with a full-value placeholder such as `"PASSWORD": "{{secret:code-server}}"`. The first deploy that needs one creates `app_secret_key` in the **Master's** `cluster.json`; each value is `HMAC-SHA256(app_secret_key, label)`, so apps that share a label (the broker and its clients) always agree.
- The key stays on the Master: `pc sync` and pairing never copy it to workers, which only receive the derived values for the apps they run. `pc token --rotate` does not change app logins.
- An app that needs a fixed token shape names a format after the label: `{{secret:ntfy-alerts-token:ntfy-token}}` becomes `tk_` plus 29 characters, as ntfy requires, and `{{secret:litellm:sk-key}}` becomes `sk-` plus the value, as LiteLLM requires. `:strong` adds a capital letter and a symbol for apps that insist on them, such as OpenObserve.
- Generated values stay out of process lists: Docker apps get their env through a private `--env-file` (mode `0600`, deleted as soon as `docker run` returns), the launchers pass passwords on stdin or in the environment, and Mosquitto hashes its password from a private file. Forgejo's own CLI is the exception: it takes the admin password as an argument for the second it runs inside the container. The Factorio image also passes its RCON password as an argument; that password is random, made inside the container, and RCON is not published. Owncast has no other way than arguments for its admin password and stream key, so those stay visible in the phone's process list.
- Show them with `pc apps credentials <app|stack>` on the Master, or **Login** in *Apps & Stacks* (requires the dashboard token). Values passed with `--env KEY=VALUE` at deploy time replace the generated defaults.
- Jobs receive `PHONECLUSTER_MQTT_USERNAME` / `PHONECLUSTER_MQTT_PASSWORD` once a broker is discovered, and `eval "$(pc services --env)"` exports them in a Master shell. The read-only `GET /api/services` never includes them.
- Third-party MQTT clients (the Home Assistant MQTT integration, ESPHome `mqtt_username` / `mqtt_password` secrets, Node-RED) use the values from `pc apps credentials mosquitto`.

### llama.cpp RPC guard
- `llama-rpc-start` runs `rpc-server` on `127.0.0.1:<random port>` and a small stdlib guard on `0.0.0.0:50052`. The guard admits loopback, every cluster node address (including Master's RNDIS `/30` gateways), `network.allowed_master_ips`, and `network.llama_rpc_clients`. Everything else is dropped and logged in `~/phonecluster/logs/llama-rpc-50052.log`.
- To use the phones from a PC, add the PC's IP (or a `/24`) to `network.llama_rpc_clients` in the Master's `cluster.json`, then **Stop All** and **Start RPC Workers** again.
- The guard never cuts a quiet session: llama.cpp keeps one connection per worker across prompts and aborts if it is cut, so the guard uses TCP keepalive to drop peers that vanished instead of an idle timeout.
- The guard limits *who* can connect; RPC traffic is still unencrypted. On shared Wi-Fi, prefer USB-hub mode or a VPN overlay. `llama-rpc-start <dir> <port> 127.0.0.1` keeps a worker loopback-only (for SSH tunnels or the ADB peer mesh).

### Source allowlists for ports without a login (`allow_from`)
Some catalog services have no login at all: the Wyoming speech services (`wyoming-piper`, `wyoming-whisper`, `wyoming-openwakeword`, `wyoming-voice-stack`) use a protocol without authentication, and Kiwix serves everyone. `allow_from` limits which hosts can connect to a port:

```bash
pc apps deploy wyoming-voice-stack --allow-from 192.168.1.20   # only Home Assistant
pc apps deploy kiwix-offline-wiki --allow-from 192.168.1.0/24
pc expose 10200 node2:10200 --allow-from 192.168.1.20         # a route you create by hand
```

- **Where you set it.** Per port in a profile: `"ports": [{"proto": "tcp", "internal": 10200, "expose": 10200, "allow_from": ["192.168.1.20"]}]`. At deploy time, `--allow-from` (repeatable or comma-separated) replaces the profile's list on every port of the app, and for a stack on every service that publishes a port. The dashboard API takes the same list as `allow_from` in `POST /api/apps/deploy` and `POST /api/ingress/expose`.
- **What it accepts.** IPv4 and IPv6 addresses and CIDR networks, at most 64. Host names, zone indexes (`fe80::1%wlan0`), networks with host bits set (`192.168.1.20/24`) and `/0` are refused with an error, never skipped. A missing or empty list means every host may connect. Loopback is not added for you; list `127.0.0.1` if a program on the same machine needs the port.

**What is enforced where**

| Where the port is opened | Enforcement |
| :--- | :--- |
| Master ingress route | The route checks the peer address on `accept()` (TCP) and `recvfrom()` (UDP), before the connection takes a slot, a TLS handshake or an upstream socket. Refused peers are counted (`pc ingress list`, `denied_connections` in the API) and logged at most every 30 seconds. |
| Tier 3, Docker with bridge networking | Docker publishes the port only on `127.0.0.1:<random port>`. The worker opens the real port (IPv4 and IPv6) with a small stdlib guard that admits only the listed peers and relays them to the container. If the guard cannot open its port, the container is not started. The guard stops with the service (stop, thermal pause, remove) and with the worker process; the container then stays reachable only from the phone itself until the next start recreates both. |
| Tier 3 with `network_mode: host` | Refused: the app opens its ports directly on the phone, so there is no published port to guard. |
| Tier 2 (Debian chroot) and Tier 1 (Termux) | Refused: the app is a plain process that opens its own ports, and PhoneCluster does not manage firewall rules there. |

- **Refusals are explicit.** Placement skips Tier 1 and Tier 2 phones, Tier 3 phones without Docker, and phones whose PhoneCluster is too old to advertise the feature (`service_features` in `GET /health`); the error names each phone and why. `--tier 1` or `--tier 2`, a profile without a `tier3_docker` adapter, a host-networked profile, and an app without ports fail before anything is deployed, and a stack is checked for every service before the first one starts. Importing a profile that declares `allow_from` it cannot enforce fails validation. The worker refuses the same cases itself (HTTP 400) and never starts a stored service whose allowlist its adapter would ignore. After a deploy, the Master checks that the worker reports a listening guard with the expected list for every restricted port; if not, it removes the service again and reports the deploy as failed.
- **It stays with the app.** Deploying it again without `--allow-from` keeps the allowlist (`--reset-settings` drops it). `pc apps move` (including `--prepare` / `--finish`) and the battery guard's migrations keep the allowlist, or refuse to move the app to a phone that cannot enforce it. The staged copy admits the Master's relay, and `--finish` switches no route until that copy reports a listening guard for every restricted port. Toggling TLS on a route keeps it. `pc stack export` writes it and `pc stack apply` re-applies it; an export made before `allow_from` existed leaves live allowlists alone. `pc ingress export-caddy` adds a `remote_ip` matcher, so Caddy refuses the same hosts.
- **Ingress relays.** When the app is exposed through the Master (the default), the Master's route enforces the same list, and the worker's guard also admits the Master's own addresses (its LAN address, the master node's addresses, the RNDIS gateway and `network.allowed_master_ips`) on the ports that route relays. With `--no-expose` the Master is not admitted. A deploy removes the app's older routes to those ports whose allowlist is missing or wider, and warns about other routes (for example one made with `pc expose`) that would relay hosts outside it; give them the same `--allow-from` or remove them.
- **Checking it.** The deploy output prints one line per guarded port, for example `TCP :10200 guarded: only from 192.168.1.20 + Master relay 192.168.1.10 (container on 127.0.0.1:41234)`. `pc apps ps` has an `ALLOW FROM` column (`+Master relay` when the Master is admitted) and `pc ingress list` shows each route's list and refused count.

**Limits**
- It filters by source IP address, which is not authentication. Anyone who can use an allowed address gets in: another user or program on that machine, every device behind the same NAT, or an attacker on the LAN who takes over the address (for example with ARP spoofing). Traffic stays unencrypted.
- UDP senders can be forged. A forged datagram that claims an allowed address is still forwarded one way; replies go to the real owner of that address.
- Programs and containers on the Master can reach a relayed port, because the worker admits the Master's addresses. Programs on the worker phone can reach the container through its loopback port. Containers on the same worker connect from their Docker bridge address (for example `172.17.0.x`); list that network if they need access.
- The Master's addresses are recorded when the app is deployed. If the Master's IP changes, redeploy the app, or the worker refuses its ingress relay.
- The guard protects the published port, but the container also has a private bridge address (for example `172.17.0.2`). A host on the same network segment can send packets straight to that address, or address crafted packets to `127.0.0.1`, through the phone. Docker Engine 28.0 added iptables rules that stop hosts on the local network from reaching ports published on a loopback address and from reaching containers directly, and 28.3.3 fixed a case where a firewalld reload removed them (CVE-2025-54388); use Docker 28.3.3 or newer. With `"iptables": false` (the Droidspaces setup in [DEBIAN13_AND_DOCKER.md](DEBIAN13_AND_DOCKER.md)) Docker's own documentation states that all container ports are reachable from hosts on the local network, so there `allow_from` guards only the published port. The worker checks for both cases when it starts a guarded container (Docker older than 28.0; `"iptables": false` in Docker's `daemon.json` while the phone forwards IP packets) and the deploy prints a warning.
- Kiwix's Tier 2 adapter cannot be used with `allow_from`; restricted Kiwix runs only on Tier 3. Workers older than this feature are never chosen, but a Master downgraded to an older release would start its saved ingress routes without the allowlist.

### Imported docker-compose apps (`pc apps import compose.yml`)

The converter ([`compose_import.py`](../phonecluster/compose_import.py)) only produces profiles that pass the same
validator and security review as built-in ones. It refuses `privileged`, `devices`, `security_opt`, host PID/IPC,
`cap_add` outside the profile allowlist, `build:`, and any mount of the Docker/Podman socket or a host system folder
(`/proc`, `/sys`, `/dev`, `/etc`, ...), and lists every reason at once. Host bind mounts become relative folders inside
the app's own data folder (an absolute host path is never kept). Every capability is dropped and privilege escalation is
blocked; add back only what the container check shows the app needs. Values of password, secret, token and key
variables are replaced with generated `{{secret:...}}` values, and an unpinned (`:latest` or untagged) image is not
saved without `--allow-latest`. See [MAKE_ANY_APP_CLUSTER_READY.md](MAKE_ANY_APP_CLUSTER_READY.md).

**Splitting from the dashboard.** The Master opens none of the files a pasted compose text names. The text of a `.env` file
is not logged, stored or sent back; settings from it that the app uses become part of the saved profiles, with
passwords replaced by generated ones. For an AI model the Master reads the head
of the file itself: only over HTTPS, only from public addresses (looked up once, so a second DNS answer cannot lead it
into your network), with every redirect checked again and a limit of 60 seconds.

### Upgrading an existing cluster
- Redeploy apps from the updated Master to apply the new defaults. Mosquitto configs written by earlier versions are upgraded automatically on start; a hand-edited `mosquitto.conf` (one without the `# phonecluster-managed` first line) is kept, with a warning if it still allows anonymous clients.
- Redeploy the broker and its MQTT clients together (the `homestack`, `printfarm-ai-stack`, and `printlab-smart-home-stack` stacks do this).
- Postgres and Grafana read their password env only when their data directory is first initialized, so existing data keeps the old password. Change it inside the app (`ALTER USER ... PASSWORD`, Grafana admin settings) or pin the old value with `--env POSTGRES_PASSWORD=...` until you do.

### Known limitations
- Master ↔ worker control traffic is encrypted only for nodes with a pinned TLS certificate ([section 8](#8-encrypted-master-to-worker-control-api-pinned-tls)). Nodes on the explicit `legacy_http` fallback, and phones without the `openssl` command, still use plain HTTP. The dashboard (`8080`), the pairing port (`8767`), and service ports such as llama.cpp RPC and MQTT are not encrypted by PhoneCluster.
- Read-only pages of the bundled services (status, metrics, live streams) stay open on the LAN, and the DSP workbench (`8188`) stays fully open because `/api/design` only computes a filter and changes nothing.
- Point `pc alerts` at a self-hosted ntfy with its token: `pc alerts config --ntfy-url http://<phone>:8094/<ALERTS_TOPIC> --ntfy-token <NTFY_ALERTS_TOKEN>` (both from `pc apps credentials ntfy-alerts`). An alert setup that published to the topic without a token stops working after ntfy is redeployed.
- The Forgejo, Uptime Kuma and Memos admins are created on the first start of a new data folder. An existing install keeps the accounts it already has; if its setup was never finished, finish it now or redeploy with an empty data folder. Forgejo's `SECRET_KEY` and closed sign-up likewise apply only when its `app.ini` is first written.
- Generated logins that an app reads only when its database is first created (Open WebUI, Beszel, Stirling-PDF, Grafana, Postgres, Forgejo, Uptime Kuma, Kanboard, Grocy, Baby Buddy, Calibre-Web) don't change an existing install. Change those passwords inside the app. Memos refuses in-app changes to its declared admin.
- go2rtc's RTSP server (`8554`) still trusts connections from localhost; go2rtc has no setting for that. In bridge networking that means only processes inside the go2rtc container.
- Checked against the real images through the worker's own Docker code, with phone-like file ownership (the data folder belongs to the worker, uid 32011, never to a container user): ntfy 2.39.0, Memos 26.11.3, Forgejo 15.0.15, Uptime Kuma 1.23.17, Vaultwarden, Beszel, AdGuard Home 0.107.55, Caddy 2.8.4, File Browser 2.31.2, Homebox 0.17.1, Navidrome 0.53.3, Zigbee2MQTT 2.14.4, the Forgejo runner 5.0.4 (registered against a real Forgejo), Kiwix 3.7.0, go2rtc 1.11.0, the three Wyoming services, Syncthing, Mosquitto 2, Redis 7, Samba 4.23.10, Restic REST server 0.15.0, Jellyfin 10.11.11, FreshRSS 1.31.0, LibreSpeed 6.3.1, ESPHome 2026.11.2, itzg/minecraft-server 2026.11.1 (Fabric, NeoForge and a Modrinth pack on 1.21.1: status ping and RCON login), Mindustry v160.8, OpenTTD 15.3, Gotify 3.2.0, MicroBin 2.1.4, PrivateBin 2.1.1, LLDAP 0.6.4, MariaDB 11.8.10, Transmission 4.1.4, Nextcloud 35.0.3, Mumble 1.6.1001, InfluxDB 2.10.3, Meilisearch 1.60.1, Qdrant 1.20.3, Loki 3.7.11, Ollama 0.40.21, n8n 3.6.1, Trilium 0.108.0, draw.io 32.8.3, LanguageTool 6.8, PhotoPrism 261029, Conduit 0.10.18, Sonarr 4.0.20, Radarr 7.0.3, Lidarr 3.1.6, Prowlarr 3.1.0, Factorio 2.1.26, Komga 1.30.3, Whoogle 1.2.4, RSS-Bridge 2026-09-30, Gotenberg 8.40.0, Tika 3.4.0, RabbitMQ 4.4.1, pgAdmin 9.20, SurrealDB 4.1.0, ClickHouse 26.11, flatnotes 5.5.5, MeTube 2026.12.08, Readeck 0.23.6, nginx 1.31.7, Jellyseerr 2.7.3, Apprise 2.4.0, Shlink 5.1.9, Minecraft Bedrock (itzg 2026.12.0), Wiki.js 2.5.317, Mailpit 1.34.1, LibreTranslate 1.10.0, registry 3.1.4, SFTPGo 2.8.0, Chroma 1.5.9, LiteLLM 1.83.14, Flowise 3.1.3, Technitium DNS 15.6.2, NATS 2.15.3, whoami, go-httpbin, and Valheim, Barotrauma, Palworld, Satisfactory and Garry's Mod through SteamCMD: logins, refused anonymous access and sign-ups, a restart, and rejected setups. After deploying, check `pc apps logs <app>` for the `phonecluster:` lines that confirm the admin was created.
- Those checks are automated in [`tests/container_apps.py`](../tests/container_apps.py) (opt-in locally with `PHONECLUSTER_CONTAINER_TESTS=1`). The Container tests workflow runs them on a GitHub ARM64 runner, the phones' architecture: for each pull request, on the apps it changes (or on all of them when it changes the worker's deploy code), and weekly on every app with checks, both as a Tier 3 container and as a Tier 2 install inside a Debian 13 chroot.
- Images that run as root and write their data folder keep `DAC_OVERRIDE` and drop every other capability: ntfy, Vaultwarden, Beszel, AdGuard Home, Caddy, File Browser, Homebox, Navidrome, Zigbee2MQTT, the Wyoming services, Jellyfin, ESPHome, the Restic REST server, go2rtc, Open WebUI, llama.cpp, Terraria and the scripts of the project that keep files (air quality, CAN bus, Tuya bridge, print watcher). Uptime Kuma also keeps `SETUID` and `SETGID`, which its start script calls, and `NET_RAW` for its ping monitors. Samba also keeps `CHOWN`, `FOWNER`, `SETUID`, `SETGID`, `KILL` and `NET_BIND_SERVICE` (it sets the share's permissions, switches to the share user and listens on 445); FreshRSS and LibreSpeed, whose Apache switches to `www-data`, keep `CHOWN`, `SETUID`, `SETGID` and `KILL`, and FreshRSS also `FOWNER`. Nextcloud (Apache as `www-data`, copying its code into the data folder) and RSS-Bridge (nginx and PHP-FPM on port 80) keep `DAC_OVERRIDE`, `CHOWN`, `FOWNER`, `SETUID`, `SETGID`, `KILL` and `NET_BIND_SERVICE` (port 80 inside the container); Transmission, Sonarr, Radarr, Lidarr and Prowlarr (LinuxServer's s6 init), PhotoPrism (its s6 init refuses a root-owned `/run` as any other user) and Factorio (its entrypoint edits `config.ini` inside the image) keep `DAC_OVERRIDE`, `CHOWN`, `FOWNER`, `SETUID`, `SETGID` and `KILL`. Gotify, MicroBin, PrivateBin, LLDAP (its `-rootless` image), MariaDB, Mumble, InfluxDB, Meilisearch, Qdrant, Loki, Ollama, n8n, Trilium, draw.io, LanguageTool, Conduit, the three Steam servers and every app of the third December batch except RSS-Bridge and Technitium DNS keep no capability and run as the worker's own user. With all capabilities dropped, root cannot create files in the data folder, which belongs to the worker's user, and the app never starts. ntfy, Vaultwarden and AdGuard Home also keep `NET_BIND_SERVICE` for ports below 1024 (Technitium DNS runs the same way: root with only `DAC_OVERRIDE` and `NET_BIND_SERVICE`, for DNS on port 53), and Caddy keeps it because its binary carries that file capability, which the kernel refuses to run once it is dropped. Home Assistant keeps `CHOWN`, `FOWNER`, `DAC_OVERRIDE`, `NET_BIND_SERVICE` and `NET_RAW` (ping and DHCP discovery). Forgejo keeps what LinuxServer's images keep, plus `NET_BIND_SERVICE` and `SYS_CHROOT` for its SSH server. [`tests/test_catalog_standard.py`](../tests/test_catalog_standard.py) fails for a profile without a fixed image version, a process limit or dropped rights, and names the exceptions. Memos keeps only `CHOWN`, `SETUID` and `SETGID`, which its image needs to switch to its own user. The Forgejo runner image has a fixed non-root user (uid 1000), so it runs as the worker's own user instead (`run_as_worker_user`). So does Syncthing: its image switches from root to uid 1000, which cannot write the worker's data folder either, so it never got past creating its keys. The game servers (the three Minecraft profiles, Mindustry and OpenTTD) also run as the worker's own user with every capability dropped: the Minecraft image then skips its root-only `chown`/user switch.
- Samba lists its share names to anonymous clients (opening a share needs the login). Port 445 on the Master needs root, so when the Master runs as a normal user it cannot publish it; connect to the phone's own address instead. Jellyfin's and FreshRSS's admins are created on the first start of a new data folder, like Forgejo's.
- Still open by design or by the app: Homebox lets anyone on the LAN sign up until you set `HBOX_OPTIONS_ALLOW_REGISTRATION=false`; the Wyoming speech services have no authentication and Kiwix has no login, so anyone on the LAN can use them unless you deploy them on Tier 3 with `--allow-from` ([source allowlists](#source-allowlists-for-ports-without-a-login-allow_from)); Kiwix restarts in a loop until you add a `.zim` file; Zigbee2MQTT 2.x needs `ZIGBEE2MQTT_CONFIG_SERIAL_ADAPTER` (for example `zstack` or `ember`) next to a `tcp://` coordinator port.
- Every app in the catalog has a container check since December 2026. The 62 container apps and 14 Debian-only toolchains added last are not in the version list above; their checks are the source of truth.
- NetAlertX does not start: Debian has no package for it, and its official image needs the `NET_ADMIN` right, which PhoneCluster blocks.
- PrintFarm Hub does not check the certificate of a Bambu printer (ports `8883` and `990`) unless you set `tls_insecure` to `false` for it. A device that takes over the printer's address on your network could read its access code, so keep printers on a network you trust.
- Passwords given with `--env` are known only to the phone the app runs on. After a failover the app runs without them, and the alert names them.
- `mosquitto_pub -P` in your own jobs shows the MQTT password in the process list while it runs.
- Mealie creates an administrator with a public default login on its first start and has no setting for another one: sign in and change it before you share the address. Mealie keeps its own login, so do this right after deploying.
- Owncast's admin password and stream key are set again from the generated values at every start, so a change made in its web page lasts until the next restart.
- Vaultwarden logs a notice that `ADMIN_TOKEN` is plain text. It is a random per-cluster value, but anyone who can read the container's settings can use it. To store only a hash, create an Argon2 string with `vaultwarden hash` and deploy with `--env ADMIN_TOKEN='<that string>'`; you then log in with the password you hashed. `pc apps credentials` keeps showing the generated token, which no longer opens `/admin`.
- `minecraft-network-stack` keeps the Paper backend in Mojang online mode, so players can join it directly on `25566`. Routing them through Velocity needs Velocity's server list and modern forwarding secret, Paper's `proxies.velocity` settings, and then `ONLINE_MODE=FALSE` on the backend; never use offline mode without the forwarding secret.

---

## 8. Encrypted Master-to-Worker Control API (Pinned TLS)

Every Master → worker call runs over TLS pinned to that worker's own certificate: `/health`, `/exec`, `/jobs`, `/cancel`, `/config`, `/config/thermal`, `/services/*`, and `/workloads/*`. This covers commands, job output, and deploy env, which now carries generated app passwords. HMAC-SHA256 request signing and replay protection stay on top, so a copied certificate alone cannot command a worker. Everything uses the Python standard library plus the `openssl` command; there are no pip dependencies.

### How it works
- **Worker certificate.** The first time a worker starts (or during `pc join` / `pc sync`), it creates a self-signed certificate and key with the `openssl` command: Termux `pkg install openssl-tool`, Debian/Ubuntu `apt install openssl`. It uses EC P-256, falls back to RSA 2048 on old OpenSSL builds, and is valid for 10 years. The files live in `~/.phonecluster/tls/` (directory `0700`, key `0600`); override the folder with `PHONECLUSTER_TLS_DIR` or `pc worker --tls-dir`. The worker serves TLS 1.2+ with forward-secret ciphers on its usual port `8765`. It reports the certificate's SHA-256 fingerprint in its log, in `GET /health` (`tls.fingerprint_sha256`), and with `pc tls show`.
- **Pin delivery.** The Master stores each node's fingerprint as `tls_fingerprint` in `cluster.json`. It arrives one of three ways:
  1. **Pairing** (`pc pair` + `pc join`): the fingerprint travels inside the PIN-authenticated metadata ([section 2](#2-how-secure-one-tap-pairing-works-pc-pair--pc-join)).
  2. **`pc sync`**: over SSH, which your SSH host keys authenticate, sync runs `python3 -m phonecluster.workertls ensure` on each phone. That creates the certificate if needed, and sync pins the reported fingerprint before it restarts the worker. Run sync again after a phone was reset; it prints when a certificate changed and re-pins it.
  3. **By hand**: run `pc tls show` on the phone, compare, then run `pc tls pin <node-id> <fingerprint>` on the Master. `pc tls pin <id> --local` pins the Master's own worker. `pc tls pin <id> --from-probe` reads the certificate over the network and asks you to confirm it against the phone's screen.
     In the Web Control Center, each phone card has a **TLS** button that does the same: type the fingerprint that `pc tls show` prints on the phone, or use **Pin This Machine's Certificate** for the Master's own worker. The dashboard never pins the certificate the network presents. Its own port `8080` is plain HTTP, so on shared Wi-Fi pin from the Master itself (`localhost`) or over a VPN overlay.
- **Verification.** The Master connects with `check_hostname=False` and no CA, because the certificates are self-signed. It then compares the SHA-256 of the presented certificate (DER) with the pin before it writes a single request byte. On a mismatch it refuses the connection:
  ```text
  TLS certificate fingerprint mismatch for node2 at 192.168.1.203:8765: pinned 79FE:7FC9:ED2D:2CDC..., worker presented 12AB:34CD:56EF:7890... Refusing to send commands (possible interception). ...
  ```
  A refused job is reported as not delivered, never as "may have run".
- **USB hubs and dual-plane.** The pin belongs to the node, not to an address. ADB-forwarded `127.0.0.1:1876x` endpoints, RNDIS `10.77.x.2` USB planes, and Wi-Fi all check the same certificate. A plane that presents a different certificate counts as down, and failover moves control to the other plane, where the pin is checked again.
- **Plain HTTP only when explicit.** The Master refuses a node without a pin (`no pinned TLS certificate ... Run pc sync`), with two exceptions:
  - The node has `legacy_http: true` (set with `pc tls allow-http <id>`). This is the migration fallback; `pc doctor` and `pc net-audit` flag it.
  - The endpoint is on the Master's own machine: loopback, or one of its own addresses, such as the Master phone's own worker. That traffic never leaves the device. ADB forwards never count as same-host. If you forward a remote worker to a local port yourself (socat, iptables DNAT), pin it.

  A pinned node never falls back to plain HTTP.
- **Workers during migration.** A TLS-enabled worker still answers legacy plain-HTTP requests on the same port; it inspects the first byte of each connection. So a Master that has not migrated yet keeps working. With `pc tls require on` (`network.require_worker_tls`), workers answer plain HTTP with `HTTP 426`, and a worker with that setting refuses to start without a certificate.

### Setting up a new cluster
`install.sh`, `02_termux_node_setup.sh`, and `setup_pi_master.sh` install the `openssl` command, and `04_debian13_chroot_setup.sh` lists it. Pairing and `pc sync` then pin each phone automatically. Check the result with `pc tls status --probe`.

### Migrating an existing cluster
1. Update the Master (`pc update`), then run `pc sync`. For a non-default config path, use `pc --config PATH sync`. Sync pushes the new code, creates each phone's certificate, pins it, and restarts the workers. Until a node is pinned, the updated Master refuses it, so update and sync together.
2. Run `pc tls status --probe`. It lists each node's transport and checks the certificate each worker presents. `pc doctor` and `pc net-audit` also flag nodes that still use plain HTTP.
3. For a phone you cannot sync yet, re-pair it, pin it by hand, or allow plain HTTP for now with `pc tls allow-http <id>`. Anyone on the same Wi-Fi can read that phone's traffic.
4. If the dashboard runs during the migration, click **Reload Config from Disk** after `pc sync`, or restart it.
5. When every node is pinned, run `pc tls deny-http --all` and `pc tls require on`, then `pc push-config` (or `pc sync`) so workers refuse plain HTTP. In the dashboard, tick **Workers refuse plain HTTP** under *Advanced tools → Network, gateway & USB → Master & Worker Hardening* and save; it pushes the setting to the workers. This includes the Master's own worker: if `pc sync` skipped it, pin it with `pc tls pin <id> --local` first, or it will refuse the Master too. `pc tls require on` checks this for you.

### Phones without the `openssl` command
Some Ubuntu Touch images (read-only rootfs) and minimal ROMs lack it. Such a worker can only serve plain HTTP. Choose one:
- Install it (`pkg install openssl-tool` or `apt install openssl`), then run `pc sync`.
- Run the cluster over an encrypted **WireGuard** or **Tailscale** overlay. Put each phone's overlay address (`10.x.y.z` or `100.x.y.z`, or its `*.ts.net` name) in its `host`, and keep it on `pc tls allow-http <id>`. The overlay encrypts and authenticates the traffic, and HMAC request signing still applies. Also turn on `network.enforce_worker_source_ip` with the Master's overlay address, so the worker accepts only the Master.
- Keep control traffic off Wi-Fi with USB-hub mode (ADB or RNDIS), and still pin where you can: `adb tcpip` (ADB over Wi-Fi) and shared USB hosts are not private.

### SSH keys of the phones
- `ssh` recognises a phone by its host key. Phones that were set up from one copied Debian image had the same key, so one could pose as another. New ones create their own at the first start. For existing ones, `pc doctor` and "Needs attention" name the phones, and `pc ssh --new-host-keys` gives each its own key. The phones stay reachable while that runs, even if one goes off half way: run the same command again to finish.
- PhoneCluster reads the keys over the worker's pinned TLS connection, or over the USB cable during a rooted setup, and keeps them in `config/ssh_known_hosts`. `pc ssh`, `pc sync`, `pc copy` and the file from `pc ssh --write-ssh-config` then accept no other key. For a phone whose worker has not answered yet, `ssh` asks as usual.
- The file from `pc ssh --write-ssh-config --via-master ...` is for another computer, which does not have that list, so `ssh` asks there on first use.
- The first contact of `pc ssh-setup` has no second channel to check the key. On a network you share with others, compare it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the phone's own screen.

### What this does not cover
- Other service ports, such as llama.cpp RPC `50052`, MQTT `1883`, distcc, and app web UIs, are separate protocols. See [section 7](#7-secure-by-default-app-services-generated-logins--guarded-ports); on shared Wi-Fi, prefer USB-hub mode or a VPN overlay for them.
- The dashboard (`8080`) and the pairing port (`8767`) still use plain HTTP on the LAN. Pairing protects its secrets with DH + PIN. For the dashboard, use `pc dashboard --require-auth` on shared Wi-Fi and a VPN overlay for remote access.
- A pin is only as trustworthy as the channel that delivered it: the pairing PIN, your SSH host keys, or your own comparison of `pc tls show`.

## Zero-Trust Canary Auto-Updates & Profile Backup Vault

PhoneCluster's opt-in auto-updater (`phonecluster/autoupdate.py` + `phonecluster/state_vault.py`) is **OFF by default** (`auto_update.enabled = false`) and designed around strict defense-in-depth:

1. **Code-vs-State Boundary:** Updates and syncs ONLY touch code-allowlisted files (`phonecluster/*.py`, `phonecluster_cli.py`, `scripts/*.sh`, `scripts/apps/*`, built-in `apps/*.json`). User state (`config/cluster.json`, `apps/custom/**`, `~/.phonecluster/services.json`, `~/.phonecluster/thermal.json`, `~/.phonecluster/logs/**`, `~/phonecluster/docker-data/**`, `/srv/phonecluster/**`, TLS keys, and backup vaults) is never deleted or overwritten.
2. **Hardened Git & Cryptographic Signatures:** Git commands run with `shell=False`, `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `protocol.ext/file/http.allow=never`, `transfer.fsckObjects=true`, and strict HTTPS `allowed_remote_url` matching. Unattended runs (`--trigger timer|apt`) accept ONLY signed annotated semver tags (`vX.Y.Z`) verified against an external, non-group/world-writable OpenSSH `allowed_signers` file (or GPG keyring) plus peeled commit matching.
3. **Monotonic Anti-Downgrade Floor:** `~/.phonecluster/update_state.json` (`0600`) tracks `min_allowed_version` and `blocked_refs`. Older versions and previously failed tags are automatically rejected.
4. **Strict Pinned TLS + HMAC Worker Staging:** Auto-update refuses `legacy_http` or unpinned workers (`require_tls=True`, `allow_plaintext=False`). Each worker receives an HMAC-SHA256-signed, replay-guarded (`±300s` + nonce) code-only manifest, stages & verifies SHA-256 checksums under `~/.phonecluster/staging/`, and atomically swaps files without killing independent Tier 3 Docker containers.
5. **Safe Backup Path Confinement:** Backup directories (`master`, `worker`, `both`, or `storage_node`) must be absolute, outside the repo, outside system paths (`/etc`, `/usr`, `/system`, etc.), free of `..` or escaping symlinks, and strictly confined under `$HOME` on Tier 3 Ubuntu Touch workers. Directories are created `0700` and archives `0600` with SHA-256 `manifest.json` verification on restore (rejecting tar-slip, symlinks, hardlinks, devices, and FIFOs).
6. **Dashboard Auth Lockout:** All mutating `/api/autoupdate/*` endpoints require Same-Origin + Bearer token **and** return `HTTP 403 Forbidden` unless dashboard login is on (`pc dashboard-login on`, or the dashboard was started with `--require-auth`).
7. **Privilege Separation:** `scripts/install_autoupdate_timer.sh` defaults to rootless `--user` systemd units and refuses `root` in `--system` mode with full systemd sandboxing (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `CapabilityBoundingSet=`). `scripts/install_apt_hook.sh` drops privileges to a non-root user and always exits `0`. Debian `.deb` packages built by `scripts/build_deb.sh` contain zero CI signing keys and a non-networked, non-destructive `postinst`.

### Offsite copies of app backups

`pc backup offsite` ([how to](SETUP_GUIDE.md#offsite-copies-pc-backup-offsite)) is off until you set it up. Then:

- **Only encrypted archives leave the Master** (AES-256-CBC, then HMAC-SHA256, checked before anything is decrypted). Without a backup key nothing is sent. The key is never sent, and is shown only by `pc backup offsite key`, on a terminal or with `--show`.
- **What the storage provider sees:** app names, backup times and IDs, sizes. Not the contents, phones or logins. A provider can withhold or delete copies, but a changed or swapped one is refused: the seal, the app, the snapshot ID and every file are checked. An older copy under its own name is genuine, so look at the date you restore.
- **Restoring keeps its checks.** Each name carries a keyed tag over the app, snapshot and installation. Only a copy whose tag matches the installation this Master has on record can be used by `pc failover restore`, after its own test restore.
- **Credentials:** the S3 secret is in the encrypted secret store, `cluster.json` only names it (`secret://backup-offsite-s3`), and a secret written there by mistake is refused. Give the access key rights for that one bucket only.
- **Connections:** S3 over HTTPS with certificate check, no redirects, no link-local or metadata addresses, and plain HTTP only if you allow it and only to private addresses. SFTP with keys only and strict host key checking.
- **The Master's settings go along** unless you turn that off (`--include-settings off`): `cluster.json` with the tokens of all phones, stored secrets, the certificate authority's key and the Master's certificates. They only ever leave encrypted, but copy and backup key together are full control over your cluster. Keep them in different places. Your private SSH keys are never included.

### A replaced Master

After `pc master restore` ([how to](SETUP_GUIDE.md#the-master-broke)) or `pc master takeover` every phone remembers a number that says which Master is in charge, also across restarts, and answers a Master with a lower one with `409`. The old Master then stops its schedules, failover, alerts and offsite copies. It believes this only with a proof that the new Master holds the same `app_secret_key`, so one manipulated phone cannot switch it off. A phone that only accepts the old Master's address (`enforce_worker_source_ip`) accepts a new address once, for a signed request that also carries a secret derived for this phone.

---

## 9. Mode-Aware USB Hardening & Socket-Isolated Watchdog

USB-connected phones share a physical bus with the Master host. PhoneCluster hardens USB clusters (`phonecluster/usb_hardening.py`, `phonecluster/usb_watchdog.py`, `scripts/phonecluster-usb-recover.py`) with five layers of defense:

1. **Injection-Proof Serial Pinning (`75-phonecluster-usb.rules`):** Strict regex allowlists on USB Vendor ID (`^[0-9a-fA-F]{4}$`) and Serial (`^[A-Za-z0-9._:-]{4,64}$`) prevent udev/USBGuard rule injection. Explicit pinned interface names (`pcusb<idx>`) are passed to `phonecluster-usb@pcusb<idx>.service` (never `%k`), avoiding race conditions and interface-swap attacks.
2. **IPv4 + IPv6 USB Firewall (`table inet phonecluster_usb`):** Scoped strictly to `pcusb*` interfaces (never flushing host/Docker rules). Drops all IPv6 traffic (closing `fe80::` link-local bypasses to Master `:8080`/`:22`), denies unsolicited phone→Master inbound connections except optional Network Guard proxy / `--allow-ntp` / `--allow-dns` / `--allow-mqtt`, and blocks lateral `pcusb* -> pcusb*` traffic unless `--allow-swarm` is opted in.
3. **BadUSB-First USBGuard Policy:** Explicitly places `reject` rules for HID (`03:*:*`) and Mass Storage (`08:*:*`) on every enrolled phone serial **strictly before** any `allow` rules, while preserving host hubs, Ethernet, interactive keyboards (with lockout warnings and `--test-seconds` rollback), and mounted USB backup drives.
4. **Zero-`sudo` Socket-Isolated Recovery (`SO_PEERCRED`):** The Master stays unprivileged (`NoNewPrivileges=yes`). The root helper runs from a root-owned install (`/opt/phonecluster`, e.g. the `.deb`) under `python3 -I` and refuses to start if any file it would import is owned or writable by a non-root user. Privileged USB link/sysfs/hub recovery runs only via a dedicated systemd socket-activated helper (`/run/phonecluster/usb-recover.sock`, `0660`, group `phonecluster`) that verifies kernel `SO_PEERCRED` UID/GID, caps request size (`4096` bytes), and re-validates `{node_id, serial}` against `cluster.json` before touching sysfs or `ip link`.
5. **Pi-Safe & Update-Lock-Safe Watchdog:** Defers automatically during `~/.phonecluster/update.lock`, ignores physically unplugged phones (`device_absent`), enforces cooldowns and hourly caps, hard-refuses `uhubctl` on ganged hubs or hubs sharing Pi USB Ethernet (`smsc95xx`/`lan78xx`/`r8152`) or mounted storage disks, and locks mutating Dashboard `/api/usb-hardening/watchdog/*` endpoints behind `HTTP 403` unless `--require-auth` is enabled.

---

## 10. Local HTTPS Ingress CA, Atomic Worker TLS Rotation, Opt-In mTLS & MicroSD Wear Guard

1. **Master-Managed Local Cluster CA (`phonecluster/tls_ca.py`):**
   - `pc ingress tls init [--san ...]` uses offline `openssl` (`shell=False`) to generate an ECDSA P-256 (RSA-2048 fallback) Root CA (`CA:TRUE`) and multi-SAN server leaf certificate stored outside the repository (`~/.local/share/phonecluster/tls/ingress-ca/`, dir `0700`, private keys `0600`, symlink refusal).
   - Every SAN and Common Name is strictly validated to prevent OpenSSL config injection.
   - The CA carries critical X.509 name constraints: it can only sign `localhost`, `*.local`, `*.lan`, `*.home.arpa`, `*.internal`, private and loopback IPs (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, `::1`, `fc00::/7`, `fe80::/10`), and the names and IPs requested when it was created. Devices that trust it reject its certificates for any other site, so a leaked CA key cannot be used to intercept public HTTPS. Adding a name outside those limits later needs `--force` (a new CA every device must trust again). CAs created before this change have no constraints; re-create them with `--force`.
   - TCP Ingress routes with `"tls": true` (`pc expose <port> <node>:<port> --tls`) terminate TLS 1.2+ inside bounded per-connection worker threads (10s handshake timeout preventing slowloris accept-loop starvation) before relaying plaintext to the worker over the LAN/USB control plane.
2. **Atomic Worker TLS Rotation & Opt-In Mutual TLS (`phonecluster/tls_rotate.py`, `workertls.py`, `worker.py`):**
   - `pc tls rotate --node <id> | --all [--dry-run]` stages a fresh candidate key/cert on the worker (`POST /tls/rotate` `action=stage`) over the existing pinned TLS channel, activates it into the worker's live `SSLContext` (`action=activate`), verifies `GET /health` directly against the **new** fingerprint before atomically committing `config/cluster.json`, and triggers automatic worker rollback (`action=rollback`) on any verification or save failure.
   - Pre-rotation workers returning HTTP `404`/`501` degrade cleanly (`unsupported_pre_rotation_worker`) without altering `cluster.json`.
   - Opt-in mutual TLS (`network.require_mtls: true`, OFF by default) configures workers with `ssl.CERT_REQUIRED` against the pinned Master client certificate (`master-client-cert.pem`). A worker with mTLS required also refuses plain HTTP (`426`), even when `require_worker_tls` is off; otherwise a client could skip the certificate check by not using TLS.
   - If the Master stops between activating a rotated certificate and saving its new pin, it refuses that worker as a fingerprint mismatch. Re-pin it with `pc sync` (over SSH) or `pc tls pin <id> --from-probe` after comparing the fingerprint with `pc tls show` on the phone.
3. **Master MicroSD Wear Guard & Offline Supply-Chain Drift Audit (`phonecluster/storage_guard.py`, `.github/workflows/weekly-drift.yml`):**
   - Ephemeral runtime files prefer `/run/phonecluster` or `$XDG_RUNTIME_DIR/phonecluster` on `tmpfs` (with `0700` permissions, symlink refusal, and safe fallback), backed by rolling log caps (`pc storage-audit --cap-logs`) and `pc doctor` telemetry.
   - `pc app check-digests` and `.github/workflows/weekly-drift.yml` (`permissions: contents: read`, `persist-credentials: false`) audit all Tier 3 Docker images offline to flag mutable `:latest` or untagged images and guarantee zero unverified `curl | sh` or `curl | tar` installers.
   - `pc app check-updates` (`phonecluster/pin_updates.py`) reports pins that have fallen behind upstream: each `apps/*.json` image tag against its registry's tags (Docker Registry v2 API, anonymous bearer tokens) and each `scripts/apps/install_*.sh` default version against the project's releases. Pre-releases and differently suffixed variant tags are ignored. It is report only: the weekly workflow writes the result to the step summary and never fails on it, and pins are bumped separately, together with a real-container re-test. Requests are HTTPS-only and size-capped, and the optional `GITHUB_TOKEN` is sent to `api.github.com` only, never across a redirect to another host.
