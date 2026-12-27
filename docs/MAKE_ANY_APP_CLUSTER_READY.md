# Make any app cluster-ready

Most self-hosted apps ship a `docker-compose.yml`. PhoneCluster can turn one of its services into a
hardened app profile, so the app deploys, restarts and moves between phones like the built-in ones.

## 1. Pick an image that runs on phones

Phones are ARM64. Check that the image publishes `linux/arm64` before anything else:

```bash
skopeo inspect --raw docker://ghcr.io/usememos/memos:0.25.2 | grep -o '"architecture": *"[a-z0-9]*"'
```

No `arm64` in the list means the app will not start on a phone. Also pin a version: `app:1.4.2` (or a
`@sha256:` digest), never `:latest`, so a redeploy can't silently pull a different version.

## 2. Convert the compose service

```bash
pc apps import docker-compose.yml                   # one service: preview the profile
pc apps import docker-compose.yml --service app     # several services: pick one
pc apps import docker-compose.yml --service app --name my-app --write   # save to apps/custom/my-app.json
```

The preview shows the profile and what changed:

- **Ports**: the container port stays; the published port stays too unless another catalog app
  already uses it (then a free port in 8100-8999 is picked). `expose:` ports are published as well, so
  apps on other phones can reach them. Ports below 1024 move to a free high port.
- **Data folders**: named volumes and bind mounts (`./data:/data`) become folders inside the app's own
  data folder, `~/phonecluster/docker-data/<app>/`. An absolute host path such as `/srv/app` becomes a
  folder there too; copy existing data into it. `/etc/localtime` and `/etc/timezone` are dropped
  (set `TZ` instead).
- **Logins**: values of password, secret, token and key variables are replaced with
  `{{secret:...}}`. The Master generates a unique value per cluster at deploy time; read it with
  `pc apps credentials <app>`. When two services in the file share a password (an app and its
  database), both get the same generated value, as long as you convert both.
- **Hardening**: every Linux capability is dropped and privilege escalation is blocked. A non-root
  `user:` becomes `run_as_worker_user`, so the container runs as the worker's own user, which owns the
  data folder.
- **Refused**: `privileged`, `devices`, `security_opt`, host PID/IPC, the Docker socket, host system
  folders and `build:`. The error lists every reason. Those apps need a rooted phone, a Raspberry Pi,
  or a different image.

Notes in the preview tell you about anything left out (`env_file`, `depends_on`, compose service
names used as host names, `${VARIABLES}` from your shell). For an app with a database, convert each
service and put them in a stack profile (see `apps/nas-stack.json` for the format).

### Connect the apps of a stack

Apps in different containers cannot reach each other at `127.0.0.1`. Write a placeholder instead, and the Master
fills in the address when it deploys the app and again after a move:

| Placeholder | Becomes |
|---|---|
| `{{service:mosquitto}}` | host and port of the app's first port |
| `{{service:mosquitto:host}}`, `{{service:mosquitto:port}}` | only one of the two |
| `{{service:postgres-db:5432}}` | host and port for the port the app uses inside its container |
| `{{master:host}}` | the Master's address, for example for a shared Zigbee stick |

The app you point at has to come earlier in `services`. Two more settings help on a single computer:

```json
{
  "name": "my-home-stack",
  "type": "stack",
  "same_node": true,
  "services": [
    { "app": "mosquitto" },
    { "app": "nodered-plc-lab", "env": { "MQTT_HOST": "{{service:mosquitto:host}}" }, "limits": { "max_ram_mb": 512 } }
  ]
}
```

`same_node` puts all apps on one device and starts none of them if they do not fit. `limits` (`max_ram_mb`,
`max_cpus`) replaces the app's own limits in this stack only.

For several phones, write `"spread": true` instead: each app goes on another phone, and with fewer phones than apps they
share. Point the apps at each other with the placeholders above, because they will not be on the same device.

Stacks can have apps in common. An app that already runs is not started a second time: it stays on its phone with its data,
login and allowlist, and does not even restart when the stack changes nothing about it. If its phone is off, the stack
stops before it starts anything. To place it elsewhere on purpose, use `pc apps move`, or for an app without data name a phone
with `--node`.

Compose YAML is read without any extra package. The usual subset works: maps, lists, quoted strings,
`[a, b]` lists, `- KEY=VALUE` environment lists, `|` / `>` text, anchors (`&`, `*`, `<<:`) and comments. Multiple
documents are refused with the line number; run `docker compose config --format
json > compose.json` and import the JSON instead.

### Split a big app over several phones

`pc apps split` turns a **whole** compose file into one app per service plus a `spread` template, and picks the phones:
the part that needs the most memory gets the strongest phone.

```bash
pc apps split ~/immich/docker-compose.yml --memory immich-server=1g            # preview, saves nothing
pc apps split ~/immich/docker-compose.yml --memory immich-server=1g --deploy   # save the parts and start them
```

In the dashboard: **Deploy > Split a big app**. Paste the compose file, look at the plan (which part goes to which phone,
and whether it fits), then start it. If a phone filled up or went away in between, you see the new plan first. The
Master opens no files because of the pasted text, so paste the content of a `.env` file too. For `--scale`, `--port` and
`--set` use the command. **Split an AI model** next to it does the same for the address of a `.gguf` file. Afterwards
**Health > Cluster map** shows which part runs where, and which connections are broken.

What it does for you:

- reads `.env` and `env_file:` next to the compose file, YAML anchors and `${VARIABLES}`;
- asks the registries whether every image runs on ARM64, and which ports it uses;
- keeps the service names working: in each container, `db` or `redis` leads to the phone that part runs on, also after
  a move or failover (the setting `PHONECLUSTER_HOSTS="db=<address> ..."` becomes the container's `/etc/hosts`);
- replaces the passwords in the file by generated ones, also inside addresses such as `postgres://app:password@db/app`;
- starts databases first, pages for people last;
- keeps strangers out: ports the file does not publish under `ports:`, such as Redis without a password, only take
  connections from your cluster's own addresses. After adding a phone, run the split again with `--overwrite`.

Two real apps were split this way and used, with every part in its own container on one x86 computer (not on phones yet):
**Immich** in 4 parts (account, photo upload, thumbnail, finding a photo by describing it) and **n8n** in queue mode in 7
parts (webhook jobs shared by two workers, code run in a separate runner).

**What cannot be split.** A service is one program, and its threads share memory. Reading memory takes about 0.1
millionths of a second; asking another phone takes thousands of times longer, even over USB. So one container
always runs on one phone, and the largest part has to fit on your strongest phone. An app that is a single container
stays whole. Language models are the exception, because their layers are computed one after the other: see
[WORKLOADS.md](WORKLOADS.md).

| Option | Use it when |
|---|---|
| `--memory PART=MB` | You know what a part needs. Without a limit in the file, 512 MB is assumed, which is too little for many servers |
| `--scale PART=N` | A background worker should run on several phones at once |
| `--own-folders` | Parts share a folder in the file but do not exchange files in it. If they do, the app will not work split |
| `--skip-files` | The app also works without the single files the compose file mounts from your computer |
| `--port PART=NUMBER` | A part listens on a port that neither the file nor its image names |
| `--set PART:KEY=VALUE` | A part needs another setting, such as `--set n8n:N8N_SECURE_COOKIE=false` to log in to n8n without HTTPS |
| `--skip PART` | Leave out a part you do not need |

Traffic between the parts crosses your network unencrypted. Use it at home, not in a network you share with strangers.
Passwords written into
a *command* are kept as they are.

## 3. First login

If the app creates its admin from environment variables (`ADMIN_PASSWORD`, `*_INITIAL_PASSWORD`, ...),
the converter already made them generated secrets. Deploy, then read them:

```bash
pc apps deploy my-app
pc apps credentials my-app
```

If the app instead shows a setup page to the first visitor, finish it right after deploying, or keep
the port private with `pc apps deploy my-app --allow-from <your-ip>` until you have.

## 4. Test it in a real container

```bash
python3 tests/container_apps.py run my-app
```

This deploys the profile through the worker's own Docker code (Docker, or rootless Podman with
`PATH=tests/container_shim:$PATH`), with the data folder owned by a different user, like on a phone.
It checks that the app starts, answers on its ports, stays up and logs no permission errors. If it
fails with a permission error, the image probably runs as root and changes file owners: try
`"run_as_worker_user": true`, or add back the one capability it needs (often `DAC_OVERRIDE` or
`CHOWN`) under `cap_drop` in the saved profile, and run the check again.

## 5. Steam dedicated game servers (amd64 nodes)

Steam game servers are x86-only, so they need an `amd64` Linux node in the cluster. A Steam *client* (playing or streaming games) cannot run as a PhoneCluster app: it needs a GPU and input devices, which the container adapter does not pass through.

Any dedicated server that Valve lets you download anonymously can reuse the SteamCMD launcher that `steam-valheim` uses. `steam-barotrauma`, `steam-palworld`, `steam-satisfactory` and `steam-gmod` are more examples. Copy `apps/steam-valheim.json` to `apps/custom/<name>.json` and change:

- `STEAM_APP_ID`: the server's app id (the *dedicated server* id, not the game's; SteamDB lists both).
- `STEAM_GAME_ID`: the game's own app id, if the server needs it in `SteamAppId`.
- `STEAM_SERVER_BIN`: the server binary, relative to the install folder.
- `STEAM_SERVER_ARGS`: plain flags only. The launcher refuses shell characters and any password, because process arguments are visible to every user on the node. Set passwords in the game's config file under the app's `data/server` folder.
- `ports`, `min_ram_mb` and `max_ram_mb` for that game.

The launcher ([`scripts/apps/steamcmd_server.sh`](../scripts/apps/steamcmd_server.sh)) checks Valve's SteamCMD bootstrap against a pinned SHA-256, installs or updates the server on every start (`STEAM_UPDATE=0` skips the update), and keeps everything in the app's data folder. Then test it with `python3 tests/container_apps.py run <name>`.

Also try a stop, because many servers save on nothing but their own command: change something, stop the app, and look whether the world file is newer and the next start loads it. The launcher sends SIGTERM unless `stop_server` in the script names another way for the app id (Ctrl-C, a console command, or the game's own API as for Palworld and Satisfactory).

For **Windows-only** Steam dedicated servers (games that only publish a `.exe` server binary, such as `steam-the-forest`, `steam-sons-of-the-forest`, `steam-v-rising`, and `steam-enshrouded`), copy `apps/steam-the-forest.json` instead: its launcher ([`scripts/apps/steamcmd_wine_server.sh`](../scripts/apps/steamcmd_wine_server.sh)) applies the same SHA-256 and argument safety checks, downloads the Windows build anonymously (`+@sSteamCmdForcePlatformType windows`), and runs the `.exe` non-root under headless **Xvfb + Wine** with `cap_drop: ["ALL"]`.
