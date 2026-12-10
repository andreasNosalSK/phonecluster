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

Compose YAML is read without any extra package. The usual subset works: maps, lists, quoted strings,
`[a, b]` lists, `- KEY=VALUE` environment lists, `|` / `>` text and comments. YAML anchors (`&`, `*`,
`<<:`) and multiple documents are refused with the line number; run `docker compose config --format
json > compose.json` and import the JSON instead.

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
