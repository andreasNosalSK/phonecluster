# Contributing to PhoneCluster

Thank you for helping improve PhoneCluster! Every contribution must preserve our core reliability, security, and zero-dependency guarantees across ARM64 phones, Raspberry Pis, Debian 13 chroots, Ubuntu Touch (Snap Docker), and mixed `arm64`/`amd64` clusters.

---

## Core Engineering Invariants

1. **Zero `pip` / `npm` Dependencies in Core (Python 3.9+ Stdlib Only):**
   - Core modules (`phonecluster/*.py`, `phonecluster_cli.py`, `scripts/phonecluster-usb-recover.py`) MUST use only the Python 3.9+ standard library.
   - Always include `from __future__ import annotations` and never use Python 3.10+ runtime `X | Y` unions in `isinstance`/`issubclass`, `match`/`case`, `tomllib`, or `datetime.UTC` (use `datetime.timezone.utc`).
2. **Non-Root Daemons & Subprocess Safety:**
   - Daemons run unprivileged (`NoNewPrivileges=yes`); never invoke `sudo` inside daemon code or bind privileged ports `<1024` by default. Privileged host actions belong in explicit setup scripts or the `SO_PEERCRED`-verified root socket helper (`scripts/phonecluster-usb-recover.py`).
   - Always invoke subprocesses with `shell=False` argument arrays (`list[str]`), zero `curl | sh` or `curl | tar`, and strict regex/path validation on serials, VIDs, node IDs, hostnames, URLs, and filesystem paths.
   - Redact Bearer tokens, passwords, and private keys in logs, CLI output, and GET responses.
   - Render all new Web Dashboard DOM updates strictly via `textContent` / DOM helpers (zero `innerHTML`).
3. **Strict Pinned TLS & Auth Parity:**
   - Never downgrade workers to plain HTTP during sync or onboarding; preserve `network.require_worker_tls = true`.
   - Keep sensitive mutating Web Dashboard endpoints behind `--require-auth` (`403 Forbidden` lockout when disabled) and same-origin/CSRF checks.
4. **Canary Auto-Update, Packaging & Profile Vault Compatibility:**
   - Keep Python modules flat under `phonecluster/*.py` (including `phonecluster/tier2_debian.py`) so `state_vault.collect_code_only_files()` and `scripts/build_deb.sh` include them automatically (`^phonecluster/[A-Za-z0-9_]+\.py$`, `^scripts/[A-Za-z0-9._-]+\.sh$`, `^apps/[a-z0-9][a-z0-9_-]{0,47}\.json$`).
   - Never overwrite protected user state (`config/`, `apps/custom/`, `~/.phonecluster/services.json`, or persistent app data volumes).
5. **Tier 2 Debian 13 Chroot & Magisk Safety (`phonecluster/tier2_debian.py` & `phonecluster/android_helpers.py`):**
   - Stream root shell actions over stdin via `adb_run_root()` (`shell=False`, zero multi-line quoted `su -c '...'` strings) and install files into `/data/adb/service.d/` via staged `cp`+`chown`+`chmod`+`restorecon` (never `mv /sdcard/...`).
   - Preserve Linux 4.14 `CONFIG_ANDROID_PARANOID_NETWORK` compatibility inside the chroot: `aid_inet` (`GID 3003`, plus `aid_net_raw` `GID 3004`), `APT::Sandbox::User "root";`, and `UsePAM no` for OpenSSH (`sshd` on port `22`).
   - Always apply the `/data/local/debian` `exec,dev,suid` bind-mount before mounting `proc`, `sys`, `dev`, `dev/pts`, and `dev/shm`, keeping every mount idempotent (`mountpoint -q`).
   - Keep unified Magisk `/data/adb/service.d/99-phonecluster-usb.sh` liveness checks strictly **UID-0-only** for Debian `sshd` and worker processes so Android/Termux `UID 10xxx` processes never collide with or mask chroot services.
   - Preserve pinned TLS certificates, worker identity, and clean port `8765` handoff during `--upgrade-tier2` migration; uninstall Termux APKs (`--uninstall-termux`) only after verifying live `OS: debian-13` telemetry.
   - Keep cached ARM64 rootfs tarballs (`~/.cache/phonecluster/debian13-arm64-rootfs.tar.gz`) verified/non-world-writable and redact derived Network Guard proxy credentials (`pc gateway creds`, APT proxy URLs) in logs and diagnostics.

---

## Adding or Updating App Profiles (`apps/*.json`)

Use the built-in scaffolder to auto-pick a collision-free port and enforce Snap-safe defaults:
```bash
pc apps scaffold my-app --image ghcr.io/org/my-app:1.2.3 --port 8090
```
- **Reserved Ports & Zero Collisions:** Never allocate `8080`, `8765`, `8766`, `8767`, `8888`, or `9443` (and keep `8443` reserved for `code-server`). Every `(proto, expose)` pair across `apps/*.json` must be unique.
- **Snap-Safe Tier 3 Docker Paths:** Every `tier3_docker.mounts[].subpath` must stay confined under `~/phonecluster/docker-data/<app>/`. Never use `--privileged`, `/var/run/docker.sock`, `cap_add: ALL`, `cap_add: DAC_OVERRIDE`, `/dev/net/tun`, or `--env-file /run/...`.
- **Pinned Images & Fail-Closed Auth:** Pin explicit version tags (`1.2.3`) or `@sha256:...` digests so `pc apps check-digests --strict` passes. Fail closed with `{{secret:<label>}}` for apps with native auth, or declare RFC1918 `ports[].allow_from` + `"require_cluster_login": true` for loginless utilities.
- **Metadata Bounds:** Keep `hardware_notes` and `description` `<= 300` chars, and ensure `tier2_debian.start_cmd` explicitly references `str(port["expose"])` whenever `expose != internal`.

---

## Local Verification Before Opening a PR

```bash
python3 -m compileall -q phonecluster phonecluster_cli.py scripts/phonecluster-usb-recover.py tests
for s in install.sh scripts/*.sh scripts/apps/*.sh; do [ -f "$s" ] && bash -n "$s" || exit 1; done
sh tests/check_shell_syntax.sh
python3 tests/run_parallel.py
bash scripts/build_deb.sh --out-dir /tmp/pc-deb-check
```

If you changed the dashboard or the print lab page, also run `PYTHONPATH=. python3 tests/check_dashboard_controls.py` and
`tests/check_print_page.py` (they need Playwright). `PC_BROWSER=firefox` or `PC_BROWSER=webkit` runs them in that browser; CI
runs all three.

All unit tests must be 100% offline-safe, keep modified files non-world-writable (`chmod go-w`, `0644` for `.py`/`.json`/`.md`, `0755` for `.sh`), and pass with zero warnings under `python3 -W error` on Python 3.9–3.13.

### A whole cluster in containers

`tests/e2e_cluster.py` starts one Master and three phones as containers of their own, installs PhoneCluster on them from your
checkout the way the guides say, and takes the cluster through its life: pairing, apps, backups, upgrades, a dead phone, a
network cut, a Master that restarts during a deploy, an update from an older version, and removing a phone. It needs Podman
(no root) or Docker, 4 GB of free memory and about 10 minutes. Pull requests that touch the code run it too.

```bash
python3 tests/e2e_cluster.py                      # everything
python3 tests/e2e_cluster.py --list               # the phases
python3 tests/e2e_cluster.py failover --keep      # one phase and what it needs; leave the machines running
python3 tests/e2e_cluster.py partition --reuse --keep   # go on with those machines
python3 tests/e2e_cluster.py --clean              # remove them
```

It prints PASS or FAIL for every step. After a failure it names the folder with the logs; `transcript.txt` there has every
command with its output. The top of the file says what is not real in this test. When you change what an owner sees or
does, change or add a step.

---

## Cutting a Signed Release

Releases are annotated `vX.Y.Z` tags signed with the maintainer's own SSH or GPG key, on the
maintainer's own machine. CI never holds a signing key: pushing the tag runs
`.github/workflows/release.yml`, which verifies the signature against `docs/release-keys/` on
`main`, runs the CI and ARM64 catalog suites, builds the `.deb` and `SHA256SUMS`, and publishes
the GitHub release. Nothing on `main` is released automatically.

One-time setup (SSH signing shown; a GPG key works too). Use a key made only for releases, with a passphrase, not the
key that logs in to your phones: whoever holds it can sign updates that phones accept. Run this in the checkout:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/phonecluster-release -C phonecluster-release
git config gpg.format ssh
git config user.signingkey ~/.ssh/phonecluster-release.pub
```

Keep a backup of the private key somewhere safe. If it is lost, every phone has to trust a new one.

Cut a release from an up-to-date `main` (it bumps `pyproject.toml`, `phonecluster/__init__.py`
and `CHANGELOG.md`, runs `python3 tests/run_parallel.py`, commits, creates the
signed tag and checks it verifies; the first release also adds your public key as
`docs/release-keys/maintainer.pub`). It never pushes:

```bash
git switch main && git pull --ff-only
scripts/release.sh 0.2.0
git push origin main          # only if the script says so (it made the release commit on main)
git push origin v0.2.0        # starts the Release workflow
```

If `main` only accepts pull requests: `scripts/release.sh 0.2.0 --prepare` commits the bump on
`release/v0.2.0`; merge that PR with a merge commit or fast-forward (not squash or rebase), then
run `scripts/release.sh 0.2.0` on the updated `main` to create and push only the tag.

Publish the key fingerprint the script prints somewhere phones' owners can check it (README,
release notes). Phones trust it with `pc update trust-key <maintainer.pub URL> --fingerprint <it>`;
see [docs/release-keys/README.md](docs/release-keys/README.md).
