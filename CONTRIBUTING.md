# Contributing to PhoneCluster

Thank you for contributing to PhoneCluster! Every contribution must preserve our core reliability, security, and zero-dependency guarantees across ARM64 phones, SBCs, and mixed `arm64`/`amd64` clusters.

## Core Invariants
1. **Zero pip / npm dependencies in core:** Python **3.9+ stdlib only** (`from __future__ import annotations`; never use Python 3.10+ runtime `X | Y` unions in `isinstance`/`issubclass`, `match`/`case`, `tomllib`, or `datetime.UTC` — use `datetime.timezone.utc`).
2. **Non-root daemons & zero `sudo` in daemon code:** Never bind privileged ports `<1024` by default. Privileged host operations belong in explicit setup scripts or the `SO_PEERCRED`-verified root socket helper (`scripts/phonecluster-usb-recover.py`).
3. **Ubuntu Touch Snap Docker confinement:** All Docker bind-mounts must use relative `subpath` entries confined under `~/phonecluster/docker-data/<app>/`. Never use `--privileged`, `/var/run/docker.sock`, `cap_add: ALL`, `cap_add: DAC_OVERRIDE`, or `--env-file /run/...`.
4. **Reserved ports & zero collisions:** Never allocate `8080`, `8765`, `8766`, `8767`, `8888`, or `9443` (and keep `8443` reserved for `code-server`). Every `(proto, expose)` pair across `apps/*.json` must be unique.
5. **Security & UI hygiene:** Use `shell=False` on subprocesses, zero `curl | sh` or `curl | tar`, strict `--require-auth` (`403` lockout) + CSRF checks on Dashboard mutating endpoints, and **zero `innerHTML`** in new Dashboard JS (`textContent` / DOM helpers only).
6. **Packaging & auto-update parity:** Keep Python modules flat under `phonecluster/*.py` so `state_vault.collect_code_only_files()` and `scripts/build_deb.sh` include them automatically.

## Adding a New App Profile
Use the built-in scaffolder to auto-pick a collision-free port and enforce Snap-safe defaults:
```bash
pc apps scaffold my-app --image ghcr.io/org/my-app:1.2.3 --port 8080
```
- Pin container images to explicit version tags (`1.2.3` / `v1.2.3`) or immutable `@sha256:...` digests so `pc apps check-digests --strict` passes.
- Fail closed with `{{secret:<label>}}` for apps with native auth, or declare RFC1918 `ports[].allow_from` + `"require_cluster_login": true` for loginless browser utilities.
- Keep `hardware_notes` and `description` at `<= 300` characters.
- For Hybrid Tier 2 (`tier2_debian.start_cmd`) apps where `expose != internal`, ensure the exposed port appears explicitly in `start_cmd`.

## Running the Local Verification Suite
```bash
sh tests/check_shell_syntax.sh
python3 -m compileall -q phonecluster phonecluster_cli.py scripts/phonecluster-usb-recover.py tests
python3 -W error -m unittest discover -s tests -v
bash scripts/build_deb.sh --out-dir /tmp/pc-deb-check
```
All unit tests must be 100% offline-safe (mocking network, RFC1918, SSH, and hardware calls) and pass with zero warnings under `python3 -W error` on Python 3.9–3.13.
