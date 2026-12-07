# Contributing to PhoneCluster

Thank you for helping improve PhoneCluster! Because PhoneCluster runs directly on low-RAM smartphones, Raspberry Pis, Termux, Debian 13 chroots, and Ubuntu Touch (Snap Docker), every change must uphold the project's core reliability and security invariants.

---

## Core Engineering Invariants

1. **Zero `pip` Dependencies (Python 3.9+ Stdlib Only):**
   - Core modules (`phonecluster/*.py`, `phonecluster_cli.py`, `scripts/phonecluster-usb-recover.py`) MUST use only the Python 3.9+ standard library.
   - Always include `from __future__ import annotations` and avoid Python 3.10+ runtime syntax (`X | Y` outside annotations, `match`/`case`, `tomllib`, or `datetime.UTC` — use `datetime.timezone.utc`).
2. **Non-Root Daemons & Subprocess Safety:**
   - Daemons run unprivileged (`NoNewPrivileges=yes`); never invoke `sudo` inside daemon code.
   - Always call subprocesses with `shell=False` argument arrays (`list[str]`) and strict regex/path validation on serials, VIDs, node IDs, hostnames, URLs, and paths.
   - Redact Bearer tokens, passwords, and private keys in logs, CLI output, and GET responses.
   - Render all new Web Dashboard DOM updates strictly via `textContent` (zero `innerHTML` XSS).
3. **Strict Pinned TLS & Auth Parity:**
   - Never downgrade workers to plain HTTP during sync or onboarding; preserve `network.require_worker_tls = true`.
   - Keep all mutating Web Dashboard endpoints behind `--require-auth` (`403 Forbidden` when disabled) and same-origin/CSRF checks.
4. **Canary Auto-Update & Profile Vault Compatibility:**
   - Worker code updates use the strict allowlist in `phonecluster/state_vault.py` (`^phonecluster/[A-Za-z0-9_]+\.py$`, `^scripts/[A-Za-z0-9._-]+\.sh$`, `^apps/[a-z0-9][a-z0-9_-]{0,47}\.json$`).
   - Never modify or overwrite protected user state (`config/`, `apps/custom/`, `~/.phonecluster/services.json`, or persistent app data volumes).

---

## Adding or Updating App Profiles (`apps/*.json`)

Every manifest under `apps/*.json` is validated automatically by CI (`tests/test_apps_ingress_thermal.py`, `tests/test_service_auth.py`, `tests/test_hybrid_profiles.py`):

- **Zero Port Collisions & Reserved Ports:** Never allocate reserved control ports (`8080`, `8765`, `8766`, `8767`, `8888`, or `code-server`'s `8443`) and ensure every `ports[].expose` value is unique across all `apps/*.json`.
- **Snap-Safe Tier 3 Docker Paths:** Every `tier3_docker.mounts[].subpath` must be a clean relative path under `$HOME/phonecluster/docker-data/<app>/` (no `..`, no `/var/run/docker.sock`, no `--privileged`, no `cap_add: ALL`, no `/dev/net/tun`).
- **Secure Defaults:** Services with admin UIs/APIs must either fail closed with generated `{{secret:<label>}}` credentials or document strict local posture.
- **Metadata Bounds:** Keep `hardware_notes` concise (`<= 300` chars) and ensure `tier2_debian.start_cmd` explicitly references `str(port["expose"])` whenever `expose != internal`.

---

## Local Verification Before Opening a PR

Run the full offline verification suite before pushing:

```bash
# 1. Bytecode & Python 3.9 syntax check
python3 -m compileall -q phonecluster phonecluster_cli.py

# 2. Shell script syntax check
for s in install.sh scripts/*.sh scripts/apps/*.sh; do
  [ -f "$s" ] && bash -n "$s" || exit 1
done
sh tests/check_shell_syntax.sh

# 3. Full unit & integration test suite (warnings as errors)
python3 -W error -m unittest discover -s tests -v
```

Remember to keep modified files non-world-writable (`chmod go-w`, `0644` for `.py`/`.json`, `0755` for `.sh`), and never weaken or delete existing test assertions.
