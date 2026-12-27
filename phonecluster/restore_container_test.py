"""Start a restored backup in a throwaway container and check it comes up (`backups.container_test`).

After an app's backup has been restored into a throwaway folder (`app_backups.verify_archive_by_restore`),
this runs the app's own image on the Master with that data, the way a worker would, and checks it stays
up (or reports healthy). It never touches the live app:

- The container has **no network** (`--network none`), so a restored Home Assistant or MQTT broker cannot
  talk to real devices or clients while the live copy runs elsewhere.
- The data is copied into the container's own anonymous volumes (`cp -a`), not bind-mounted, so the
  container cannot leave root-owned files on the Master. `rm -f -v` removes the container and volumes.
- Every command is an argv list (no shell). Env values from the backup go through a 0600 `--env-file`
  inside the private throwaway folder, never on the command line. `secret://` values are left out.

Needs Docker or Podman on the Master. Without one, or for apps without a container version, or images
not built for the Master's CPU, the test is reported as skipped rather than failed.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import json
import secrets
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

Runner = Callable[..., "subprocess.CompletedProcess[str]"]

_EXEC_FORMAT_HINTS = ("exec format error", "no matching manifest", "image platform", "does not match the specified platform")


def _tail(text: str, lines: int = 8) -> str:
    rows = [r for r in str(text or "").strip().splitlines() if r.strip()]
    return "\n".join(rows[-lines:])[-800:]


def run_container_restore_test(
    app: str,
    profile: dict[str, Any],
    restored_root: Path,
    meta: dict[str, Any],
    *,
    engine: Any | None = None,
    runner: Runner | None = None,
    sleep: Callable[[float], None] | None = None,
    monotonic: Callable[[], float] | None = None,
    settle_sec: float = 20.0,
    pull: bool = True,
    poll_sec: float = 2.0,
) -> dict[str, Any]:
    """Return `{"result": "passed"|"failed"|"skipped", "detail": str, ...}`. Never raises for app problems."""
    run = runner or subprocess.run
    nap = sleep or time.sleep
    clock = monotonic or time.monotonic
    adapter = (profile.get("adapters") or {}).get("tier3_docker")
    if not isinstance(adapter, dict) or not adapter.get("image"):
        return {"result": "skipped", "detail": f"'{app}' has no container version to test"}
    if engine is None:
        from .container_engine import resolve_container_engine

        engine = resolve_container_engine()
    if engine is None or getattr(engine, "kind", "") not in {"docker", "podman"}:
        return {"result": "skipped", "detail": "the Master has no Docker or Podman, so the container test was skipped"}
    image = str(adapter["image"])
    label = getattr(engine, "label", "Docker")

    def cli(args: list[str], timeout: float = 120.0) -> "subprocess.CompletedProcess[str]":
        return run(engine.argv(args), stdin=subprocess.DEVNULL, capture_output=True, text=True,
                   errors="replace", timeout=timeout)

    try:
        if cli(["image", "inspect", image], 60.0).returncode != 0:
            if not pull:
                return {"result": "skipped", "detail": f"image {image} is not on the Master and pulling is off"}
            pulled = cli(["pull", image], 1800.0)
            if pulled.returncode != 0:
                err = _tail(pulled.stderr or pulled.stdout, 3)
                if any(h in err.lower() for h in _EXEC_FORMAT_HINTS):
                    return {"result": "skipped", "detail": f"image {image} is not built for the Master's CPU"}
                return {"result": "skipped", "detail": f"could not download {image}: {err or 'pull failed'}"}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"result": "skipped", "detail": f"{label} is not usable on the Master: {exc}"}

    # A test that was killed leaves its container running. The caller holds this app's lock, so it is not in use.
    try:
        found = cli(["ps", "-aq", "--filter", f"name=^/?pc-restoretest-{app}-[0-9a-f]{{6}}$", "--filter", "label=phonecluster.restore-test=true"], 30.0)
        for old in (found.stdout or "").split() if found.returncode == 0 else []:
            cli(["rm", "-f", "-v", old], 120.0)
    except (OSError, subprocess.SubprocessError):
        pass
    name = f"pc-restoretest-{app}-{secrets.token_hex(3)}"
    cmd: list[str] = ["create", "--name", name, "--network", "none", "--label", "phonecluster.restore-test=true",
                      "--security-opt", "no-new-privileges:true", "--pids-limit", "512"]
    ram = max(256, int(profile.get("min_ram_mb") or 0) * 2)
    cmd.extend(["--memory", f"{ram}m"])
    for cap in adapter.get("cap_drop") or []:
        cmd.extend(["--cap-drop", str(cap)])
    for cap in adapter.get("cap_add") or []:
        cmd.extend(["--cap-add", str(cap)])
    for tf in adapter.get("tmpfs") or []:
        cmd.extend(["--tmpfs", str(tf)])
    mounts = [m for m in adapter.get("mounts") or [] if isinstance(m, dict) and m.get("container")]
    for m in mounts:
        cmd.extend(["-v", str(m["container"])])  # anonymous volume, removed with `rm -v`
    env = meta.get("env") if isinstance(meta.get("env"), dict) else {}
    clean_env = {str(k): str(v) for k, v in env.items()
                 if not str(v).startswith("secret://") and "\n" not in str(v) and "\r" not in str(v)}
    if clean_env:
        env_file = restored_root / ".restore-test.env"
        env_file.touch(mode=0o600)
        env_file.write_text("".join(f"{k}={v}\n" for k, v in sorted(clean_env.items())), encoding="utf-8")
        cmd.extend(["--env-file", str(env_file)])
    if adapter.get("run_as_worker_user"):
        import os

        cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
    if adapter.get("entrypoint"):
        cmd.extend(["--entrypoint", str(adapter["entrypoint"])])
    cmd.append(image)
    cmd.extend(str(c) for c in adapter.get("command") or [])

    created = False
    try:
        res = cli(cmd)
        if res.returncode != 0:
            return {"result": "failed", "detail": f"{label} could not create the test container: {_tail(res.stderr or res.stdout, 3)}"}
        created = True
        copied = 0
        for m in mounts:
            src = restored_root / "docker-data" / str(m.get("subpath") or "")
            if not src.is_dir():
                continue
            cp = cli(["cp", "-a", f"{src}/.", f"{name}:{m['container']}"], 600.0)
            if cp.returncode != 0:
                return {"result": "failed", "detail": f"could not copy the restored data to {m['container']}: {_tail(cp.stderr, 3)}"}
            copied += 1
        started = cli(["start", name])
        if started.returncode != 0:
            err = _tail(started.stderr or started.stdout, 4)
            if any(h in err.lower() for h in _EXEC_FORMAT_HINTS):
                return {"result": "skipped", "detail": f"image {image} is not built for the Master's CPU"}
            return {"result": "failed", "detail": f"the restored copy did not start: {err}"}
        deadline = clock() + max(1.0, float(settle_sec))
        state: dict[str, Any] = {}
        while True:
            ins = cli(["inspect", "--format", "{{json .State}}", name], 30.0)
            try:
                state = json.loads((ins.stdout or "").strip().splitlines()[0]) if ins.returncode == 0 else {}
            except (ValueError, IndexError):
                state = {}
            status = str(state.get("Status") or "").lower()
            health = str((state.get("Health") or state.get("Healthcheck") or {}).get("Status") or "").lower()
            if status in {"exited", "dead", "stopped"} or health == "unhealthy":
                logs = cli(["logs", "--tail", "20", name], 30.0)
                out = _tail((logs.stdout or "") + "\n" + (logs.stderr or ""))
                if any(h in out.lower() for h in _EXEC_FORMAT_HINTS):
                    return {"result": "skipped", "detail": f"image {image} is not built for the Master's CPU"}
                why = "reported unhealthy" if health == "unhealthy" else f"stopped (exit code {state.get('ExitCode')})"
                return {"result": "failed", "detail": f"the restored copy {why}. Last log lines:\n{out or '(no output)'}",
                        "volumes_filled": copied}
            if health == "healthy":
                return {"result": "passed", "detail": "the restored copy started and reported healthy",
                        "volumes_filled": copied}
            remaining = deadline - clock()
            if remaining <= 0:
                if status == "running":
                    return {"result": "passed",
                            "detail": f"the restored copy started and kept running for {settle_sec:g}s (no network)",
                            "volumes_filled": copied}
                return {"result": "failed", "detail": f"the restored copy is '{status or 'unknown'}' after {settle_sec:g}s",
                        "volumes_filled": copied}
            nap(min(poll_sec, remaining))
    except (OSError, subprocess.SubprocessError) as exc:
        return {"result": "failed", "detail": f"{label} error during the container test: {exc}"}
    finally:
        if created:
            try:
                cli(["rm", "-f", "-v", name], 120.0)
            except (OSError, subprocess.SubprocessError):
                pass
