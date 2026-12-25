"""Zero-dependency Custom App Profile Scaffolder (`pc app scaffold` backend).

Generates hardened, Snap-confined custom app manifests under `apps/custom/<name>.json`
with automatic collision-free port selection, strict schema validation via
`phonecluster.apps.validate_profile`, security review via `analyze_profile_security`,
and symlink-safe atomic file writes.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .apps import (
    VALID_APP_CATEGORIES,
    analyze_profile_security,
    default_apps_dir,
    validate_profile,
)
from .categories import DEFAULT_CATEGORY, normalize_category
from .config import validate_app_name

LOG = logging.getLogger("phonecluster.scaffold")

RESERVED_CORE_PORTS: frozenset[int] = frozenset({8080, 8765, 8766, 8767, 8888, 9443})


def _resolve_apps_dir(apps_dir: Path | str | None) -> Path:
    if apps_dir is None:
        return default_apps_dir().resolve()
    return Path(apps_dir).resolve()


_LABEL_RE = re.compile(r"\{\{secret:([a-z0-9][a-z0-9._-]{0,63})")
_SEEN: dict[str, tuple[tuple[int, ...], tuple[str, frozenset[int], frozenset[str]]]] = {}  # path -> (file signature, facts)


def _file_facts(entry: os.DirEntry[str]) -> tuple[str, frozenset[int], frozenset[str]]:
    """`(app name, exposed ports, labels of generated logins)` of one catalog file, without a name and ports for a template.

    Splitting a compose file asks once per part, so only a changed file is read again."""
    try:
        st = entry.stat(follow_symlinks=False)
        sig = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        seen = _SEEN.get(entry.path)
        if seen is not None and seen[0] == sig:
            return seen[1]
        text = Path(entry.path).read_text(encoding="utf-8")
        raw = json.loads(text)
    except (OSError, ValueError) as exc:
        LOG.debug("Skipping unreadable catalog file %s during port scan: %s", entry.path, exc)
        return "", frozenset(), frozenset()
    app, ports = "", set()
    if isinstance(raw, dict) and str(raw.get("type") or "app").strip().lower() != "stack":
        app = str(raw.get("name") or entry.name[:-5]).strip().lower()
        specs = raw.get("ports")
        for spec in specs if isinstance(specs, list) else []:
            if not isinstance(spec, dict):
                continue
            port = spec.get("internal") if spec.get("expose") is None else spec["expose"]
            if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
                ports.add(port)
    facts = (app, frozenset(ports), frozenset(_LABEL_RE.findall(text)))
    _SEEN[entry.path] = (sig, facts)
    return facts


def _catalog_files(base: Path) -> Iterator[tuple[os.DirEntry[str], bool]]:
    """Every profile file, and whether it is one of the user's own."""
    for folder in (base, base / "custom"):
        if not folder.is_dir() or folder.is_symlink():
            continue
        with os.scandir(folder) as entries:
            files = [e for e in entries if e.name.endswith(".json") and e.is_file(follow_symlinks=False)]
        for entry in files:
            yield entry, folder != base


def collect_secret_labels(apps_dir: Path | str | None = None, *, app: str, group: str = "") -> tuple[set[str], set[str]]:
    """Labels of the generated logins (`{{secret:<label>}}`) that saved profiles use: those of `app`, and those of other apps.

    `group`: the user's own profiles `<group>-...` belong to the same app, whose parts share logins."""
    own: set[str] = set()
    others: set[str] = set()
    for entry, custom in _catalog_files(_resolve_apps_dir(apps_dir)):
        name = entry.name[:-5]
        mine = name == app or (custom and group and name.startswith(f"{group}-"))
        (own if mine else others).update(_file_facts(entry)[2])
    return own, others


def collect_used_ports(
    apps_dir: Path | str | None = None,
    *,
    exclude_app: str | None = None,
) -> set[int]:
    """Scan `apps/*.json` + `apps/custom/*.json` and return all used exposed ports unioned with reserved core ports."""
    used: set[int] = set(RESERVED_CORE_PORTS)
    excluded = str(exclude_app or "").strip().lower()

    for entry, _custom in _catalog_files(_resolve_apps_dir(apps_dir)):
        app_name, ports, _labels = _file_facts(entry)
        if not excluded or app_name != excluded:
            used |= ports
    return used


def select_free_port(
    apps_dir: Path | str | None = None,
    *,
    preferred_port: int | None = None,
    start: int = 8100,
    end: int = 8999,
    exclude_app: str | None = None,
) -> int:
    """Validate an explicit `preferred_port` or pick the first unused, unreserved port in `start..end`."""
    used = collect_used_ports(apps_dir, exclude_app=exclude_app)

    if preferred_port is not None:
        if isinstance(preferred_port, bool) or not isinstance(preferred_port, int) or not (1 <= preferred_port <= 65535):
            raise ValueError(f"Invalid port: {preferred_port!r} (must be an integer between 1 and 65535)")
        if preferred_port in RESERVED_CORE_PORTS:
            raise ValueError(f"Port {preferred_port} is reserved by PhoneCluster core services")
        if preferred_port in used:
            raise ValueError(f"Port {preferred_port} is already used by another catalog profile")
        return int(preferred_port)

    if isinstance(start, bool) or not isinstance(start, int) or isinstance(end, bool) or not isinstance(end, int):
        raise ValueError("Port scan range start/end must be integers")
    if not (1 <= start <= end <= 65535):
        raise ValueError(f"Invalid port scan range {start}..{end}")

    for port in range(start, end + 1):
        if port not in used:
            return port
    raise ValueError(f"No free port available in range {start}..{end}")


def _atomic_write_profile(custom_dir: Path, out_path: Path, payload_text: str) -> None:
    """Atomically write `out_path` inside `custom_dir` without following symlinks."""
    if custom_dir.is_symlink():
        raise ValueError(f"Refusing to write into symlinked custom directory: {custom_dir}")
    custom_dir.mkdir(parents=True, exist_ok=True)
    if custom_dir.is_symlink():
        raise ValueError(f"Refusing to write into symlinked custom directory: {custom_dir}")
    if out_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink target: {out_path}")

    resolved_dir = custom_dir.resolve()
    resolved_out = (resolved_dir / out_path.name).resolve()
    try:
        resolved_out.relative_to(resolved_dir)
    except ValueError as exc:
        raise ValueError(f"Refusing to write profile outside {resolved_dir}: {out_path}") from exc

    fd, tmp_name = tempfile.mkstemp(prefix=f".{out_path.stem}.", suffix=".tmp", dir=str(resolved_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fh.fileno(), 0o600)
                except OSError:
                    pass
            fh.write(payload_text)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        if out_path.is_symlink():
            raise ValueError(f"Refusing to replace symlink target: {out_path}")
        os.replace(tmp_name, out_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def scaffold_custom_profile(
    name: str,
    *,
    image: str,
    apps_dir: Path | str | None = None,
    internal_port: int = 8080,
    expose_port: int | None = None,
    proto: str = "tcp",
    category: str = DEFAULT_CATEGORY,
    description: str = "",
    min_ram_mb: int = 128,
    max_ram_mb: int = 512,
    max_cpus: float = 1.5,
    thermal_pausable: bool = False,
    mounts: list[dict[str, Any]] | None = None,
    env_defaults: dict[str, str] | None = None,
    tier2_exec: str = "",
    write: bool = True,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Generate, security-validate, and optionally write a hardened `apps/custom/<name>.json` profile."""
    clean_name = validate_app_name(name)
    base_apps_dir = _resolve_apps_dir(apps_dir)

    clean_image = str(image or "").strip()
    if not clean_image:
        raise ValueError("Docker image is required to scaffold a custom profile")

    clean_proto = str(proto or "tcp").strip().lower()
    if clean_proto not in {"tcp", "udp"}:
        raise ValueError(f"Port proto must be 'tcp' or 'udp' (got {proto!r})")

    if isinstance(internal_port, bool) or not isinstance(internal_port, int) or not (1 <= internal_port <= 65535):
        raise ValueError(f"Invalid internal_port: {internal_port!r} (must be 1..65535)")

    clean_category = normalize_category(category)  # old names map to their new category
    if clean_category is None:
        raise ValueError(
            f"Profile category must be one of {', '.join(VALID_APP_CATEGORIES)} (got {category!r})"
        )

    chosen_port = select_free_port(
        base_apps_dir,
        preferred_port=expose_port,
        exclude_app=(clean_name if overwrite else None),
    )

    clean_mounts = (
        list(mounts)
        if mounts is not None
        else [{"subpath": "data", "container": "/data"}]
    )

    adapters: dict[str, Any] = {
        "tier3_docker": {
            "image": clean_image,
            "network_mode": "bridge",
            "cap_drop": ["ALL"],
            "no_new_privileges": True,
            "pids_limit": 256,
            "mounts": clean_mounts,
            "env": {},
        }
    }
    preferred_tiers = [3]

    clean_tier2 = str(tier2_exec or "").strip()
    if clean_tier2:
        adapters["tier2_debian"] = {
            "workdir": f"/srv/phonecluster/{clean_name}",
            "start_cmd": clean_tier2,
        }
        preferred_tiers = [3, 2]

    clean_desc = (
        str(description or "").strip()
        or f"Custom PhoneCluster app '{clean_name}' ({chosen_port}/{clean_proto} -> {internal_port})"
    )[:300]
    hw_notes = (
        f"Custom scaffolded profile ({chosen_port}/{clean_proto} -> {internal_port}). "
        f"Tier 3 data persists under ~/phonecluster/docker-data/{clean_name}/."
    )[:240]

    tag_name = clean_name[:32].strip("._-") or "custom-app"
    tags = [tag_name] if tag_name == "custom" else [tag_name, "custom"]

    raw_profile: dict[str, Any] = {
        "name": clean_name,
        "type": "app",
        "mode": "service",
        "category": clean_category,
        "tags": tags,
        "hardware_notes": hw_notes,
        "description": clean_desc,
        "arch": "arm64",
        "min_ram_mb": min_ram_mb,
        "max_ram_mb": max_ram_mb,
        "max_cpus": max_cpus,
        "thermal_pausable": bool(thermal_pausable),
        "preferred_tiers": preferred_tiers,
        "persistent_dir": clean_name,
        "ports": [
            {
                "proto": clean_proto,
                "internal": int(internal_port),
                "expose": int(chosen_port),
            }
        ],
        "healthcheck": {clean_proto: int(internal_port), "interval_sec": 30},
        "env_defaults": dict(env_defaults or {}),
        "adapters": adapters,
    }

    validated = validate_profile(raw_profile)
    sec_report = analyze_profile_security(validated)
    if not sec_report.get("valid"):
        errs = "; ".join(str(e) for e in (sec_report.get("errors") or ["security analysis failed"]))
        raise ValueError(f"Scaffolded profile failed security validation: {errs}")

    custom_dir = base_apps_dir / "custom"
    out_path = custom_dir / f"{clean_name}.json"

    if write:
        if custom_dir.is_symlink():
            raise ValueError(f"Refusing to write into symlinked custom directory: {custom_dir}")
        if out_path.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink target: {out_path}")
        if out_path.exists() and not overwrite:
            raise FileExistsError(
                f"Custom profile '{clean_name}' already exists at {out_path} (pass overwrite=True to replace)"
            )
        if (base_apps_dir / f"{clean_name}.json").exists() and not overwrite:
            raise FileExistsError(
                f"Built-in profile '{clean_name}' already exists (pass overwrite=True to shadow it in apps/custom/)"
            )
        _atomic_write_profile(custom_dir, out_path, json.dumps(validated, indent=2) + "\n")

    return {
        "ok": True,
        "path": str(out_path),
        "port": chosen_port,
        "profile": validated,
        "security": sec_report,
    }


__all__ = [
    "RESERVED_CORE_PORTS",
    "collect_secret_labels",
    "collect_used_ports",
    "scaffold_custom_profile",
    "select_free_port",
]
