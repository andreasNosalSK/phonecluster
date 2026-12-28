"""Declarative App & Stack Profile Manager, Smart Placement Engine & 2-Step Custom Import.

Zero external dependencies (Python 3.9+ stdlib only).
Loads built-in catalog (`apps/`) + custom user profiles (`apps/custom/`), validates strict
security boundaries (Snap confinement, forbidden Docker privileges, safe names/env), scores
candidate phones by tier, free RAM headroom, thermal headroom, and CPU load, and orchestrates
deployment over `MasterController.transport` + automatic `IngressManager` port exposure.
"""

from __future__ import annotations

import concurrent.futures
import json
import logging
import os
import re
import socket
import stat
import threading
import time
import urllib.error
import urllib.parse
import uuid
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Any, Callable, Iterator

from .allowfrom import format_allow_from, merge_allow_from, validate_allow_from
from .appsecrets import (
    is_generated_ref,
    describe_app_credentials,
    generate_app_secret_key,
    resolve_secret_refs,
)
from .categories import CATEGORY_IDS, normalize_category
from .config import (
    IngressRouteConfig,
    NodeConfig,
    exclusive_file_lock,
    format_host_port,
    is_loopback_or_unspecified_host,
    normalize_host,
    validate_app_name,
)
from .service_refs import resolve_service_refs, service_refs
from .supervisor import (
    allow_from_unsupported_reason,
    ports_need_guard,
    validate_docker_adapter,
    validate_env_map,
    validate_ports_spec,
    validate_relative_subpath,
)

LOG = logging.getLogger("phonecluster.apps")

MAX_PROFILE_BYTES = 64 * 1024  # 64 KiB cap for custom profile JSON imports
_MAX_WORKER_SVC_RESP_BYTES = 1024 * 1024  # 1 MiB cap (accommodates JSON-escaped ANSI log tails)
_MOVE_READY_TIMEOUT = 20.0
DOWNLOADS_AHEAD = 2  # phones that download for the next apps of a `spread` template while one starts
SHARED_DOWNLOAD_WAIT_SEC = 900.0  # a phone alone gives a download 270 s; now up to three share the connection
_SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_SAFE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
_GATEWAY_RESERVED_ENV_KEYS = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "PIP_PROXY",
        "PHONECLUSTER_GATEWAY_ENABLED",
    }
)
VALID_APP_CATEGORIES = CATEGORY_IDS  # order, names and old aliases live in categories.py
VALID_APP_MODES = ("service", "toolchain")
_TIER_TO_ADAPTER = {
    3: "tier3_docker",
    2: "tier2_debian",
    1: "tier1_termux",
}


def __getattr__(name: str) -> Any:
    """Build the worker HTTP client on first use: browsing the catalog needs neither TLS nor http.client."""
    if name == "_DIRECT_OPENER":  # Pinned TLS to workers (deploy env carries app passwords)
        from .workertls import build_worker_opener

        return globals().setdefault(name, build_worker_opener())
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def default_apps_dir() -> Path:
    """Locate the built-in `apps/` catalog in a repo checkout or installed wheel."""
    repo_apps = Path(__file__).resolve().parent.parent / "apps"
    if repo_apps.is_dir():
        return repo_apps
    import importlib.metadata

    try:
        files = importlib.metadata.files("phonecluster") or ()
        for entry in files:
            if len(entry.parts) >= 4 and entry.parts[-4:-1] == ("share", "phonecluster", "apps"):
                cand = Path(entry.locate()).parent
                if cand.is_dir():
                    return cand
    except importlib.metadata.PackageNotFoundError:
        pass
    return repo_apps


def _read_http_error(exc: urllib.error.HTTPError) -> str:
    try:
        raw = exc.read(8192).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed.get("error"):
                return str(parsed["error"])[:900]  # the worker's errors end with what to do
        except ValueError:
            pass
        return raw[:240]
    except OSError:
        return f"HTTP {exc.code}"
    finally:
        try:
            exc.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Strict Schema Validation & 2-Step Security Review Analyzer
# ---------------------------------------------------------------------------

def _generated_refs(env: dict[str, str] | None) -> dict[str, str]:
    """`{{secret:...}}` values of `env`. They name a generated login without containing it, and a template's
    apps need them again after a move or a failover."""
    return {k: v for k, v in (env or {}).items() if is_generated_ref(str(v))}


def private_env_names(env: dict[str, str] | None) -> list[str]:
    """Names of settings whose values are passwords and so stay out of the Master's record. The phone has them."""
    from .stack_sync import sanitize_env_for_export

    return sorted(set(env or {}) - set(sanitize_env_for_export(env)) - set(_generated_refs(env)))


def validate_limits(raw: Any, *, field: str = "limits") -> dict[str, Any]:
    """`{"max_ram_mb": 512, "max_cpus": 1.5}`: a template's own caps for one of its apps. Both are optional."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or set(raw) - {"max_ram_mb", "max_cpus"}:
        raise ValueError(f"{field} may only contain max_ram_mb and max_cpus")
    out: dict[str, Any] = {}
    ram, cpus = raw.get("max_ram_mb"), raw.get("max_cpus")
    if ram is not None:
        if isinstance(ram, bool) or not isinstance(ram, int) or not 16 <= ram <= 65536:
            raise ValueError(f"{field}.max_ram_mb must be an integer between 16 and 65536")
        out["max_ram_mb"] = ram
    if cpus is not None:
        if isinstance(cpus, bool) or not isinstance(cpus, (int, float)) or not 0.1 <= float(cpus) <= 128.0:
            raise ValueError(f"{field}.max_cpus must be between 0.1 and 128")
        out["max_cpus"] = round(float(cpus), 2)
    return out


def apply_limits(profile: dict[str, Any], limits: dict[str, Any] | None) -> dict[str, Any]:
    """Copy of an app profile with a template's caps. A cap below the app's minimum lowers the minimum too."""
    clean = validate_limits(limits)
    if not clean:
        return profile
    out = {**profile, **clean}
    if "max_ram_mb" in clean:
        out["min_ram_mb"] = min(int(profile.get("min_ram_mb") or 0), clean["max_ram_mb"])
    return out


def validate_profile(raw: Any) -> dict[str, Any]:
    """Strictly validate an `"app"` or `"stack"` profile dict and return a normalized copy."""
    if not isinstance(raw, dict):
        raise ValueError("Profile must be a JSON object")
    encoded_len = len(json.dumps(raw).encode("utf-8"))
    if encoded_len > MAX_PROFILE_BYTES:
        raise ValueError(f"Profile exceeds maximum allowed size ({MAX_PROFILE_BYTES // 1024} KB)")
    return _validate_profile_fields(raw)


def _validate_profile_fields(raw: dict[str, Any]) -> dict[str, Any]:
    """`validate_profile` for a dict whose encoded size is already known to be within the limit."""
    name = validate_app_name(str(raw.get("name") or ""))
    ptype = str(raw.get("type") or "app").strip().lower()
    if ptype not in {"app", "stack"}:
        raise ValueError(f"Profile 'type' must be 'app' or 'stack' (got {ptype!r})")
    desc = str(raw.get("description") or "").strip()[:300]

    category = normalize_category(raw.get("category"))  # old names map to their new category
    if category is None:
        raise ValueError(
            f"Profile 'category' must be one of {', '.join(VALID_APP_CATEGORIES)} (got {raw.get('category')!r})"
        )

    raw_tags = raw.get("tags")
    clean_tags: list[str] = []
    if raw_tags is not None:
        if not isinstance(raw_tags, list) or len(raw_tags) > 16:
            raise ValueError("Profile 'tags' must be a list of at most 16 short lowercase strings")
        for t in raw_tags:
            ts = str(t or "").strip().lower()
            if not _SAFE_TAG_RE.fullmatch(ts):
                raise ValueError(f"Invalid tag {t!r} (use lowercase a-z0-9._-, max 32 chars)")
            if ts not in clean_tags:
                clean_tags.append(ts)

    hw_notes = str(raw.get("hardware_notes") or "").strip()
    if "\x00" in hw_notes:
        raise ValueError("hardware_notes cannot contain NUL bytes")
    hw_notes = hw_notes[:300]

    if ptype == "stack":
        raw_svcs = raw.get("services")
        if not isinstance(raw_svcs, list) or not raw_svcs or len(raw_svcs) > 16:
            raise ValueError("Stack profile must define 1..16 entries in 'services'")
        from .scheduling_rules import validate_depends_on_health

        clean_svcs: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_svcs):
            if not isinstance(item, dict):
                raise ValueError(f"Stack services[{idx}] must be an object")
            app_ref = validate_app_name(str(item.get("app") or ""))
            if app_ref == name:
                raise ValueError("Stack cannot recursively reference itself")
            env_ov = validate_env_map(item.get("env"))
            node_pin = str(item.get("node") or "").strip() or None
            raw_tier = item.get("tier")
            tier_pin: int | None = None
            if raw_tier is not None:
                if isinstance(raw_tier, bool) or not isinstance(raw_tier, int) or raw_tier not in {1, 2, 3}:
                    raise ValueError(f"Stack services[{idx}].tier must be 1, 2, or 3")
                tier_pin = int(raw_tier)
            clean_step: dict[str, Any] = {"app": app_ref, "env": env_ov, "node": node_pin, "tier": tier_pin}
            if item.get("ports") is not None:
                clean_step["ports"] = validate_ports_spec(item.get("ports"))
            if item.get("depends_on_health") is not None:
                clean_step["depends_on_health"] = validate_depends_on_health(
                    item.get("depends_on_health"), app_name=app_ref
                )
            service_refs(env_ov)  # refuses a misspelled {{service:...}} before anything is deployed
            step_limits = validate_limits(item.get("limits"), field=f"Stack services[{idx}].limits")
            if step_limits:
                clean_step["limits"] = step_limits
            clean_svcs.append(clean_step)
        same_node = raw.get("same_node", False)
        if not isinstance(same_node, bool):
            raise ValueError("Stack 'same_node' must be true or false")
        spread = raw.get("spread", False)
        if not isinstance(spread, bool):
            raise ValueError("Stack 'spread' must be true or false")
        if spread and same_node:
            raise ValueError("A stack is either 'spread' over devices or kept on the 'same_node', not both")
        return {
            "name": name,
            "type": "stack",
            "mode": "stack",
            "category": category,
            "tags": clean_tags,
            "hardware_notes": hw_notes,
            "description": desc,
            "services": clean_svcs,
            **({"same_node": True} if same_node else {}),
            **({"spread": True} if spread else {}),
        }

    # Single-app profile validation
    mode = str(raw.get("mode") or "service").strip().lower() or "service"
    if mode not in VALID_APP_MODES:
        raise ValueError(f"Profile 'mode' must be one of {', '.join(VALID_APP_MODES)} (got {mode!r})")
    arch = str(raw.get("arch") or "any").strip().lower()[:32]
    min_ram = raw.get("min_ram_mb", 128)
    max_ram = raw.get("max_ram_mb", max(256, int(min_ram) if isinstance(min_ram, int) and not isinstance(min_ram, bool) else 256))
    if isinstance(min_ram, bool) or not isinstance(min_ram, int) or not (0 <= min_ram <= 65536):
        raise ValueError("min_ram_mb must be an integer between 0 and 65536")
    if isinstance(max_ram, bool) or not isinstance(max_ram, int) or not (0 <= max_ram <= 65536):
        raise ValueError("max_ram_mb must be an integer between 0 and 65536")
    if max_ram and max_ram < min_ram:
        raise ValueError("max_ram_mb cannot be smaller than min_ram_mb")

    max_cpus: float | None = None
    if raw.get("max_cpus") is not None:
        raw_c = raw["max_cpus"]
        if isinstance(raw_c, bool) or not isinstance(raw_c, (int, float)):
            raise ValueError("max_cpus must be a number")
        if not (0.1 <= raw_c <= 128.0):  # also false for NaN, and no error for a number too big for a float
            raise ValueError("max_cpus must be between 0.1 and 128.0")
        max_cpus = round(float(raw_c), 2)

    thermal_pausable = bool(raw.get("thermal_pausable", False))
    opt_in = bool(raw.get("opt_in", False))
    autostart = False if mode == "toolchain" else bool(raw.get("autostart", True))

    raw_tiers = raw.get("preferred_tiers")
    if raw_tiers is None:
        pref_tiers = [3, 2, 1]
    elif isinstance(raw_tiers, list) and raw_tiers:
        pref_tiers = []
        for t in raw_tiers:
            if isinstance(t, bool) or not isinstance(t, int) or t not in {1, 2, 3}:
                raise ValueError("preferred_tiers entries must be 1, 2, or 3")
            ti = int(t)
            if ti not in pref_tiers:
                pref_tiers.append(ti)
    else:
        raise ValueError("preferred_tiers must be a non-empty list of tiers (1, 2, 3)")

    pdir = validate_relative_subpath(str(raw.get("persistent_dir") or name), field_name="persistent_dir")
    ports = validate_ports_spec(raw.get("ports"))
    env_defaults = validate_env_map(raw.get("env_defaults"))

    raw_hc = raw.get("healthcheck")
    hc: dict[str, Any] = {}
    if isinstance(raw_hc, dict):
        for k in ("tcp", "udp", "interval_sec"):
            if k in raw_hc and raw_hc[k] is not None:
                v = raw_hc[k]
                if isinstance(v, bool) or not isinstance(v, int) or v < 1 or v > 65535:
                    raise ValueError(f"Invalid healthcheck.{k}: {v!r}")
                hc[k] = int(v)

    raw_adapters = raw.get("adapters")
    if not isinstance(raw_adapters, dict) or not raw_adapters:
        raise ValueError("App profile must define at least one adapter under 'adapters'")

    clean_adapters: dict[str, Any] = {}
    for ad_name, ad_cfg in raw_adapters.items():
        if ad_name not in {"tier3_docker", "tier2_debian", "tier1_termux"}:
            raise ValueError(f"Unsupported adapter '{ad_name}' (allowed: tier3_docker, tier2_debian, tier1_termux)")
        if ad_name == "tier3_docker":
            clean_adapters[ad_name] = validate_docker_adapter(ad_cfg)
        else:
            if not isinstance(ad_cfg, dict):
                raise ValueError(f"Adapter '{ad_name}' must be an object")
            start_cmd = str(ad_cfg.get("start_cmd") or "").strip()
            if "\x00" in start_cmd:
                raise ValueError(f"Adapter '{ad_name}' start_cmd cannot contain NUL bytes")
            if mode != "toolchain" and not start_cmd:
                raise ValueError(f"Adapter '{ad_name}' requires a non-empty 'start_cmd'")
            entry: dict[str, Any] = {"start_cmd": start_cmd} if start_cmd else {}
            for pkg_key in ("apt", "pkg", "pip"):
                if pkg_key in ad_cfg and ad_cfg[pkg_key] is not None:
                    raw_pl = ad_cfg[pkg_key]
                    if not isinstance(raw_pl, list) or len(raw_pl) > 64:
                        raise ValueError(f"{ad_name}.{pkg_key} must be a list of <= 64 packages")
                    cleaned_pl: list[str] = []
                    for p in raw_pl:
                        ps = str(p or "").strip()
                        if not _SAFE_PKG_RE.fullmatch(ps):
                            raise ValueError(f"Unsafe package name in {ad_name}.{pkg_key}: {p!r}")
                        cleaned_pl.append(ps)
                    entry[pkg_key] = cleaned_pl
            for opt_str in ("install_cmd", "install_script", "workdir"):
                if ad_cfg.get(opt_str):
                    sv = str(ad_cfg[opt_str]).strip()
                    if "\x00" in sv:
                        raise ValueError(f"{ad_name}.{opt_str} cannot contain NUL bytes")
                    if opt_str == "install_script":
                        # Must stay inside scripts/ relative path
                        clean_rel = validate_relative_subpath(sv, field_name=f"{ad_name}.install_script")
                        if not clean_rel.startswith("scripts/"):
                            raise ValueError("install_script must be a relative path under scripts/")
                        sv = clean_rel
                    elif opt_str == "workdir":
                        if "\n" in sv or "\r" in sv or "\\" in sv:
                            raise ValueError(f"{ad_name}.workdir contains disallowed control or backslash characters")
                        if ".." in sv.split("/"):
                            raise ValueError(f"{ad_name}.workdir cannot contain '..' path traversal segments")
                        if ad_name == "tier2_debian" and not sv.startswith("/"):
                            raise ValueError("tier2_debian.workdir must be an absolute path inside the Debian chroot")
                    entry[opt_str] = sv
            clean_adapters[ad_name] = entry

    mounts = clean_adapters.get("tier3_docker", {}).get("mounts", [])
    move_requires_restore = raw.get("move_requires_restore", bool(mounts))
    if not isinstance(move_requires_restore, bool):
        raise ValueError("move_requires_restore must be a boolean")

    from .platform_detect import normalize_profile_arches
    from .scheduling_rules import validate_anti_affinity, validate_depends_on_health

    arches = normalize_profile_arches(raw.get("arches"), legacy_arch=arch)
    depends_on_health = validate_depends_on_health(raw.get("depends_on_health"), app_name=name)
    anti_affinity = validate_anti_affinity(raw.get("anti_affinity"), app_name=name)
    raw_req_login = raw.get("require_cluster_login", False)
    if not isinstance(raw_req_login, bool):
        raise ValueError("require_cluster_login must be a boolean")

    clean_profile = {
        "name": name,
        "type": "app",
        "mode": mode,
        "category": category,
        "tags": clean_tags,
        "hardware_notes": hw_notes,
        "description": desc,
        "arch": arch,
        "arches": arches,
        "opt_in": opt_in,
        "autostart": autostart,
        "min_ram_mb": min_ram,
        "max_ram_mb": max_ram,
        "max_cpus": max_cpus,
        "thermal_pausable": thermal_pausable,
        "move_requires_restore": move_requires_restore,
        "depends_on_health": depends_on_health,
        "anti_affinity": anti_affinity,
        "require_cluster_login": raw_req_login,
        "preferred_tiers": pref_tiers,
        "persistent_dir": pdir,
        "ports": ports,
        "healthcheck": hc,
        "env_defaults": env_defaults,
        "adapters": clean_adapters,
    }
    # A profile whose allow_from no adapter could enforce is refused here, not ignored at deploy time.
    check_allow_from_supported(clean_profile)
    return clean_profile


def analyze_profile_security(raw: Any) -> dict[str, Any]:
    """Perform a 2-step security review of a candidate profile before custom import/deployment."""
    try:
        clean = validate_profile(raw)
    except (ValueError, TypeError) as exc:
        return {
            "valid": False,
            "errors": [str(exc)],
            "warnings": [],
            "risk_level": "blocked",
            "summary": {},
        }

    warnings: list[str] = []
    if clean["type"] == "stack":
        warnings.append(
            f"Stack deploys {len(clean['services'])} services sequentially: {', '.join(s['app'] for s in clean['services'])}."
        )
        stack_env_notes: list[str] = []
        for step in clean["services"]:
            if step.get("env"):
                keys = ", ".join(sorted(step["env"].keys())[:12])
                stack_env_notes.append(f"[{step['app']} env] {keys}")
        if stack_env_notes:
            warnings.append("Stack overrides service environment variables — review keys below.")
        return {
            "valid": True,
            "errors": [],
            "warnings": warnings,
            "risk_level": "medium" if stack_env_notes else "low",
            "summary": {
                "name": clean["name"],
                "type": "stack",
                "services": [s["app"] for s in clean["services"]],
                "commands": stack_env_notes,
            },
            "normalized": clean,
        }

    adapters = clean["adapters"]
    commands_review: list[str] = []
    if "tier3_docker" in adapters:
        dk = adapters["tier3_docker"]
        if dk.get("network_mode") == "host":
            warnings.append("Docker adapter requests network_mode='host' (shares the host phone's network namespace).")
        if dk.get("run_as_worker_user"):
            warnings.append("Docker adapter runs the container as the worker's own user (not the image's user or root).")
        if dk.get("cap_add"):
            caps_txt = ", ".join(str(c) for c in dk["cap_add"])
            warnings.append(f"Docker adapter requests extra Linux capabilities (cap_add: {caps_txt}).")
        warnings.append(f"Docker adapter pulls external image '{dk['image']}' — verify you trust its publisher.")
        if dk.get("entrypoint"):
            warnings.append(f"Docker adapter replaces the image entrypoint with '{dk['entrypoint']}' — inspect command below.")
            commands_review.append(f"[tier3_docker entrypoint] {dk['entrypoint']}")
        if dk.get("command"):
            cmd_txt = " ".join(str(a) for a in dk["command"])
            preview = cmd_txt[:600] + (f" ... (+{len(cmd_txt) - 600} chars)" if len(cmd_txt) > 600 else "")
            commands_review.append(f"[tier3_docker command] {preview}")
            warnings.append("Docker adapter runs a custom container command — inspect command below.")
    for ad_name in ("tier2_debian", "tier1_termux"):
        if ad_name in adapters:
            ad = adapters[ad_name]
            if ad.get("apt") or ad.get("pkg") or ad.get("pip"):
                pkgs = (ad.get("apt") or []) + (ad.get("pkg") or []) + (ad.get("pip") or [])
                warnings.append(f"{ad_name} installs packages on the phone: {', '.join(pkgs[:12])}.")
            if ad.get("install_cmd"):
                ic = ad["install_cmd"]
                preview = ic[:600] + (f" ... (+{len(ic) - 600} chars)" if len(ic) > 600 else "")
                commands_review.append(f"[{ad_name} install_cmd] {preview}")
                warnings.append(f"{ad_name} executes a custom install_cmd during first deployment — inspect command below.")
            if ad.get("start_cmd"):
                sc = ad["start_cmd"]
                preview = sc[:600] + (f" ... (+{len(sc) - 600} chars)" if len(sc) > 600 else "")
                commands_review.append(f"[{ad_name} start_cmd] {preview}")

    if clean["ports"]:
        port_list = ", ".join(
            f"{p['proto'].upper()}:{p['expose'] or p['internal']}"
            + (f" (only from {format_allow_from(p['allow_from'])})" if p.get("allow_from") else "")
            for p in clean["ports"]
        )
        warnings.append(f"Exposes network port(s): {port_list}.")
        if ports_need_guard(clean["ports"]):
            warnings.append("allow_from limits these ports to the listed hosts; such an app deploys only on Tier 3 (Docker) phones.")
    if clean["min_ram_mb"] >= 2048 and not clean["thermal_pausable"]:
        warnings.append(f"Heavy workload ({clean['min_ram_mb']} MB RAM) has thermal_pausable=false (will not auto-pause on overheat).")
    if clean.get("opt_in"):
        warnings.append("Marked opt_in=true (continuous CPU load — keep thermal auto-pause enabled!).")

    risk = "medium" if (commands_review or any("network_mode='host'" in w for w in warnings)) else "low"
    return {
        "valid": True,
        "errors": [],
        "warnings": warnings,
        "risk_level": risk,
        "summary": {
            "name": clean["name"],
            "type": "app",
            "adapters": sorted(adapters.keys()),
            "min_ram_mb": clean["min_ram_mb"],
            "max_ram_mb": clean["max_ram_mb"],
            "max_cpus": clean["max_cpus"],
            "thermal_pausable": clean["thermal_pausable"],
            "persistent_dir": f"~/phonecluster/docker-data/{clean['persistent_dir']}",
            "ports": clean["ports"],
            "commands": commands_review,
        },
        "normalized": clean,
    }


# ---------------------------------------------------------------------------
# App Catalog (built-in `apps/` + custom `apps/custom/`)
# ---------------------------------------------------------------------------

def _copy_profile(value: Any) -> Any:
    """Copy a validated profile (plain JSON types only) so callers may mutate what they get back."""
    if type(value) is dict:
        return {k: (_copy_profile(v) if type(v) in _CONTAINERS else v) for k, v in value.items()}
    if type(value) is list:
        return [(_copy_profile(v) if type(v) in _CONTAINERS else v) for v in value]
    return value


_CONTAINERS = (dict, list)


# Parsed + validated profiles keyed by file path. Validation dominates catalog loading (~70 % of
# the cost for 250+ profiles), and the dashboard, scheduler and log views read the catalog often,
# so each file is parsed again only when its stat signature (inode, size, mtime) changes.
_PROFILE_CACHE_LOCK = threading.Lock()
_PROFILE_CACHE: dict[str, tuple[tuple[int, int, int, int], dict[str, Any] | None, str]] = {}


def _stat_signature(st: os.stat_result) -> tuple[int, int, int, int]:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _parse_profile(data: bytes) -> dict[str, Any]:
    """Validate the contents of a profile file."""
    try:
        raw = json.loads(data.decode("utf-8"))
    except RecursionError:
        raise ValueError("Profile has too many lists and maps inside each other") from None
    # Encoding a parsed file again makes it at most 6 times longer (a DEL byte becomes "\u007f"), so
    # only a large file needs `validate_profile`'s exact size check.
    if isinstance(raw, dict) and len(data) * 6 <= MAX_PROFILE_BYTES:
        return _validate_profile_fields(raw)
    return validate_profile(raw)


def _load_profile_file(path: Path | str, sig: tuple[int, int, int, int] | None) -> dict[str, Any]:
    """Return the validated profile at `path` (shared cached object: copy before handing it out).

    Raises OSError/ValueError like the uncached read. Failures are cached too, so a broken custom
    profile is reported once per change instead of on every catalog listing.
    """
    key = str(path)
    if sig is not None:
        with _PROFILE_CACHE_LOCK:
            hit = _PROFILE_CACHE.get(key)
        if hit is not None and hit[0] == sig:
            if hit[1] is None:
                raise ValueError(hit[2])
            return hit[1]
    try:
        with open(path, "rb", buffering=0) as fh:
            clean = _parse_profile(fh.read())
    except ValueError as exc:
        if sig is not None:
            with _PROFILE_CACHE_LOCK:
                _PROFILE_CACHE[key] = (sig, None, str(exc))
        raise
    if sig is not None:
        with _PROFILE_CACHE_LOCK:
            _PROFILE_CACHE[key] = (sig, clean, "")
    return clean


class AppCatalog:
    """Loads built-in starter apps and manages custom user-imported profiles."""

    def __init__(
        self,
        *,
        apps_dir: Path | None = None,
        custom_dir: Path | None = None,
    ) -> None:
        self.apps_dir = (apps_dir or default_apps_dir()).resolve()
        self.custom_dir = (custom_dir or (self.apps_dir / "custom")).resolve()

    def list_profiles(
        self,
        *,
        category: str | None = None,
        search: str | None = None,
        read_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Every valid profile, sorted by name. With `read_only` the values inside are shared with the
        cache instead of copied: only for callers that never change what they get back."""
        profiles: dict[str, tuple[dict[str, Any], str]] = {}
        for folder, source in ((self.apps_dir, "builtin"), (self.custom_dir, "custom")):
            if not folder.is_dir():
                continue
            try:
                with os.scandir(folder) as it:
                    entries = sorted((e for e in it if e.name.endswith(".json")), key=lambda e: e.name)
            except OSError as exc:
                LOG.warning("Cannot list app profiles in %s: %s", folder, exc)
                continue
            for entry in entries:
                try:
                    sig = _stat_signature(entry.stat())
                except OSError:
                    sig = None
                with _PROFILE_CACHE_LOCK:
                    hit = _PROFILE_CACHE.get(entry.path)
                if sig is not None and hit is not None and hit[0] == sig:
                    if hit[1] is not None:  # a broken profile is reported once per file change, not on every listing
                        profiles[hit[1]["name"]] = (hit[1], source)
                    continue
                try:
                    clean = _load_profile_file(entry.path, sig)
                    profiles[clean["name"]] = (clean, source)
                except (OSError, ValueError) as exc:
                    LOG.warning("Skipping invalid app profile %s: %s", entry.path, exc)
        items = [{**clean, "source": source} for _name, (clean, source) in sorted(profiles.items())]
        cat_f = str(category or "").strip().lower()
        if cat_f and cat_f != "all":
            if cat_f == "custom":
                items = [p for p in items if p.get("source") == "custom"]
            else:
                cat_f = normalize_category(cat_f) or cat_f  # an old name still finds its profiles
                items = [p for p in items if p.get("category") == cat_f]
        q = str(search or "").strip().lower()
        if q:
            filtered: list[dict[str, Any]] = []
            for p in items:
                hay = " ".join(
                    [
                        str(p.get("name") or ""),
                        str(p.get("description") or ""),
                        str(p.get("category") or ""),
                        str(p.get("mode") or ""),
                        str(p.get("hardware_notes") or ""),
                        " ".join(str(t) for t in (p.get("tags") or [])),
                    ]
                ).lower()
                if q in hay:
                    filtered.append(p)
            items = filtered
        return items if read_only else [_copy_profile(p) for p in items]

    def listing_token(self) -> tuple[Any, ...]:
        """Cheap change token for `list_profiles()` (names + stat signatures, no parsing)."""
        parts: list[Any] = []
        for folder in (self.apps_dir, self.custom_dir):
            parts.append(str(folder))
            try:
                with os.scandir(folder) as it:
                    rows = []
                    for e in it:
                        if e.name.endswith(".json"):
                            try:
                                rows.append((e.name, _stat_signature(e.stat())))
                            except OSError:
                                rows.append((e.name, None))
                parts.extend(sorted(rows))
            except OSError:
                parts.append(None)
        return tuple(parts)

    def get_profile(self, name: str) -> dict[str, Any]:
        clean_name = validate_app_name(name)
        for folder, source in ((self.custom_dir, "custom"), (self.apps_dir, "builtin")):
            cand = folder / f"{clean_name}.json"
            try:
                st = cand.stat()
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                clean = _copy_profile(_load_profile_file(cand, _stat_signature(st)))
                clean["source"] = source
                return clean
        raise KeyError(f"App or stack profile '{clean_name}' not found in catalog")

    def import_profile(
        self,
        raw: Any,
        *,
        overwrite: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Validate, run security analysis, and (unless `dry_run=True`) save into `apps/custom/`."""
        review = analyze_profile_security(raw)
        if not review["valid"]:
            return {**review, "saved": False}
        clean = review["normalized"]
        name = clean["name"]
        target = self.custom_dir / f"{name}.json"
        shadows_builtin = (self.apps_dir / f"{name}.json").is_file()
        warnings = list(review["warnings"])
        if shadows_builtin:
            warnings.append(
                f"Profile name '{name}' shadows built-in catalog app '{name}' (pass overwrite=true to explicitly override)."
            )
        borrowed = self._borrowed(clean)
        warnings.extend(borrowed)
        if not dry_run:
            if (target.exists() or shadows_builtin) and not overwrite:
                reason = (
                    f"Built-in profile '{name}' would be shadowed (pass overwrite=true to explicitly override)"
                    if shadows_builtin and not target.exists()
                    else f"Custom profile '{name}' already exists (pass overwrite=true to replace)"
                )
                return {
                    **review,
                    "warnings": warnings,
                    "valid": False,
                    "saved": False,
                    "errors": [reason],
                }
            from .scaffold import _atomic_write_profile

            _atomic_write_profile(self.custom_dir, target, json.dumps(clean, indent=2) + "\n")
        return {
            "valid": True,
            "saved": not dry_run,
            "dry_run": dry_run,
            "name": name,
            "path": f"apps/custom/{name}.json",
            "risk_level": "medium" if (shadows_builtin or borrowed) and review["risk_level"] == "low" else review["risk_level"],
            "warnings": warnings,
            "summary": review["summary"],
            "profile": {**clean, "source": "custom"},
        }

    def _borrowed(self, clean: dict[str, Any]) -> list[str]:
        """What a profile would get that belongs to other apps, for the review before it is imported."""
        from .scaffold import collect_secret_labels
        from .secrets_store import is_secret_ref

        text = json.dumps(clean)
        found: list[str] = []
        folder = str(clean.get("persistent_dir") or clean["name"]).split("/")[0]
        if folder != clean["name"] and any((d / f"{folder}.json").is_file() for d in (self.apps_dir, self.custom_dir)):
            found.append(f"Uses the data folder of another app, '{folder}': it can read and change everything in it.")
        labels = set(re.findall(r"\{\{secret:([a-z0-9][a-z0-9._-]*)", text))
        if labels:
            labels &= collect_secret_labels(self.apps_dir, app=clean["name"])[1]
        if labels:
            found.append(f"Gets the generated logins of other apps: {', '.join(sorted(labels))}.")
        envs = [clean.get("env_defaults"), *(a.get("env") for a in (clean.get("adapters") or {}).values()),
                *(s.get("env") for s in clean.get("services") or [])]
        stored = sorted({str(v) for env in envs for v in (env or {}).values() if is_secret_ref(v)})
        if stored:
            found.append(f"Gets logins from your secret store: {', '.join(stored)}.")
        return found

    def delete_custom_profile(self, name: str) -> bool:
        clean_name = validate_app_name(name)
        target = (self.custom_dir / f"{clean_name}.json").resolve()
        try:
            target.relative_to(self.custom_dir)
        except ValueError:
            return False
        if not target.is_file():
            return False
        target.unlink()
        return True


# ---------------------------------------------------------------------------
# allow_from: per-port source allowlists
# ---------------------------------------------------------------------------

class DataElsewhere(ValueError):
    """The app keeps data, and that data is on another phone than the one it should be deployed to."""

    code = "data_elsewhere"


ALLOW_FROM_FEATURE = "port_allow_from"  # advertised by workers in GET /health `service_features`
MAX_RELAY_SOURCES = 16


def _keep_allow_from(ports: Any, saved: Any) -> list[dict[str, Any]]:
    """`ports` with the allowlists of the saved ones: an app stays restricted when a template redeploys it."""
    limits = {(p.get("proto"), p.get("internal")): p.get("allow_from") for p in saved or [] if isinstance(p, dict)}
    return [{**p, "allow_from": limits[key]} if limits.get(key := (p.get("proto"), p.get("internal"))) else p for p in ports or []]


def apply_allow_from_override(profile: dict[str, Any], allow_from: Any) -> dict[str, Any]:
    """Return an app `profile` whose every published port uses `allow_from` (replacing profile values).

    `None` / `[]` leaves the profile unchanged. Refuses an allowlist for an app without ports,
    because there would be nothing to restrict.
    """
    clean = validate_allow_from(allow_from)
    if not clean:
        return profile
    ports = profile.get("ports") or []
    if not ports:
        raise ValueError(f"allow_from was given, but '{profile['name']}' publishes no ports to restrict")
    return {**profile, "ports": validate_ports_spec([{**p, "allow_from": clean} for p in ports])}


def check_allow_from_supported(profile: dict[str, Any], *, target_tier: int | None = None) -> None:
    """Raise a clear ValueError when no placement of `profile` could enforce its allow_from."""
    if not ports_need_guard(profile.get("ports")):
        return
    name = profile.get("name", "?")
    adapters = profile.get("adapters") or {}
    if target_tier in (1, 2):
        raise ValueError(
            f"'{name}': allow_from is enforced only on Tier 3 (Docker). Tier {target_tier} runs the app as a "
            "plain process that opens its own ports, which PhoneCluster cannot firewall. Drop --tier "
            f"{target_tier} or leave allow_from out"
        )
    if "tier3_docker" not in adapters:
        raise ValueError(
            f"'{name}' cannot use allow_from: it has no tier3_docker adapter, and Tier 1 and Tier 2 run the "
            "app as a plain process that opens its own ports, which PhoneCluster cannot firewall"
        )
    reason = allow_from_unsupported_reason("tier3_docker", adapters["tier3_docker"])
    if reason:
        raise ValueError(f"'{name}': {reason}")


def unconfirmed_guards(profile: dict[str, Any], service: Any) -> list[str]:
    """Guarded ports of `profile` that the worker's deploy reply does not confirm as enforced."""
    confirmed: dict[tuple[str, int], set[str]] = {}
    if isinstance(service, dict):
        for g in service.get("port_guards") or []:
            if isinstance(g, dict) and g.get("listening"):
                try:
                    key = (str(g.get("proto")), int(g.get("port")))
                except (TypeError, ValueError):
                    continue
                confirmed[key] = {str(e) for e in g.get("allow_from") or []}
    missing: list[str] = []
    for p in profile.get("ports") or []:
        if not p.get("allow_from"):
            continue
        key = (p["proto"], int(p.get("expose") or p["internal"]))
        if confirmed.get(key) != set(p["allow_from"]):
            missing.append(f"{key[0]}:{key[1]}")
    return missing


# ---------------------------------------------------------------------------
# RAM / Thermal / Tier-Aware Smart Placement Engine
# ---------------------------------------------------------------------------

def tier2_podman_ready(health: dict[str, Any]) -> bool:
    """True when a Tier 2 phone reports Podman in its Debian chroot with a passed test container."""
    status = health.get("tier2_podman") if isinstance(health, dict) else None
    return isinstance(status, dict) and status.get("ready") is True


def select_spread_node(
    profile: dict[str, Any], snapshots: list[Any], config: Any, used: list[str], **kwargs: Any
) -> tuple[Any, str, str]:
    """`select_node_for_app` for a `spread` template: the devices that hold the fewest of its apps come first.

    `used` names the device of each app placed so far. With fewer devices than apps, they share.
    """
    excluded = set(kwargs.pop("exclude_nodes", None) or ())
    counts = {s.node.id: used.count(s.node.id) for s in snapshots}
    for level in sorted(set(counts.values())):
        fuller = {node_id for node_id, count in counts.items() if count > level}
        try:
            return select_node_for_app(profile, snapshots, config, exclude_nodes=(excluded | fuller) or None, **kwargs)
        except ValueError:
            if not fuller:
                raise
    return select_node_for_app(profile, snapshots, config, exclude_nodes=excluded or None, **kwargs)


def plan_spread(
    steps: list[dict[str, Any]], get_profile: Callable[[str], dict[str, Any]], snapshots: list[Any], config: Any, used: list[str],
    **kwargs: Any,
) -> dict[str, str]:
    """Device for each app of a `spread` template, the hungriest app first: it gets the strongest phone.

    In start order a small database would take that phone, because databases start first. Apps that fit nowhere,
    are pinned or have rules of their own are left out; they are placed when their turn comes."""
    from dataclasses import replace

    todo = [(apply_limits(get_profile(s["app"]), s.get("limits")), s) for s in steps
            if not s.get("node") and get_profile(s["app"])["type"] == "app"]
    todo.sort(key=lambda t: -int(t[0].get("min_ram_mb") or 0))
    snapshots, used, planned = list(snapshots), list(used), {}
    for profile, step in todo:
        if profile.get("anti_affinity"):
            continue
        try:
            snap, _adapter, _reason = select_spread_node(
                profile, snapshots, config, used, strongest=True, **{**kwargs, "target_tier": step.get("tier") or kwargs.get("target_tier")})
        except ValueError:
            continue
        planned[step["app"]] = snap.node.id
        used.append(snap.node.id)
        free = int(snap.health.get("mem_available_mb") or 0)
        if free:
            health = {**snap.health, "mem_available_mb": max(1, free - int(profile.get("min_ram_mb") or 0))}
            snapshots[snapshots.index(snap)] = replace(snap, health=health)
    return planned


_REJECTION_HELP = (  # part of a rejection -> what a person can do about it
    ("offline", "Switch the phone on and check its Wi-Fi; `pc status` shows whether it answers"),
    ("overheated", "Let the phone cool down: off the charger, out of its case, out of the sun"),
    ("insufficient RAM", "Stop an app you do not need there (`pc apps ps`, `pc apps stop <app>`), or add a phone with more memory"),
    (" incompatible with ", "This app has no version for that processor, so it needs another phone"),
    ("Docker runtime not detected", "Docker is missing or not running on that phone: `pc doctor` shows what to do"),
    ("no matching adapter", "This app needs another kind of phone: `pc apps info {name}` shows which"),
    ("cordoned", "To use a cordoned phone again: `pc node uncordon <phone>`"),
)


def _what_helps(rejections: list[str], name: str) -> str:
    """At most two next steps for the reasons why no phone can take an app."""
    if not rejections:
        return ". Is the phone's name right, and is its worker running? See `pc status`"
    found = [text.replace("{name}", name) for part, text in _REJECTION_HELP if any(part in r for r in rejections)]
    return "".join(f". {t}" for t in found[:2])


def select_node_for_app(
    profile: dict[str, Any],
    snapshots: list[Any],
    config: Any,
    *,
    target_node: str | None = None,
    target_tier: int | None = None,
    exclude_nodes: set[str] | None = None,
    strongest: bool = False,
) -> tuple[Any, str, str]:
    """Select the optimal `(NodeSnapshot, adapter_name, placement_reason)` for deploying `profile`.

    Considers:
    - Quarantine, cordon & thermal gate status
    - Matching tier adapter (`tier3_docker`, `tier2_debian`, `tier1_termux`)
    - Available RAM after subtracting already-reserved managed services (`mem_available_mb - ram_reserved_mb >= min_ram_mb`)
    - `preferred_tiers` priority, thermal headroom, free RAM headroom, and low CPU load
    - `strongest`: free RAM counts before temperature, as long as the phone is not close to its heat limit
    - Ports with `allow_from`: only `tier3_docker` on workers that advertise the `port_allow_from` feature
    """
    from .routing import resolve_node_tier_and_pool

    adapters = profile.get("adapters") or {}
    pref_tiers = list(profile.get("preferred_tiers") or [3, 2, 1])
    min_ram = int(profile.get("min_ram_mb") or 0)
    needs_guard = ports_need_guard(profile.get("ports"))
    quarantined = set(config.gateway.quarantined_nodes)
    excluded = set(exclude_nodes or set())

    scored: list[tuple[tuple[int, int, float, float, float], Any, str, str]] = []
    rejections: list[str] = []

    for snap in snapshots:
        node: NodeConfig = snap.node
        if target_node and node.id != target_node:
            continue
        if node.id in excluded:
            rejections.append(f"{node.id}: excluded")
            continue
        if not snap.online:
            rejections.append(f"{node.id}: offline")
            continue
        if node.id in quarantined:
            rejections.append(f"{node.id}: quarantined")
            continue
        if getattr(node, "cordoned", False):
            rejections.append(f"{node.id}: cordoned ({getattr(node, 'cordon_reason', '') or 'maintenance'})")
            continue
        h = snap.health if isinstance(snap.health, dict) else {}
        if h.get("overheated"):
            rejections.append(f"{node.id}: overheated ({h.get('temp_c')}C)")
            continue
        from .platform_detect import extract_node_arch, is_node_arch_compatible

        prof_arches = profile.get("arches")
        if prof_arches:
            node_arch = extract_node_arch(h)
            if not is_node_arch_compatible(prof_arches, node_arch):
                rejections.append(f"{node.id}: arch {node_arch} incompatible with {prof_arches}")
                continue

        eff_tier, _pool = resolve_node_tier_and_pool(node, h)
        if target_tier is not None and eff_tier != target_tier:
            rejections.append(f"{node.id}: tier {eff_tier} != requested tier {target_tier}")
            continue

        # Determine compatible adapter for this node
        adapter = _TIER_TO_ADAPTER.get(eff_tier, "")
        tools = h.get("tools") if isinstance(h.get("tools"), dict) else {}
        # postmarketOS, Mobian, a board: Linux without the Debian folder that a rooted Android phone has.
        # Its programs start directly, as on Termux. (Termux itself may not be allowed to see that folder.)
        no_debian = h.get("chroot_installed") is False and h.get("os_env") not in (None, "", "termux")
        if adapter == "tier2_debian" and no_debian and "tier1_termux" in adapters:
            adapter = "tier1_termux"
        podman_fallback = False
        if adapter not in adapters:
            # Allow Tier 3 nodes with Debian/Linux host to fall back to tier2_debian if declared
            if eff_tier == 3 and "tier2_debian" in adapters and not tools.get("docker"):
                adapter = "tier2_debian"
            elif eff_tier == 2 and "tier3_docker" in adapters and tier2_podman_ready(h):
                # A container-only app on a rooted Tier 2 phone with Podman: ranked after every Tier 3 phone
                adapter = "tier3_docker"
                podman_fallback = True
            else:
                hint = ""
                if eff_tier == 2 and "tier3_docker" in adapters and isinstance(h.get("tier2_podman"), dict):
                    hint = f"; Podman: {h['tier2_podman'].get('reason') or 'not ready'}"
                rejections.append(f"{node.id}: tier {eff_tier} has no matching adapter (available: {', '.join(adapters)}){hint}")
                continue

        if adapter == "tier3_docker" and not podman_fallback and tools and tools.get("docker") is False:
            if "tier2_debian" in adapters:
                adapter = "tier2_debian"
            else:
                rejections.append(f"{node.id}: Docker runtime not detected")
                continue

        if needs_guard:
            if adapter != "tier3_docker":
                rejections.append(f"{node.id}: {adapter} cannot enforce allow_from (only tier3_docker can)")
                continue
            feats = h.get("service_features")
            if not isinstance(feats, list) or ALLOW_FROM_FEATURE not in feats:
                rejections.append(
                    f"{node.id}: its PhoneCluster version cannot enforce allow_from (update PhoneCluster on that phone)"
                )
                continue

        mem_avail = int(h.get("mem_available_mb") or 0)
        ram_reserved = int(h.get("ram_reserved_mb") or 0)
        eff_free_ram = max(0, mem_avail - ram_reserved)
        if min_ram > 0 and mem_avail > 0 and eff_free_ram < min_ram:
            rejections.append(f"{node.id}: insufficient RAM ({eff_free_ram} MB free < {min_ram} MB required)")
            continue

        tier_rank = pref_tiers.index(eff_tier) if eff_tier in pref_tiers else len(pref_tiers)
        th_pol = node.effective_thermal_policy(config.safety)
        has_temp = isinstance(h.get("temp_c"), (int, float))
        temp_c = float(h["temp_c"]) if has_temp else 32.0  # no sensor: rank it like a cool phone
        thermal_headroom = th_pol["block_temp_c"] - temp_c
        ram_headroom = float(eff_free_ram - min_ram)
        cpu_load = float(h.get("cpu_pct") or 0.0)
        svc_cnt = int(h.get("managed_services_count") or 0)

        # Lower tuple is better: real runtimes before the Tier 2 Podman fallback, then the preferred tier,
        # then thermal+RAM headroom, then lowest load
        warmth = -round(thermal_headroom, 1)
        if strongest:
            score_key = (1 if podman_fallback else 0, tier_rank, 1.0 if thermal_headroom < 8.0 else 0.0, -ram_headroom, warmth)
        else:
            score_key = (1 if podman_fallback else 0, tier_rank, warmth, -ram_headroom, cpu_load + svc_cnt * 10.0)
        engine_txt = f"{adapter} via Podman, no Tier 3 phone fits" if podman_fallback else adapter
        reason = (
            f"Tier {eff_tier} ({engine_txt}), {eff_free_ram} MB free RAM, "
            + (f"{temp_c:.1f}C (headroom {thermal_headroom:+.1f}C)" if has_temp else "no temperature sensor")
        )
        scored.append((score_key, snap, adapter, reason))

    if not scored:
        detail = "; ".join(rejections[:8]) if rejections else "no online nodes"
        raise ValueError(f"No eligible node found for '{profile['name']}': {detail}{_what_helps(rejections, profile['name'])}")

    scored.sort(key=lambda item: item[0])
    _, best_snap, best_adapter, best_reason = scored[0]
    return best_snap, best_adapter, best_reason


class _SharedCall:
    __slots__ = ("done", "result", "error", "waiters")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.result: Any = None
        self.error: BaseException | None = None
        self.waiters = 0


class SharedReads:
    """Let concurrent callers share one in-flight read per key.

    Nothing is kept once the read finishes: a later caller always reads again, and a failure is
    passed to everyone who was waiting (never turned into an empty result). `invalidate()` makes
    callers that arrive afterwards start a new read instead of joining an older one.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._calls: dict[tuple[Any, ...], _SharedCall] = {}
        self._generation = 0

    def invalidate(self) -> None:
        with self._lock:
            self._generation += 1
            self._calls.clear()

    def waiting(self) -> int:
        """How many callers are waiting for someone else's read (for tests and diagnostics)."""
        with self._lock:
            return sum(c.waiters for c in self._calls.values())

    def run(self, key: tuple[Any, ...], read: Any, *, wait_sec: float) -> Any:
        with self._lock:
            full = (self._generation, *key)
            call = self._calls.get(full)
            leader = call is None
            if call is None:
                call = self._calls[full] = _SharedCall()
            else:
                call.waiters += 1
        if leader:
            try:
                call.result = read()
            except BaseException as exc:
                call.error = exc
                raise
            finally:
                with self._lock:
                    if self._calls.get(full) is call:
                        del self._calls[full]
                call.done.set()
            return call.result
        try:
            if not call.done.wait(max(0.0, float(wait_sec))):
                raise OSError("Timed out waiting for a shared read")
        finally:
            with self._lock:
                call.waiters -= 1
        if call.error is not None:
            raise OSError(str(call.error) or "Shared read failed") from None
        return call.result


# ---------------------------------------------------------------------------
# Master App Lifecycle Orchestrator
# ---------------------------------------------------------------------------

class AppManager:
    """Orchestrates app/stack deployments, actions, logs, and ingress across the cluster."""

    def __init__(
        self,
        controller: Any,
        *,
        catalog: AppCatalog | None = None,
        repo_root: Path | None = None,
    ) -> None:
        self.controller = controller
        self.catalog = catalog or AppCatalog()
        self.repo_root = (repo_root if repo_root is not None else Path(__file__).resolve().parent.parent).resolve()
        # Concurrent views of one phone share a single in-flight /services read.
        self.inventory_reads = SharedReads()

    def invalidate_inventory(self) -> None:
        """Called on deploy, action, move and config reload so new viewers never join an older read."""
        self.inventory_reads.invalidate()

    @staticmethod
    def _apps_state_path(config_path: Path | str | None = None) -> Path:
        from .config import DEFAULT_CONFIG_PATH

        cfg_p = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
        return cfg_p.parent / "apps_state.json"

    def load_apps_state(self, *, config_path: Path | str | None = None, strict: bool = False) -> dict[str, dict[str, Any]]:
        """Load Master-side non-secret deployed apps state from `config/apps_state.json`."""
        p = self._apps_state_path(config_path)
        try:
            if p.is_symlink():
                raise ValueError(f"Refusing symlink at {p}")
            raw = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(f"Invalid deployment state in {p}")
            if "schema_version" in raw and raw["schema_version"] != 1:
                raise ValueError(f"Unsupported deployment state version in {p}")
            wrapped = raw.get("apps")
            has_legacy_wrapper = isinstance(wrapped, dict) and all(isinstance(v, dict) for v in wrapped.values())
            apps = wrapped if "schema_version" in raw or has_legacy_wrapper else raw
            if not isinstance(apps, dict) or any(not isinstance(v, dict) for v in apps.values()):
                raise ValueError(f"Invalid deployment records in {p}")
            return apps
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            if strict:
                raise
            return {}

    def _save_apps_state(self, apps_map: dict[str, dict[str, Any]], *, config_path: Path | str | None = None) -> None:
        from .state_vault import _atomic_write_bytes

        p = self._apps_state_path(config_path)
        payload = {"schema_version": 1, "apps": apps_map}
        _atomic_write_bytes(p, (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)

    @contextmanager
    def _edit_apps_state(self, config_path: Path | str | None) -> Iterator[dict[str, dict[str, Any]]]:
        p = self._apps_state_path(config_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with exclusive_file_lock(p.with_name(f".{p.name}.lock")):
            apps = self.load_apps_state(config_path=config_path, strict=True)
            yield apps
            self._save_apps_state(apps, config_path=config_path)

    @contextmanager
    def _app_operation(self, name: str, config_path: Path | str | None) -> Iterator[None]:
        """Serialize competing CLI and dashboard changes for one app, including remote operations."""
        self.invalidate_inventory()
        try:
            if config_path is None:
                yield
                return
            directory = self._apps_state_path(config_path).parent
            directory.mkdir(parents=True, exist_ok=True)
            with exclusive_file_lock(directory / f".move-{name}.lock"):
                yield
        finally:
            self.invalidate_inventory()

    def _record_app_state(
        self,
        app_name: str,
        *,
        node_id: str,
        adapter: str,
        tier: int | None,
        env_overrides: dict[str, str] | None,
        expose: bool,
        ports: list[dict[str, Any]] | None = None,
        secret_refs: dict[str, str] | None = None,
        deployment_id: str | None = None,
        limits: dict[str, Any] | None = None,
        image: str | None = None,
        private_env: list[str] | None = None,
        previous_copy: dict[str, Any] | None = None,
        new_installation: bool = False,
        config_path: Path | str | None = None,
    ) -> None:
        from .stack_sync import sanitize_env_for_export
        with self._edit_apps_state(config_path) as cur:
            if cur.get(app_name, {}).get("pending_move"):
                raise ValueError(f"Finish or cancel the prepared move of '{app_name}' first")
            entry: dict[str, Any] = {
                "app": app_name, "node_id": node_id, "adapter": adapter, "tier": tier,
                # Installation survives a move. A revision distinguishes even identical
                # settings written twice in a second. Neither ID is a worker instance ID.
                # An empty copy is another installation: its backups must not push out those of the real data.
                "installation_id": (not new_installation and cur.get(app_name, {}).get("installation_id")) or uuid.uuid4().hex,
                "revision": uuid.uuid4().hex,
                "env": {**sanitize_env_for_export(env_overrides), **_generated_refs(env_overrides)},
                "expose": bool(expose),
                "ports": list(ports or []), "updated_at": int(time.time()),
            }
            if isinstance(deployment_id, str) and deployment_id:
                entry["deployment_id"] = deployment_id
            if secret_refs:
                entry["secret_refs"] = dict(secret_refs)
            if limits:
                entry["limits"] = dict(limits)  # kept for a move or a failover
            if image is not None:
                entry["image"] = image  # tells a template that shares this app whether it is up to date
            # Names only. An upgrade asks the phone to keep these values, because they are nowhere else.
            entry["private_env"] = sorted({*private_env_names(env_overrides), *(private_env or [])})
            if previous_copy:
                entry["previous_copy"] = previous_copy
            cur[app_name] = entry

    def _ensure_installation_id(self, name: str, config_path: Path, record: dict[str, Any]) -> str:
        """Upgrade a legacy record on its first new backup, under the app operation lock."""
        if record.get("installation_id"):
            return record["installation_id"]
        with self._edit_apps_state(config_path) as records:
            if records.get(name) != record:
                raise ValueError(f"Placement of '{name}' changed. Retry the backup")
            installation_id = uuid.uuid4().hex
            records[name]["installation_id"] = installation_id
        return installation_id

    def _remove_app_state(self, app_name: str, *, node_id: str, config_path: Path | str | None = None) -> None:
        with self._edit_apps_state(config_path) as cur:
            rec = cur.get(app_name)
            if rec is None:
                return
            if not rec.get("node_id") or rec["node_id"] == node_id:
                del cur[app_name]
            elif (rec.get("pending_move") or {}).get("to_node") == node_id:
                rec.pop("pending_move")
            elif (rec.get("previous_copy") or {}).get("node_id") == node_id:
                rec.pop("previous_copy")

    def _worker_request(
        self,
        node: NodeConfig,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout_sec: float = 15.0,
        max_attempts: int = 2,
        max_response_bytes: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Send an authenticated Master -> Worker request via `controller.transport.control_endpoint`.

        `max_response_bytes` raises the 1 MiB reply cap for calls that return archives (`/backup/*`).
        """
        import http.client

        from .auth import read_json_object_bounded, safe_json_dumps
        from .workertls import worker_request

        opener = globals().get("_DIRECT_OPENER") or __getattr__("_DIRECT_OPENER")
        resp_cap = _MAX_WORKER_SVC_RESP_BYTES if max_response_bytes is None else max(1024, int(max_response_bytes))
        body = safe_json_dumps(payload).encode("utf-8") if payload is not None else b""
        tried: set[tuple[str, int]] = set()
        last_err = ""
        attempts = max(1, min(2, int(max_attempts)))
        deadline = time.monotonic() + max(0.25, float(timeout_sec))
        for _attempt in range(attempts):
            remaining = deadline - time.monotonic()
            if remaining <= 0.05 and tried:
                break
            per_try_timeout = max(0.25, min(float(timeout_sec), remaining))
            ctl_host, ctl_port, ctl_plane = self.controller.transport.control_endpoint(node)
            if (ctl_host, ctl_port) in tried:
                break
            tried.add((ctl_host, ctl_port))
            headers = self.controller._headers_for(node, method, path.split("?", 1)[0], body)
            req = worker_request(
                node,
                ctl_host,
                ctl_port,
                path,
                data=(body if method == "POST" else None),
                headers=headers,
                method=method,
            )
            try:
                with opener.open(req, timeout=per_try_timeout) as resp:
                    data = read_json_object_bounded(resp, resp_cap, deadline_sec=per_try_timeout)
                    self.controller.transport.record_probe(node.id, ctl_plane, True)
                    return int(resp.status), data
            except urllib.error.HTTPError as exc:
                return int(exc.code), {"error": _read_http_error(exc)}
            except (urllib.error.URLError, http.client.HTTPException, socket.timeout, OSError, ValueError) as exc:
                last_err = str(exc)
                self.controller.transport.record_probe(node.id, ctl_plane, False, error=last_err)
                next_h, next_p, _ = self.controller.transport.control_endpoint(node)
                if (next_h, next_p) in tried:
                    break
        return 503, {"error": last_err or "worker unreachable", "no_reply": True}

    def list_deployed(
        self,
        *,
        node_ids: list[str] | None = None,
        timeout_sec: float | None = None,
        require_complete: bool = False,
    ) -> list[dict[str, Any]]:
        """List services best-effort. A phone view needs errors distinct from an empty list."""
        with self.controller.config_lock:
            cfg_obj = self.controller.config
            all_nodes = list(cfg_obj.nodes)
            cfg_timeout = float(getattr(cfg_obj, "health_timeout_sec", 2.5) or 2.5)
        if node_ids is not None:
            wanted = {str(n).strip() for n in node_ids if str(n).strip()}
            nodes = [n for n in all_nodes if n.id in wanted]
            if require_complete and wanted.difference(n.id for n in nodes):
                raise KeyError("Unknown node")
        else:
            nodes = all_nodes
        if not nodes:
            return []

        eff_timeout = float(timeout_sec) if timeout_sec is not None else min(2.0, max(0.5, cfg_timeout))

        # A phone that missed its last health poll gets a short connect check first (MasterController only).
        quick_check = getattr(type(self.controller), "quick_unreachable", None)

        def _fetch(node: NodeConfig) -> list[Any]:
            why = quick_check(self.controller, node) if quick_check is not None else ""
            if isinstance(why, str) and why:
                raise OSError("Service inventory unavailable")
            code, data = self._worker_request(node, "GET", "/services", timeout_sec=eff_timeout)
            services = data.get("services") if code == 200 and isinstance(data, dict) else None
            if not isinstance(services, list):
                raise OSError("Service inventory unavailable")
            return services

        def _query(node: NodeConfig) -> list[dict[str, Any]]:
            # Viewers of the same phone share one in-flight read (each was authorized on its own).
            # The wait allows for one USB-to-Wi-Fi retry inside the worker request.
            key = (id(cfg_obj), node.id, node.host, getattr(node, "port", None), eff_timeout)
            try:
                services = self.inventory_reads.run(key, lambda: _fetch(node), wait_sec=2 * eff_timeout + 1.0)
            except OSError:
                if require_complete:
                    raise
                return []
            if require_complete and any(not isinstance(s, dict) or not s.get("name") for s in services):
                raise OSError("Invalid service inventory")
            if not services:
                return []
            host = self.controller.transport.data_host(node)
            return [{**s, "node_id": node.id, "node_host": host} for s in services if isinstance(s, dict)]

        out: list[dict[str, Any]] = []
        if len(nodes) == 1:
            out = _query(nodes[0])
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(nodes))) as pool:
                for chunk in pool.map(_query, nodes):
                    out.extend(chunk)
        out.sort(key=lambda r: (str(r.get("name", "")), str(r.get("node_id", ""))))
        return out

    @staticmethod
    def _worker_port_for_adapter(profile: dict[str, Any], adapter: str, port_spec: dict[str, Any]) -> int:
        """Return the TCP/UDP port reachable on the worker host for the selected adapter."""
        if adapter == "tier3_docker":
            ad_cfg = (profile.get("adapters") or {}).get("tier3_docker") or {}
            if str(ad_cfg.get("network_mode") or "bridge").strip().lower() == "bridge":
                return int(port_spec.get("expose") or port_spec["internal"])
        return int(port_spec["internal"])

    def _load_install_script(self, rel_path: str) -> tuple[str, str] | None:
        clean_rel = validate_relative_subpath(rel_path, field_name="install_script")
        if not clean_rel.startswith("scripts/"):
            raise ValueError("install_script must reside under scripts/")
        repo_root = Path(__file__).resolve().parent.parent
        cand = (repo_root / clean_rel).resolve()
        scripts_root = (repo_root / "scripts").resolve()
        try:
            cand.relative_to(scripts_root)
        except ValueError as exc:
            raise ValueError("install_script escapes scripts/ directory") from exc
        if cand.is_file():
            return cand.name, cand.read_text(encoding="utf-8")
        # Fallback for installed wheel (`share/phonecluster/scripts/...`)
        import importlib.metadata

        try:
            target_tail = ("share", "phonecluster", *Path(clean_rel).parts)
            for entry in importlib.metadata.files("phonecluster") or ():
                if len(entry.parts) >= len(target_tail) and entry.parts[-len(target_tail) :] == target_tail:
                    loc = Path(entry.locate()).resolve()
                    if loc.is_file():
                        return loc.name, loc.read_text(encoding="utf-8")
        except importlib.metadata.PackageNotFoundError:
            pass
        return None

    def _build_services_env(self, extra_services: dict[str, str] | None = None) -> dict[str, str]:
        """Build `PHONECLUSTER_SERVICES` plus companion host/URL env hints for cross-app discovery."""
        mapping: dict[str, str] = {}
        with self.controller.config_lock:
            for route in self.controller.config.ingress_routes:
                app_name = str(route.app_name or "").strip()
                if not app_name or app_name in mapping:
                    continue
                try:
                    n = self.controller.config.get_node(route.target_node)
                    host = self.controller.transport.data_host(n)
                except KeyError:
                    continue
                if host:
                    mapping[app_name] = f"http://{format_host_port(host, int(route.target_port))}"
        if extra_services:
            mapping.update(extra_services)
        if not mapping:
            return {}
        out: dict[str, str] = {}
        encoded = json.dumps(mapping, separators=(",", ":"), sort_keys=True)
        if len(encoded) <= 3800:
            out["PHONECLUSTER_SERVICES"] = encoded
        # Expose convenience MQTT / LLM endpoints discovered from deployed cluster services
        if "mosquitto" in mapping:
            try:
                mp = urllib.parse.urlsplit(mapping["mosquitto"])
                if mp.hostname:
                    out["PHONECLUSTER_MQTT_HOST"] = mp.hostname
                    if mp.port:
                        out["PHONECLUSTER_MQTT_PORT"] = str(mp.port)
            except ValueError:
                pass
        if "llama-server" in mapping:
            out["PHONECLUSTER_LLAMA_API_URL"] = mapping["llama-server"]
        return out

    def service_address(
        self, app_name: str, internal_port: int | None = None, *,
        config_path: Path | str | None = None, recent: dict[str, str] | None = None,
    ) -> tuple[str, int]:
        """`(host, port)` at which another app reaches `app_name`, for `{{service:...}}` placeholders.

        The Master's own port comes first: it stays the same when the app moves to another phone. An app
        without one is reached on its phone.
        """
        profile = self.catalog.get_profile(app_name)
        if profile["type"] != "app":
            raise ValueError(f"'{app_name}' is a template; point at one of its apps")
        record = self.load_apps_state(config_path=config_path, strict=False).get(app_name) or {}
        recorded = record.get("ports") if isinstance(record.get("ports"), list) else None
        ports = recorded or profile.get("ports") or []
        spec = next((p for p in ports if internal_port is None or int(p["internal"]) == internal_port), None)
        if spec is None:
            raise ValueError(f"'{app_name}' has no port {internal_port}" if internal_port else f"'{app_name}' has no port")
        with self.controller.config_lock:
            routes = [r for r in self.controller.config.ingress_routes if r.app_name == app_name and not r.tls]
        listen = int(spec.get("expose") or 0)
        route = next((r for r in routes if r.listen_port == listen and r.proto == spec["proto"]), None)
        master = self._master_address()
        if route is not None and master:
            return master, listen
        node_id = str(record.get("node_id") or (route.target_node if route else ""))
        if not node_id:
            if recent and app_name in recent:  # deployed a moment ago in the same template, without a saved record
                parts = urllib.parse.urlsplit(recent[app_name])
                if parts.hostname and parts.port:
                    return parts.hostname, parts.port
            raise ValueError(f"This needs '{app_name}', which is not deployed yet. Run: pc apps deploy {app_name}")
        with self.controller.config_lock:
            node = self.controller.config.get_node(node_id)
            host = self.controller.transport.data_host(node)
        if is_loopback_or_unspecified_host(host):
            host = master
        if not host:
            raise ValueError(f"Could not find an address of {node_id} that '{app_name}' can be reached at")
        return host, self._worker_port_for_adapter(profile, str(record.get("adapter") or "tier3_docker"), spec)

    def _master_address(self) -> str:
        """The Master's address on the home network, or "" when only a loopback address is known."""
        from .discovery import detect_local_ip

        try:
            host = self.controller._resolve_master_lan_host_unlocked()
        except Exception as exc:  # detection is best effort
            LOG.debug("Master LAN address detection failed: %s", exc)
            host = ""
        if not host or is_loopback_or_unspecified_host(host):
            host = normalize_host(detect_local_ip())
        return "" if not host or is_loopback_or_unspecified_host(host) else host

    def _one_node_for_stack(
        self, steps: list[dict[str, Any]], *, target_tier: int | None = None, exclude_nodes: set[str] | None = None,
        snapshots: list[Any] | None = None, prefer: set[str] | None = None,
    ) -> str:
        """Pick one device with room for every app of a `same_node` template, before any of them is started.

        `prefer`: devices that already run one of its apps.
        """
        members = [apply_limits(self.catalog.get_profile(s["app"]), s.get("limits")) for s in steps]
        if any(m["type"] != "app" for m in members):
            raise ValueError("A same_node template cannot contain another template")
        names = {m["name"] for m in members}
        if snapshots is None:
            snapshots = self.controller.poll_health()
        why: list[str] = []
        fits: list[tuple[bool, int, str]] = []
        for snap in snapshots:
            health = snap.health if isinstance(snap.health, dict) else {}
            try:
                with self.controller.config_lock:
                    for step, member in zip(steps, members):
                        select_node_for_app(
                            {**member, "min_ram_mb": 0}, [snap], self.controller.config,
                            target_tier=step.get("tier") or target_tier, exclude_nodes=exclude_nodes,
                        )
            except ValueError as exc:
                why.append(f"{snap.node.id}: {exc}")
                continue
            # What select_node_for_app will see as each app is added. Copies already running here are replaced.
            running = health.get("managed_services") if isinstance(health.get("managed_services"), list) else []
            again = sum(int(s.get("ram_mb_reserved") or 0) for s in running if isinstance(s, dict) and s.get("name") in names)
            available = int(health.get("mem_available_mb") or 0)
            free = available - int(health.get("ram_reserved_mb") or 0) + again
            need = most = 0
            for member in members:
                most = max(most, need + int(member.get("min_ram_mb") or 0))
                need += int(member.get("max_ram_mb") or 0)
            if available > 0 and free < most:
                why.append(f"{snap.node.id}: {free} MB of memory left, {most} MB needed")
                continue
            fits.append((snap.node.id in (prefer or ()), free, snap.node.id))
        if not fits:
            raise ValueError("This template keeps all its apps on one device, and none has room. " + "; ".join(why)[:600])
        return max(fits)[2]

    def _routes_of(self, app_name: str) -> list[dict[str, Any]]:
        """The Master ports an app has now, in the form `deploy` reports them."""
        with self.controller.config_lock:
            return [{"listen_port": r.listen_port, "target_node": r.target_node, "target_port": r.target_port,
                     "proto": r.proto, "app_name": r.app_name, "allow_from": list(r.allow_from or [])}
                    for r in self.controller.config.ingress_routes if r.app_name == app_name and not r.tls]

    def _running_members(
        self, steps: list[dict[str, Any]], snapshots: list[Any], *, config_path: Path | str | None,
    ) -> dict[str, dict[str, Any]]:
        """Apps of a template that are deployed already: `{app: {"node_id", "record", "untouched"}}`.

        Each app exists once in the cluster, so templates share it. It stays on its phone, where its data is;
        placing it anew could start an empty copy elsewhere. `untouched` means the template changes nothing
        about it, so it does not even have to restart.
        """
        from .stack_sync import sanitize_env_for_export

        if config_path is None:
            return {}
        records = self.load_apps_state(config_path=config_path, strict=False)
        by_node = {s.node.id: s for s in snapshots}
        out: dict[str, dict[str, Any]] = {}
        for step in steps:
            record = records.get(step["app"]) or {}
            snap = by_node.get(str(record.get("node_id") or ""))
            if snap is None or step.get("node"):  # new, its phone was removed from the cluster, or pinned
                continue
            if not snap.online:
                raise ValueError(
                    f"'{step['app']}' belongs to {snap.node.id}, which is not reachable now. Nothing was started. Switch "
                    f"{snap.node.id} on. " + self._other_phone_hint(self.catalog.get_profile(step["app"]), snap.node.id, "<phone>", offline=True)
                )
            health = snap.health if isinstance(snap.health, dict) else {}
            services = health.get("managed_services") if isinstance(health.get("managed_services"), list) else []
            running = any(isinstance(s, dict) and s.get("name") == step["app"] and s.get("status") == "running" for s in services)
            wanted, saved = step.get("env") or {}, record.get("env") or {}
            known = {**sanitize_env_for_export(wanted), **_generated_refs(wanted)}
            adapters = self.catalog.get_profile(step["app"]).get("adapters") or {}
            image = str((adapters.get(str(record.get("adapter") or "")) or {}).get("image") or "")
            out[step["app"]] = {
                "node_id": snap.node.id, "record": record,
                "untouched": (
                    running and set(known) == set(wanted) and all(saved.get(k) == v for k, v in known.items())
                    and (record.get("image") == image or self.catalog.get_profile(step["app"])["move_requires_restore"])
                    and step.get("ports") is None
                ),
            }
        return out

    def _plan_spread(self, steps: list[dict[str, Any]], snapshots: list[Any], used: list[str], target_tier: int | None,
                     exclude_nodes: set[str] | None, config_path: Path | str | None) -> dict[str, str]:
        """See `plan_spread`. Apps that a rule keeps away from a phone are left for their own turn."""
        from .scheduling_rules import anti_affinity_excluded_nodes

        state = self.load_apps_state(config_path=config_path, strict=False) if config_path is not None else {}
        free = [s for s in steps if not (state and anti_affinity_excluded_nodes(s["app"], [], state)[0])]
        with self.controller.config_lock:
            return plan_spread(free, self.catalog.get_profile, snapshots, self.controller.config, used,
                               target_tier=target_tier, exclude_nodes=exclude_nodes)

    def _fit(self, step: dict[str, Any], node_id: str | None, off: list[Any]) -> tuple[NodeConfig, str] | None:
        """`(phone, adapter)` while `node_id` can still take the app: minutes may pass between the plan and its turn."""
        if not node_id or any(s.node.id == node_id for s in off):
            return None
        try:
            with self.controller.config_lock:
                config = self.controller.config
            snap, adapter, _why = select_node_for_app(
                apply_limits(self.catalog.get_profile(step["app"]), step.get("limits")),
                self.controller.poll_health(node_ids=[node_id]), config, target_node=node_id)
        except (KeyError, ValueError):
            return None
        return snap.node, adapter

    def _still_fits(self, step: dict[str, Any], node_id: str | None, off: list[Any]) -> str | None:
        return node_id if self._fit(step, node_id, off) is not None else None

    def _download_ahead(self, steps: list[dict[str, Any]], planned: dict[str, str], off: list[Any],
                        asked: dict[str, tuple[NodeConfig, str] | None]) -> None:
        """Let the phones planned for the next apps of a `spread` template download while this one starts.

        Only a few at a time, because all of them share the home's internet connection. Best effort: without it an app
        downloads its image when its turn comes. `asked` remembers what was asked: `{app: (phone, image)}`.
        """
        for step in steps:
            app = step["app"]
            if app in asked or app not in planned:
                continue
            asked[app] = None
            fit = self._fit(step, planned[app], off)
            if fit is None or fit[1] != "tier3_docker":
                continue
            image = str(self.catalog.get_profile(app)["adapters"]["tier3_docker"]["image"])
            code, _resp = self._worker_request(fit[0], "POST", "/services/prefetch", payload={"images": [image]},
                                               timeout_sec=5.0, max_attempts=1)
            if code == 200:
                asked[app] = (fit[0], image)

    def _await_download(self, node: NodeConfig, image: str) -> None:
        """Wait for a download that shares the connection with others. The deploy that follows has less patience."""
        deadline = time.monotonic() + SHARED_DOWNLOAD_WAIT_SEC
        while time.monotonic() < deadline:
            code, resp = self._worker_request(node, "POST", "/services/prefetch", payload={"images": [image], "wait_sec": 20},
                                              timeout_sec=60.0, max_attempts=1)
            states = resp.get("images") if code == 200 else None  # an older worker does not say
            state = states.get(image) if isinstance(states, dict) else None
            if not isinstance(state, dict) or state.get("state") != "downloading":
                return  # it is here, or the deploy tries again and says what is wrong

    def _prefetch_stack_images(
        self, steps: list[dict[str, Any]], *, target_node: str | None, target_tier: int | None,
        exclude_nodes: set[str] | None, snapshots: list[Any] | None = None,
    ) -> None:
        """Let a phone download the later images of a template while the first apps start.

        Only for apps with one possible phone: a guess could fill another phone with images it never uses.
        Best effort. Without it (an older worker, say) each app downloads its image when its turn comes.
        """
        try:
            snapshots = [s for s in (self.controller.poll_health() if snapshots is None else snapshots) if s.online]
            wanted: dict[str, list[str]] = {}
            nodes: dict[str, NodeConfig] = {}
            for idx, step in enumerate(steps):
                member = self.catalog.get_profile(step["app"])
                if member["type"] != "app":
                    continue
                places: list[tuple[NodeConfig, str]] = []
                for snap in snapshots:
                    try:
                        with self.controller.config_lock:
                            _, adapter, _ = select_node_for_app(
                                {**member, "min_ram_mb": 0}, [snap], self.controller.config,
                                target_node=step.get("node") or target_node,
                                target_tier=step.get("tier") or target_tier, exclude_nodes=exclude_nodes,
                            )
                    except ValueError:
                        continue
                    places.append((snap.node, adapter))
                if idx and len(places) == 1 and places[0][1] == "tier3_docker":  # the first one starts right away
                    node = places[0][0]
                    nodes[node.id] = node
                    wanted.setdefault(node.id, []).append(str(member["adapters"]["tier3_docker"]["image"]))
            for node_id, images in wanted.items():
                self._worker_request(nodes[node_id], "POST", "/services/prefetch",
                                     payload={"images": list(dict.fromkeys(images))[:32]}, timeout_sec=5.0, max_attempts=1)
        except Exception as exc:  # noqa: BLE001 - only a head start; the deploys below report real problems
            LOG.debug("No early image download: %s", exc)

    def _poll_reachable(self, off: list[Any]) -> list[Any]:
        """A health poll that takes the phones in `off` as still off, instead of waiting for each of them again."""
        if not off:
            return self.controller.poll_health()
        skip = {s.node.id for s in off}
        with self.controller.config_lock:
            nodes = [n for n in self.controller.config.nodes if n.id not in skip]
        if not nodes:
            return list(off)
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(nodes))) as pool:
            return [*pool.map(self.controller.check_node_health, nodes), *off]

    def _ingress_relay_sources(self, node: NodeConfig) -> tuple[list[str], list[str]]:
        """Addresses the Master's ingress relay may connect to `node` from, as allow_from entries.

        A guarded worker port admits these only when a Master ingress route (which enforces the same
        allowlist itself) relays to it. Returns `(sources, unresolved_host_names)`.
        """
        import socket as _socket

        from .gateway import _rndis_master_host_for_node
        from .ingress import resolve_registered_target

        raw: list[str] = []
        try:
            lan_host = self.controller._resolve_master_lan_host_unlocked()
        except Exception as exc:  # detection is best effort; the configured addresses still apply
            LOG.debug("Master LAN address detection failed: %s", exc)
            lan_host = ""
        if lan_host:
            raw.append(lan_host)
        with self.controller.config_lock:
            cfg = self.controller.config
            for n in cfg.nodes:
                if n.role == "master":
                    raw.extend(n.all_hosts())
            rndis_gw = _rndis_master_host_for_node(node)
            if rndis_gw:
                raw.append(rndis_gw)
            raw.extend(cfg.network.allowed_master_ips)
        try:
            _n, target_host = resolve_registered_target(self.controller, node.id)
            loopback_target = is_loopback_or_unspecified_host(target_host)
        except (KeyError, ValueError):
            loopback_target = False

        sources: list[str] = []
        unresolved: list[str] = []
        for entry in raw:
            host = normalize_host(entry)
            if not host or is_loopback_or_unspecified_host(host):
                continue  # Loopback relays are added below only when the relay really is local.
            try:
                found = validate_allow_from([host])
            except ValueError:
                try:
                    infos = _socket.getaddrinfo(host, None, type=_socket.SOCK_STREAM)
                    found = validate_allow_from(sorted({normalize_host(str(i[4][0]).split("%", 1)[0]) for i in infos}))
                except (OSError, UnicodeError, ValueError):
                    if host not in unresolved:
                        unresolved.append(host)
                    continue
            sources = merge_allow_from(sources, [a for a in found if not is_loopback_or_unspecified_host(a)])
        if loopback_target:
            sources = merge_allow_from(sources, ["127.0.0.1", "::1"])
        return sources[:MAX_RELAY_SOURCES], unresolved

    def _secure_guarded_routes(
        self,
        app_name: str,
        node_id: str,
        guarded_targets: dict[tuple[str, int], list[str]],
        ingress_manager: Any,
        save_config_fn: Any | None,
    ) -> list[str]:
        """Remove this app's stale routes that would relay past a guarded port; warn about foreign ones.

        A guarded worker port admits the Master, so any Master route to it must carry an allowlist
        no wider than the port's own. `guarded_targets` maps (proto, worker port) -> allow_from.
        """
        warnings: list[str] = []
        with self.controller.config_lock:
            routes = list(self.controller.config.ingress_routes)
        for rt in routes:
            if rt.target_node != node_id:
                continue
            allowed = guarded_targets.get((rt.proto, int(rt.target_port)))
            if allowed is None or (rt.allow_from and set(rt.allow_from) <= set(allowed)):
                continue
            label = f"{rt.proto.upper()}:{rt.listen_port} -> {node_id}:{rt.target_port}"
            if rt.app_name == app_name:
                try:
                    ingress_manager.unexpose(rt.listen_port, proto=rt.proto, save_fn=save_config_fn)
                    warnings.append(f"Removed ingress route {label}: it would relay hosts outside allow_from.")
                except Exception as exc:
                    warnings.append(f"Could not remove ingress route {label} that bypasses allow_from: {exc}")
            else:
                warnings.append(
                    f"Ingress route {label} (app '{rt.app_name or '-'}') admits {format_allow_from(rt.allow_from)} "
                    "and relays them past this port's allow_from; give it the same --allow-from or remove it."
                )
        return warnings

    def deploy(
        self,
        profile_name: str,
        *,
        target_node: str | None = None,
        target_tier: int | None = None,
        env_overrides: dict[str, str] | None = None,
        ports_override: list[dict[str, Any]] | None = None,
        allow_from: list[str] | None = None,
        limits: dict[str, Any] | None = None,
        placement: dict[str, str] | None = None,
        exclude_nodes: set[str] | None = None,
        expose: bool | None = None,
        start_empty: bool = False,
        keep_settings: bool = True,
        ingress_manager: Any | None = None,
        save_config_fn: Any | None = None,
        start_ingress_listener: bool = True,
        create_only: bool = False,
        _move_id: str | None = None,
        _relay_ingress: bool | None = None,
        config_path: Path | str | None = None,
        _stack_services: dict[str, str] | None = None,
        _visited_stacks: frozenset[str] | None = None,
        _failover_check: Callable[[list[Any], str, str, str], str] | None = None,
        _room_checked: bool = False,
        _off: list[Any] | None = None,
        _spread_used: list[str] | None = None,
        _upgrade: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Deploy an `"app"` or ordered `"stack"` profile with smart placement and optional Ingress exposure.

        `allow_from` (IPs / CIDRs) replaces the source allowlist of every published port (for a stack:
        of every service that publishes one). Placements that cannot enforce it are refused.
        `placement` puts apps of a stack on exactly these phones (`{app: node_id}`), this time only.

        An app that is deployed again keeps the settings it was given before, unless they are given anew or
        `keep_settings` is off. `expose=None` means: as before, and yes for a new app. An app whose data is on
        another phone is refused (`DataElsewhere`) unless `start_empty` says that it may start without that data.
        """
        profile = self.catalog.get_profile(profile_name)
        if _failover_check is not None and (profile["type"] != "app" or profile["name"] != profile_name):
            raise ValueError("Failover requires a single matching app profile")
        if ports_override is not None and profile["type"] == "app":
            profile = {**profile, "ports": validate_ports_spec(ports_override)}
        clean_allow = validate_allow_from(allow_from)
        clean_env_ov = validate_env_map(env_overrides)
        clean_limits = validate_limits(limits)
        if clean_limits and profile["type"] == "app":
            profile = apply_limits(profile, clean_limits)
        if _upgrade is not None:  # another image than the catalog's: an upgrade, or an app that moves with its data
            if profile["type"] != "app" or not target_node:
                raise ValueError("Only an app that runs on a known phone can be upgraded")
            docker = {**profile["adapters"]["tier3_docker"], "image": _upgrade["image"]}
            profile = {**profile, "adapters": {**profile["adapters"], "tier3_docker": docker}}

        if profile["type"] == "stack":
            visited = _visited_stacks or frozenset()
            if profile["name"] in visited:
                raise ValueError(f"Circular stack dependency detected involving '{profile['name']}'")
            if len(visited) >= 4:
                raise ValueError(f"Stack nesting depth exceeded while deploying '{profile['name']}'")
            next_visited = visited | {profile["name"]}
            from .scheduling_rules import topological_deploy_order, wait_for_dependencies_healthy

            ordered_services = topological_deploy_order(profile["services"], catalog=self.catalog)
            if placement:
                ordered_services = [{**s, "node": s.get("node") or placement.get(s["app"])} for s in ordered_services]
            # Check every service's allowlist before deploying any, so an unenforceable one cannot
            # leave the stack half deployed.
            step_allow: dict[int, list[str]] = {}
            for idx, step in enumerate(ordered_services):
                step_prof = self.catalog.get_profile(step["app"])
                if step_prof["type"] == "stack":
                    if clean_allow:
                        step_allow[idx] = clean_allow  # The nested stack applies and checks it itself.
                    continue
                eff_prof = step_prof if step.get("ports") is None else {**step_prof, "ports": validate_ports_spec(step["ports"])}
                if clean_allow and eff_prof.get("ports"):
                    eff_prof = apply_allow_from_override(eff_prof, clean_allow)
                    step_allow[idx] = clean_allow
                check_allow_from_supported(eff_prof, target_tier=step.get("tier") or target_tier)
            if clean_allow and not step_allow:
                raise ValueError(f"allow_from was given, but no service in stack '{profile['name']}' publishes a port")
            if not create_only and config_path is not None and not start_empty:  # before the first app starts
                records = self.load_apps_state(config_path=config_path, strict=True)
                for step in ordered_services:
                    member = self.catalog.get_profile(step["app"])
                    if member["type"] == "app":
                        self._refuse_data_elsewhere(member, records.get(step["app"]) or {}, step.get("node") or target_node)
            one_node = bool(profile.get("same_node")) and not target_node
            snapshots = self._poll_reachable(_off or [])
            # Every app below polls again, because the free memory changes. A phone that is off now would make
            # each of those polls wait for its timeout.
            off = [s for s in snapshots if not s.online and s.unreachable]
            shared = {} if target_node or create_only else self._running_members(ordered_services, snapshots, config_path=config_path)
            new_steps = [s for s in ordered_services if s["app"] not in shared]
            spread_used = [m["node_id"] for m in shared.values()] if profile.get("spread") else None
            planned = (self._plan_spread(new_steps, snapshots, spread_used, target_tier, exclude_nodes, config_path)
                       if spread_used is not None and not target_node else {})
            if one_node and new_steps:
                target_node = self._one_node_for_stack(new_steps, target_tier=target_tier, exclude_nodes=exclude_nodes,
                                                       snapshots=snapshots, prefer={m["node_id"] for m in shared.values()})
            if not create_only:
                self._prefetch_stack_images(new_steps, target_node=target_node, target_tier=target_tier,
                                            exclude_nodes=exclude_nodes, snapshots=snapshots)
            step_results: list[dict[str, Any]] = []
            stack_services: dict[str, str] = dict(_stack_services or {})
            deployed_endpoints: dict[str, tuple[str, int]] = {}
            tcp_endpoints: set[str] = set()
            asked: dict[str, tuple[NodeConfig, str] | None] = {}
            all_ok = True
            for idx, step in enumerate(ordered_services):
                if planned and not create_only:
                    self._download_ahead(ordered_services[idx:idx + 1 + DOWNLOADS_AHEAD], planned, off, asked)
                step_prof_pre = self.catalog.get_profile(step["app"])
                deps = list(step.get("depends_on_health") or step_prof_pre.get("depends_on_health") or [])
                wait_deps = [d for d in deps if d in deployed_endpoints]

                def answers(dep_name: str) -> bool:
                    return bool(self.controller.probe_tcp_endpoint(*deployed_endpoints[dep_name], timeout_sec=1.5).get("reachable"))

                if not create_only and step["app"] not in shared:
                    # An app that gets another one's address usually connects at once, so let that one get ready first.
                    # Most of them also cope without it: go on after a minute instead of giving up.
                    linked = sorted(service_refs(step.get("env") or {}) & tcp_endpoints - set(deps))
                    if linked:
                        wait_for_dependencies_healthy(linked, probe_fn=answers, timeout_sec=60.0, poll_interval=0.5)
                if wait_deps:
                    wait_res = wait_for_dependencies_healthy(
                        wait_deps,
                        probe_fn=answers,
                        timeout_sec=120.0,  # an old phone needs a while to set up a new database
                        poll_interval=0.5,
                    )
                    if not wait_res.get("ok"):
                        step_results.append({
                            "ok": False,
                            "type": "app",
                            "name": step["app"],
                            "error": f"Dependency healthcheck timed out: {', '.join(wait_res.get('unhealthy') or wait_deps)}",
                        })
                        all_ok = False
                        break
                merged_env = {**step.get("env", {}), **clean_env_ov}
                member = shared.get(step["app"])
                limits_now, ports_now = step.get("limits"), step.get("ports")
                if member is not None:
                    merged_env = {**(member["record"].get("env") or {}), **merged_env}
                    limits_now = member["record"].get("limits")
                    ports_now = _keep_allow_from(ports_now or self.catalog.get_profile(step["app"]).get("ports"),
                                                 member["record"].get("ports"))
                if member is not None and member["untouched"] and not clean_env_ov and idx not in step_allow:
                    res = {"ok": True, "type": "app", "name": step["app"], "node_id": member["node_id"],
                           "adapter": str(member["record"].get("adapter") or ""), "shared": True,
                           "ingress_routes": self._routes_of(step["app"]),
                           "placement_reason": "already running there; this template shares it"}
                else:
                    pinned = member["node_id"] if member is not None else step.get("node") or target_node
                    download = asked.get(step["app"])
                    if download is not None:
                        self._await_download(*download)
                    res = self.deploy(
                        step["app"],
                        target_node=pinned or self._still_fits(step, planned.get(step["app"]), off),
                        target_tier=None if member is not None else step.get("tier") or target_tier,
                        env_overrides=merged_env,
                        ports_override=ports_now or None,
                        allow_from=step_allow.get(idx),
                        limits=limits_now,
                        exclude_nodes=exclude_nodes,
                        expose=False if member is not None and member["record"].get("expose") is False else expose,
                        start_empty=start_empty,
                        keep_settings=keep_settings,
                        ingress_manager=ingress_manager,
                        save_config_fn=save_config_fn,
                        start_ingress_listener=start_ingress_listener,
                        create_only=create_only,
                        config_path=config_path,
                        _stack_services=stack_services,
                        _visited_stacks=next_visited,
                        _room_checked=one_node or member is not None,
                        _off=off,
                        _spread_used=spread_used,
                    )
                step_results.append(res)
                if spread_used is not None and member is None and res.get("node_id"):
                    spread_used.append(str(res["node_id"]))
                if not res.get("ok"):
                    all_ok = False
                    break
                # Record newly deployed service endpoint (using actual worker-facing port) for subsequent stack steps
                try:
                    step_prof = self.catalog.get_profile(step["app"])
                    ports = step.get("ports") or step_prof.get("ports") or []
                    if ports and res.get("node_id"):
                        with self.controller.config_lock:
                            dep_node = self.controller.config.get_node(str(res["node_id"]))
                            dep_host = self.controller.transport.data_host(dep_node)
                        if dep_host:
                            w_port = self._worker_port_for_adapter(step_prof, str(res.get("adapter") or ""), ports[0])
                            stack_services[step["app"]] = f"http://{format_host_port(dep_host, w_port)}"
                            deployed_endpoints[step["app"]] = (dep_host, int(w_port))
                            if str(ports[0].get("proto") or "tcp") == "tcp":
                                tcp_endpoints.add(step["app"])
                except Exception:
                    pass
            return {
                "ok": all_ok,
                "type": "stack",
                "name": profile["name"],
                "services": step_results,
            }

        profile = apply_allow_from_override(profile, clean_allow)
        if ports_need_guard(profile.get("ports")):
            check_allow_from_supported(profile, target_tier=target_tier)

        # Failover and upgrades already hold this same non-reentrant lock across all of their steps.
        with (nullcontext() if _failover_check is not None or _upgrade is not None else self._app_operation(profile["name"], config_path)):
            return self._deploy_one(
                profile, clean_env_ov, target_node=target_node, target_tier=target_tier, exclude_nodes=exclude_nodes,
                expose=expose, ingress_manager=ingress_manager, save_config_fn=save_config_fn,
                start_ingress_listener=start_ingress_listener, config_path=config_path, stack_services=_stack_services,
                create_only=create_only, move_id=_move_id, relay_ingress=_relay_ingress,
                failover_check=_failover_check, limits=clean_limits, room_checked=_room_checked, off=_off,
                spread_used=_spread_used, upgrade=_upgrade, start_empty=start_empty, keep_settings=keep_settings,
                own_ports=ports_override is not None, own_allow_from=bool(clean_allow),
            )

    def _deploy_one(
        self, profile: dict[str, Any], clean_env_ov: dict[str, str], *,
        target_node: str | None, target_tier: int | None, exclude_nodes: set[str] | None, expose: bool | None,
        ingress_manager: Any | None, save_config_fn: Any | None, start_ingress_listener: bool,
        config_path: Path | str | None, stack_services: dict[str, str] | None, create_only: bool, move_id: str | None,
        relay_ingress: bool | None = None,
        failover_check: Callable[[list[Any], str, str, str], str] | None = None,
        limits: dict[str, Any] | None = None,
        room_checked: bool = False,
        off: list[Any] | None = None,
        spread_used: list[str] | None = None,
        upgrade: dict[str, Any] | None = None,
        start_empty: bool = False,
        keep_settings: bool = True,
        own_ports: bool = False,
        own_allow_from: bool = False,
    ) -> dict[str, Any]:
        name = profile["name"]
        home = ""  # the phone with the data of an app that is deployed again, and no phone was named
        record: dict[str, Any] = {}
        old_copy: dict[str, Any] | None = None
        fresh = False  # it starts without the data of the installation on record
        notes: list[str] = []
        by_hand = failover_check is None and upgrade is None and not create_only  # the others bring the settings themselves
        if config_path is not None:
            state = self.load_apps_state(config_path=config_path, strict=True)
            record = state.get(name, {})
            if record.get("pending_move"):
                raise ValueError(f"Finish or cancel the prepared move of '{profile['name']}' before redeploying")
            if record.get("previous_copy"):
                left = record["previous_copy"]["node_id"]
                raise ValueError(f"An old copy of '{name}' is still registered on {left}. Remove it first (its data stays there): "
                                 f"pc apps remove {name} --node {left}")
            if not target_node and failover_check is None and not create_only:
                with self.controller.config_lock:
                    home = next((n.id for n in self.controller.config.nodes if n.id == record.get("node_id")), "")
                if home:  # another phone would start an empty copy next to the one that runs
                    target_node, room_checked = home, True
            if by_hand and record.get("node_id") and not home and record["node_id"] != target_node:
                if not start_empty:
                    self._refuse_data_elsewhere(profile, record, target_node)
                fresh = bool(profile["move_requires_restore"])
                old_copy = self._find_old_copy(name, record)
                if fresh and old_copy is None:
                    with self.controller.config_lock:
                        gone = all(n.id != record["node_id"] for n in self.controller.config.nodes)
                    notes.append(f"It starts empty. Its data is on {record['node_id']}"
                                 + (", which is no longer part of this cluster. `pc backup status` shows whether there is a backup." if gone else "."))
        kept_env: dict[str, Any] | None = None  # which values only the phone knows and should keep
        if by_hand and record and keep_settings:
            profile, clean_env_ov, limits, kept_env = self._keep_settings(
                profile, record, clean_env_ov, limits or {}, own_ports=own_ports, own_allow_from=own_allow_from, notes=notes)
            if expose is None:
                expose = record.get("expose") is not False
        expose = expose is not False
        guarded = ports_need_guard(profile.get("ports"))
        if guarded:
            check_allow_from_supported(profile, target_tier=target_tier)
        eff_exclude = set(exclude_nodes or set())
        apps_state_snapshot = self.load_apps_state(config_path=config_path, strict=False) if config_path is not None else {}
        if not target_node and (profile.get("anti_affinity") or apps_state_snapshot):
            from .scheduling_rules import anti_affinity_excluded_nodes

            aa_excl, _ = anti_affinity_excluded_nodes(
                profile["name"],
                profile.get("anti_affinity") or [],
                apps_state_snapshot,
            )
            eff_exclude.update(aa_excl)

        def place(found: list[Any]) -> tuple[Any, str, str]:
            with self.controller.config_lock:
                return select_spread_node(
                    # A one-device template was checked as a whole. Its first apps now count twice: as used
                    # memory and as reserved memory. An app that is replaced where it runs gives its memory back.
                    {**profile, "min_ram_mb": 0} if room_checked else profile,
                    found,
                    self.controller.config,
                    spread_used or [],
                    target_node=target_node,
                    target_tier=target_tier,
                    exclude_nodes=eff_exclude or None,
                )

        if target_node and failover_check is None:  # the other phones have no say in this
            snapshots, off = self.controller.poll_health(node_ids=[target_node]), None
        else:
            snapshots = self._poll_reachable(off or [])
        here = str(record.get("node_id") or "")  # the phone that runs it now
        if by_hand and config_path is not None and not record and not target_node:
            # Its record is lost, or the Master stopped before it wrote one. Elsewhere it would be a second copy.
            holders = [s.node.id for s in snapshots if s.online and isinstance(s.health, dict) and any(
                isinstance(svc, dict) and svc.get("name") == name for svc in s.health.get("managed_services") or [])]
            if len(holders) > 1:
                raise ValueError(f"'{name}' is on {' and '.join(holders)}, but this Master has no record of it, so nothing was changed. "
                                 f"Remove the copy you do not need (its data stays there): pc apps remove {name} --node <phone>. "
                                 "Then deploy it again")
            if holders:
                target_node = here = holders[0]
                room_checked = True
                if keep_settings:
                    kept_env = {"keep_env": None, "known_env": sorted(clean_env_ov)}
                notes.append(f"{here} had it already, but this Master had no record of it. It was deployed there again")
        try:
            snap, adapter, reason = place(snapshots)
        except ValueError as exc:
            if home:
                raise ValueError(
                    f"{exc}. '{name}' stays on {home}{', where its data is' if profile['move_requires_restore'] else ''}. "
                    f"Nothing was changed. " + self._other_phone_hint(profile, home, "<phone>", offline=not snapshots or not snapshots[0].online)
                ) from None
            if not off:
                raise
            snapshots = self.controller.poll_health()  # perhaps the phone it needs is back by now
            snap, adapter, reason = place(snapshots)
        node = snap.node
        if upgrade is not None and adapter != "tier3_docker":
            raise ValueError(f"{node.id} would now run '{profile['name']}' as {adapter} instead of a container")
        with self.controller.config_lock:
            # Include Gateway proxy env vars automatically when Network Guard is ON
            from .gateway import build_worker_proxy_env
            proxy_env = build_worker_proxy_env(
                self.controller.config,
                node,
                port_override=self.controller.gateway_port_override,
            )

        services_env = self._build_services_env(stack_services)
        ad_cfg = profile["adapters"].get(adapter) or {}
        if (by_hand and here == node.id and profile["move_requires_restore"]
                and adapter == record.get("adapter", "tier3_docker") == "tier3_docker"):
            # A newer version may not read the old files, and there would be no backup. `pc apps upgrade` sees to both.
            from .app_upgrades import version_label

            running = self._running_image(node, name, record)
            if running and running != ad_cfg.get("image"):
                ad_cfg = {**ad_cfg, "image": running}
                profile = {**profile, "adapters": {**profile["adapters"], adapter: ad_cfg}}
                notes.append(f"It keeps its version ({version_label(running)}). For the one in the catalog: pc apps upgrade {name}")
        adapter_env = ad_cfg.get("env") if isinstance(ad_cfg.get("env"), dict) else {}
        # Strict env precedence: services_env < env_defaults < adapter_cfg.env < user env_overrides < Network Guard proxy_env
        combined_env = {**services_env, **profile.get("env_defaults", {}), **adapter_env, **clean_env_ov}
        # Resolve operator `secret://<name>` references transiently (never persisted in plaintext!)
        from .secrets_store import extract_secret_refs, is_secret_ref, redact_env_map

        transient_secret_env: dict[str, str] = {}
        secret_ref_map = extract_secret_refs(combined_env)
        referenced_secret_names: list[str] = []
        if secret_ref_map:
            sec_store = getattr(self.controller, "secrets_store", None)
            if sec_store is None:
                raise ValueError("Encrypted secrets store is not available to resolve secret:// references")
            resolved_all, referenced_secret_names = sec_store.resolve_env_secrets(combined_env)
            for k, orig_v in list(combined_env.items()):
                if is_secret_ref(orig_v) and k in resolved_all:
                    transient_secret_env[k] = resolved_all[k]
            combined_env = redact_env_map(combined_env)
        # Only what this deploy was told to use: the record keeps the placeholder, so a move fills it in again.
        combined_env = resolve_service_refs(
            combined_env,
            lambda app, port: self.service_address(app, port, config_path=config_path, recent=stack_services),
            self._master_address,
        )
        # Replace `{{secret:<label>}}` placeholders (and legacy public defaults) with per-cluster credentials
        combined_env, generated_secret_keys = resolve_secret_refs(
            profile["name"],
            combined_env,
            lambda: self.ensure_app_secret_key(save_config_fn),
        )
        if proxy_env:
            combined_env = {k: v for k, v in combined_env.items() if k.upper() not in _GATEWAY_RESERVED_ENV_KEYS}
            combined_env.update(proxy_env)

        deploy_payload = {
            **profile,
            "adapter": adapter,
            "env": combined_env,
            "chroot_path": node.chroot_path,
        }
        if upgrade is not None and upgrade.get("request"):
            deploy_payload["upgrade"] = upgrade["request"]
        if kept_env is not None and here == node.id:
            deploy_payload["keep"] = {k: kept_env[k] for k in ("keep_env", "known_env")}
        keep_routes = upgrade is not None and bool(upgrade.get("keep_routes"))
        if transient_secret_env:
            deploy_payload["secret_env"] = transient_secret_env
            deploy_payload["secret_refs"] = list(referenced_secret_names)
        expose_warnings: list[str] = []
        relay_from: list[str] = []
        if guarded:
            # A guarded port admits the Master only when a Master ingress route (which enforces the
            # same allowlist) relays to it. A staged move copy says so explicitly: its routes are
            # switched to it later, at --finish.
            wants_relay = (expose and ingress_manager is not None) if relay_ingress is None else relay_ingress
            if wants_relay and any(
                p.get("allow_from") and p.get("expose") for p in profile.get("ports") or []
            ):
                relay_from, relay_unresolved = self._ingress_relay_sources(node)
                if relay_unresolved:
                    expose_warnings.append(
                        f"Could not resolve Master address(es) {', '.join(relay_unresolved)} for the ingress relay; "
                        "add their IPs to allow_from if relayed connections are refused."
                    )
                if not relay_from:
                    expose_warnings.append(
                        f"Could not determine the Master's address, so {node.id} will refuse the ingress relay; "
                        "connect to the worker directly or add the Master's IP to allow_from."
                    )
            deploy_payload["ingress_relay_from"] = relay_from
        if ad_cfg.get("install_script"):
            loaded_script = self._load_install_script(ad_cfg["install_script"])
            if loaded_script is not None:
                deploy_payload["_install_script_name"] = loaded_script[0]
                deploy_payload["_install_script_content"] = loaded_script[1]

        from .workertls import is_same_host_endpoint

        # An app that used to run on a phone may still be relayed by this Master on the port it now needs here.
        released = 0
        if ingress_manager is not None and not create_only and not keep_routes and is_same_host_endpoint(node.host) and node.adb is None:
            released = ingress_manager.release_app_ports(profile["name"])
        path = "/services/deploy-new" if create_only else "/services/deploy"
        if move_id is not None:
            deploy_payload["move_id"] = move_id
        if failover_check is not None:
            operation = failover_check(snapshots, node.id, adapter, profile.get("persistent_dir") or profile["name"])
            deploy_payload["move_id"] = operation
            path = "/services/deploy-if-absent"
            # A timeout may mean the worker already started the service. Never replay it.
            code, resp = self._worker_request(node, "POST", path, payload=deploy_payload,
                                              timeout_sec=320.0, max_attempts=1)
        elif upgrade is not None:
            # An upgrade finds out what a lost reply meant instead of sending the request again.
            code, resp = self._worker_request(node, "POST", path, payload=deploy_payload, timeout_sec=320.0, max_attempts=1)
        else:
            code, resp = self._worker_request(node, "POST", path, payload=deploy_payload, timeout_sec=320.0)
        if code != 200 or not resp.get("deployed"):
            if released:
                ingress_manager.sync_with_config()
            if resp.get("no_reply"):
                resp["error"] = (f"{node.id} stopped answering during the deploy ({resp['error']}). Check that the phone is on and in "
                                 f"the network (`pc status`), then run the same command again. `pc apps ps` shows what runs now")
            return {
                "ok": False,
                "type": "app",
                "name": profile["name"],
                "node_id": node.id,
                "adapter": adapter,
                "placement_reason": reason,
                "status_code": code,
                "error": (f"Sync the updated worker to {node.id} to enable create-only deployments"
                          if create_only and code == 404 else resp.get("error") or f"HTTP {code}"),
            }

        if failover_check is not None:
            started = resp.get("service")
            if (resp.get("deployed") is not True or resp.get("node_id") != node.id or not isinstance(started, dict)
                    or started.get("deployment_id") != operation or started.get("name") != profile["name"]
                    or started.get("adapter") != adapter or started.get("status") != "running"
                    or started.get("bootstrap_pending") or started.get("inspection_ok") is False):
                return {"ok": False, "name": profile["name"], "node_id": node.id,
                        "error": f"{node.id} did not confirm the expected running deployment"}
        if guarded and not create_only:
            missing = unconfirmed_guards(profile, resp.get("service"))
            if missing:
                if failover_check is not None or (upgrade is not None and upgrade.get("request")):
                    # Failover and upgrades perform an identity-conditional rollback and track uncertainty.
                    return {"ok": False, "record_failed": True, "service": resp["service"], "node_id": node.id,
                            "error": f"{node.id} did not confirm allow_from enforcement for {', '.join(missing)}"}
                # Never leave a port running that should be restricted but is not confirmed to be.
                remove: dict[str, Any] = {"action": "remove"}
                started_id = (resp.get("service") or {}).get("deployment_id")
                if isinstance(started_id, str) and started_id:
                    remove["if_deployment_id"] = started_id
                rm_code, rm_resp = self._worker_request(
                    node, "POST", f"/services/{profile['name']}/action", payload=remove, timeout_sec=60.0
                )
                cleanup = (
                    "The service was removed again."
                    if rm_code == 200
                    else f"Removing it failed ({rm_resp.get('error') or rm_code}); run `pc apps remove {profile['name']} --node {node.id}`."
                )
                return {
                    "ok": False,
                    "type": "app",
                    "name": profile["name"],
                    "node_id": node.id,
                    "adapter": adapter,
                    "placement_reason": reason,
                    "error": (
                        f"{node.id} did not confirm allow_from enforcement for {', '.join(missing)}. {cleanup} "
                        "Update PhoneCluster on that phone."
                    ),
                }

        exposed_routes: list[dict[str, Any]] = []
        eff_tier = 3 if adapter == "tier3_docker" else (2 if adapter == "tier2_debian" else 1)
        result = {
            "ok": True,
            "type": "app",
            "name": profile["name"],
            "node_id": node.id,
            "adapter": adapter,
            "placement_reason": reason,
            "service": resp.get("service"),
            "ingress_routes": exposed_routes,
            "warnings": expose_warnings,
            "notes": notes,
        }
        still_there = [str(k) for k in (resp.get("service") or {}).get("kept_env") or []]
        if kept_env is not None:
            generated_secret_keys = [k for k in generated_secret_keys if k not in still_there]
            kept_names = sorted({*kept_env.get("kept", ()), *still_there})
            if kept_names:
                notes.insert(0, f"Kept from before: {', '.join(kept_names)}")
            lost = sorted(set(kept_env["keep_env"] or []) - set(still_there))
            if lost:
                expose_warnings.append(f"It runs without the values you gave before for {', '.join(lost)}: {node.id} does not have them. "
                                       f"Give them again: pc apps deploy {name} " + " ".join(f"--env {k}=..." for k in lost))
        if guarded:
            svc_rec = resp.get("service") or {}
            result["port_guards"] = list(svc_rec.get("port_guards") or [])
            # Docker setups in which LAN hosts can bypass the guard (old Docker, iptables disabled).
            result["warnings"].extend(str(w) for w in svc_rec.get("guard_warnings") or [])
        image_kept = str((resp.get("service") or {}).get("image_kept") or "")
        if image_kept:  # the phone runs a newer `latest` than the version in the catalog
            result["warnings"].append(image_kept)
        # Only publish the new destination after the Master can find it on disk.
        if config_path is not None:
            try:
                self._record_app_state(
                    profile["name"], node_id=node.id, adapter=adapter, tier=eff_tier,
                    env_overrides=clean_env_ov, expose=expose, ports=profile.get("ports"),
                    secret_refs=secret_ref_map or None, config_path=config_path, limits=limits,
                    deployment_id=(resp.get("service") or {}).get("deployment_id"),
                    image=str(((resp.get("service") or {}).get("image") if image_kept else "") or ad_cfg.get("image") or ""),
                    private_env=[*((upgrade or {}).get("private_env") or []), *still_there],
                    previous_copy=old_copy and {k: old_copy[k] for k in ("node_id", "deployment_id")}, new_installation=fresh,
                )
            except (OSError, ValueError) as exc:
                return {**result, "ok": False, "record_failed": True,
                        "error": f"Service deployed on {node.id}. Saving its master record failed: {exc}"}

        if expose and ingress_manager is not None and not keep_routes:
            for p in profile.get("ports") or []:
                ex_port = p.get("expose")
                if not ex_port:
                    continue
                worker_target_port = self._worker_port_for_adapter(profile, adapter, p)
                route = IngressRouteConfig(
                    listen_port=int(ex_port),
                    target_node=node.id,
                    target_port=worker_target_port,
                    proto=str(p["proto"]),
                    app_name=profile["name"],
                    allow_from=list(p.get("allow_from") or []),
                )
                try:
                    exposed_routes.append(
                        ingress_manager.expose(
                            route,
                            start_listener=start_ingress_listener,
                            save_fn=save_config_fn,
                            replace_for_app=True,
                        )
                    )
                except Exception as exc:
                    expose_warnings.append(f"Could not auto-expose {route.proto.upper()}:{route.listen_port}: {exc}")
        if guarded and relay_from and ingress_manager is not None:
            # The worker now admits the Master on these ports, so no Master route may relay wider.
            guarded_targets = {
                (p["proto"], self._worker_port_for_adapter(profile, adapter, p)): list(p["allow_from"])
                for p in profile.get("ports") or []
                if p.get("allow_from")
            }
            expose_warnings.extend(
                self._secure_guarded_routes(profile["name"], node.id, guarded_targets, ingress_manager, save_config_fn)
            )

        if fresh:
            notes.extend(self._supersede_old_copies(name))
        if old_copy is not None:
            self._retire_old_copy(name, old_copy, result, ingress_manager=ingress_manager, save_config_fn=save_config_fn,
                                  config_path=config_path, keeps_data=fresh)
        if generated_secret_keys:
            result["generated_secrets"] = generated_secret_keys
            result["credentials_hint"] = (
                f"Generated credentials for {', '.join(generated_secret_keys)}. "
                f"Show them with `pc apps credentials {profile['name']}` on the Master "
                "or the Login button in Apps & Stacks."
            )
        return result

    def first_look(self, result: dict[str, Any], *, wait_sec: float = 15.0) -> tuple[list[str], list[str]]:
        """Whether the containers that `deploy` just started stay up and answer: `(good news, warnings)`.

        A container that started says little: it may stop again at once, or never open its port.
        """
        steps = [s for s in result.get("services") or [result] if isinstance(s, dict)]
        waiting = {str(s["name"]): str(s["node_id"]) for s in steps
                   if s.get("ok") and s.get("adapter") == "tier3_docker" and s.get("node_id") and not s.get("shared")}
        good: list[str] = []
        warnings: list[str] = []
        start = time.monotonic()
        while waiting:
            passed = time.monotonic() - start
            for name, node_id in list(waiting.items()):
                with self.controller.config_lock:
                    node = self.controller.config.get_node(node_id)
                code, resp = self._worker_request(node, "POST", f"/services/{name}/action", payload={"action": "check"},
                                                  timeout_sec=10.0, max_attempts=1)
                seen = resp.get("check")
                if code in (400, 404, 405) or (code == 200 and not isinstance(seen, dict)):
                    del waiting[name]  # an older worker cannot tell
                    continue
                if code != 200 or seen.get("paused"):
                    hot = code == 200 and seen["paused"] == "too hot"
                    if hot or passed >= wait_sec:
                        warnings.append(f"'{name}' waits, because {node_id} is too hot. It starts by itself when the phone has cooled down"
                                        if hot else f"'{name}' was started, but {node_id} could not say yet how it is doing. Look with `pc apps ps`")
                        del waiting[name]
                    continue
                port, restarts = seen.get("port") or {}, int(seen.get("restarts") or 0)
                up = seen.get("state") == "running"
                # "created" after a start: Podman gave up starting it again
                if restarts >= 2 or seen.get("state") in ("exited", "dead") or (seen.get("state") == "created" and passed >= 4.0):
                    warnings.append(f"'{name}' was started, but it keeps stopping. Its log says why: pc apps logs {name}. Often a "
                                    f"setting is missing: pc apps info {name} lists them, --env NAME=VALUE sets one")
                elif seen.get("health") == "unhealthy":
                    warnings.append(f"'{name}' runs, but its own health check fails. Its log may say why: pc apps logs {name}")
                elif up and seen.get("health") != "starting" and (port.get("answers") if port else passed >= min(4.0, wait_sec)):
                    good.append(f"'{name}' runs" + (f" and answers on port {port['port']}" if port else ""))
                elif passed >= wait_sec:
                    if seen.get("health") == "starting":
                        what = "its own health check has not passed yet"
                    else:
                        what = f"it does not answer on port {port['port']} yet" if up and port else f"it is {seen.get('state')} now"
                    warnings.append(f"'{name}' was started, but {what}. The first start of a big app can take minutes. Look again with "
                                    f"`pc apps ps`; its log: pc apps logs {name}")
                else:
                    continue
                del waiting[name]
            if waiting:
                time.sleep(1.0)
        return good, warnings

    # -- an app that is deployed again ----------------------------------------------

    @staticmethod
    def _other_phone_hint(profile: dict[str, Any], old: str, new: str, *, offline: bool = False) -> str:
        """Which command puts an app on another phone, and what that does to its data."""
        name = profile["name"]
        if not profile["move_requires_restore"]:
            return f"To run it on another phone: pc apps deploy {name} --node {new}"
        if offline:
            return (f"{old} does not answer. Switch it on, or bring the last backup to {new}: pc failover restore {name} --to {new}. "
                    f"To start without the data: pc apps deploy {name} --node {new} --start-empty")
        return (f"To move it with its data: pc apps move {name} --to {new} --prepare, copy the data (docs/SETUP_GUIDE.md shows how), then pc apps move {name} --finish. "
                f"To start without the data: pc apps deploy {name} --node {new} --start-empty. The old data then stays on {old}")

    def _refuse_data_elsewhere(self, profile: dict[str, Any], record: dict[str, Any], target_node: str | None,
                               snapshots: list[Any] | None = None) -> None:
        """Raise when the app would start empty on `target_node` while the phone with its data is part of the cluster."""
        old = str(record.get("node_id") or "")
        if not target_node or not old or old == target_node or not profile["move_requires_restore"]:
            return
        with self.controller.config_lock:
            nodes = {n.id for n in self.controller.config.nodes}
        if old not in nodes or target_node not in nodes:
            return
        found = self.controller.poll_health(node_ids=[old]) if snapshots is None else snapshots
        snap = next((s for s in found if s.node.id == old), None)
        raise DataElsewhere(
            f"'{profile['name']}' keeps data, and that data is on {old}. On {target_node} it would start empty, so nothing was changed. "
            + self._other_phone_hint(profile, old, target_node, offline=snap is None or not snap.online))

    def _find_old_copy(self, name: str, record: dict[str, Any]) -> dict[str, Any] | None:
        """The copy that a deploy to another phone replaces: `{"node_id", "deployment_id"}`, or None when there is none."""
        with self.controller.config_lock:
            node = next((n for n in self.controller.config.nodes if n.id == record["node_id"]), None)
        if node is None:
            return None
        code, data = self._worker_request(node, "GET", "/services", timeout_sec=5.0)
        rows = data.get("services") if code == 200 else None
        if not isinstance(rows, list):
            return {"node_id": node.id, "deployment_id": record.get("deployment_id"), "offline": True}
        live = next((r for r in rows if isinstance(r, dict) and r.get("name") == name), None)
        return None if live is None else {"node_id": node.id, "deployment_id": live.get("deployment_id")}

    def _retire_old_copy(self, name: str, old: dict[str, Any], result: dict[str, Any], *, ingress_manager: Any | None,
                         save_config_fn: Any | None, config_path: Path | str | None, keeps_data: bool) -> None:
        """Unregister the copy that the new one replaces. An unreachable phone is told as soon as it is back."""
        node_id = old["node_id"]
        data = " Its data stays there." if keeps_data else ""
        try:
            if old.get("offline"):
                if ingress_manager is not None:
                    ingress_manager.unexpose_for_app(name, target_node=node_id, save_fn=save_config_fn)
                rec = self.load_apps_state(config_path=config_path, strict=True).get(name) or {}
                self.controller.failover._record_stale_copy(name, node_id, "deployed on another phone",
                                                            {**rec, "deployment_id": old.get("deployment_id")})
                self._remove_app_state(name, node_id=node_id, config_path=config_path)  # only `previous_copy`
                result["notes"].append(f"{node_id} does not answer. Its old copy is removed when it is back and the dashboard runs.{data}")
                return
            done = self._service_action_locked(name, "remove", node_id=node_id, ingress_manager=ingress_manager,
                                               save_config_fn=save_config_fn, config_path=config_path)
            if done.get("ok"):
                result["notes"].append(f"The old copy on {node_id} was removed.{data}")
                return
            problem = str(done.get("error"))
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            problem = str(exc)
        result["warnings"].append(f"The old copy on {node_id} could not be removed: {problem.rstrip('.')}. Two copies may run now. "
                                  f"Remove the old one: pc apps remove {name} --node {node_id}")

    def _keep_settings(
        self, profile: dict[str, Any], record: dict[str, Any], env: dict[str, str], limits: dict[str, Any], *,
        own_ports: bool, own_allow_from: bool, notes: list[str],
    ) -> tuple[dict[str, Any], dict[str, str], dict[str, Any], dict[str, Any]]:
        """`(profile, env, limits, what the phone should keep)` with the settings of the earlier deploy filled in."""
        saved = {str(k): str(v) for k, v in (record.get("env") or {}).items()}
        if not own_ports and not own_allow_from:
            ports = _keep_allow_from(profile.get("ports"), record.get("ports"))
            if ports != (profile.get("ports") or []):
                profile = {**profile, "ports": ports}
                who = merge_allow_from(*(p.get("allow_from") for p in ports))
                notes.append(f"Still only open to {format_allow_from(who)}, as before")
        if not limits and record.get("limits"):
            limits = validate_limits(record["limits"])
            profile = apply_limits(profile, limits)
        names = record.get("private_env")
        phone = {"keep_env": None if names is None else [n for n in names if n not in env],
                 "known_env": sorted({**saved, **(record.get("secret_refs") or {}), **env}),
                 "kept": sorted(k for k, v in saved.items() if k not in env and (profile.get("env_defaults") or {}).get(k) != v)}
        return profile, {**saved, **env}, limits, phone

    def _running_image(self, node: NodeConfig, name: str, record: dict[str, Any]) -> str:
        if record.get("image"):
            return str(record["image"])
        try:
            return str(self._service_on_worker(node, name).get("image") or "")  # deployed before the Master wrote it down
        except ValueError:
            return ""

    def ensure_app_secret_key(self, save_config_fn: Any | None = None) -> str:
        """Return the Master-only app credential key, generating and persisting it atomically under config_lock."""
        with self.controller.config_lock:
            existing = self.controller.config.app_secret_key
            if existing:
                return existing
            new_key = generate_app_secret_key()
            self.controller.config.app_secret_key = new_key
            if save_config_fn is None:
                LOG.warning("Generated app_secret_key without a save callback; it is kept in memory only")
                return new_key
            try:
                save_config_fn()
            except Exception as exc:
                if self.controller.config.app_secret_key == new_key:
                    self.controller.config.app_secret_key = ""
                raise ValueError(
                    "Could not save the generated app_secret_key to cluster.json, so the deploy was stopped "
                    f"before any app received credentials ({exc}). Reload the config and retry."
                ) from exc
            return new_key

    def preview_placement(
        self,
        name: str,
        *,
        target_node: str | None = None,
        target_tier: int | None = None,
        start_empty: bool = False,
        config_path: Path | str | None = None,
    ) -> list[dict[str, Any]]:
        """Where `deploy` would put the app (or each stack service) right now. Changes nothing.

        Uses the same scoring as deploy; anti-affinity and RAM taken by services deployed earlier in
        the same stack are not simulated, so the real placement can differ.
        """
        profile = self.catalog.get_profile(name)
        snapshots = self.controller.poll_health()
        shared: dict[str, dict[str, Any]] = {}
        records = self.load_apps_state(config_path=config_path, strict=False) if config_path is not None else {}
        if profile["type"] == "stack":
            from .scheduling_rules import topological_deploy_order

            ordered = topological_deploy_order(profile["services"], catalog=self.catalog)
            try:
                if not target_node:
                    shared = self._running_members(ordered, snapshots, config_path=config_path)
                new_steps = [s for s in ordered if s["app"] not in shared]
                if profile.get("same_node") and not target_node and new_steps:
                    target_node = self._one_node_for_stack(new_steps, target_tier=target_tier, snapshots=snapshots,
                                                           prefer={m["node_id"] for m in shared.values()})
            except ValueError as exc:
                return [{"app": step["app"], "error": str(exc)} for step in ordered]
            steps = [
                (step["app"], step.get("node") or target_node, step.get("tier") or target_tier, step.get("limits"))
                for step in ordered
            ]
        else:
            steps = [(profile["name"], target_node, target_tier, None)]
        spread_used = [m["node_id"] for m in shared.values()]
        planned = (self._plan_spread([s for s in ordered if s["app"] not in shared], snapshots, spread_used, target_tier, None, config_path)
                   if profile["type"] == "stack" and profile.get("spread") and not target_node else {})
        out: list[dict[str, Any]] = []
        for app_name, node_pin, tier_pin, caps in steps:
            if app_name in shared:
                out.append({"app": app_name, "node_id": shared[app_name]["node_id"], "shared": True,
                            "adapter": str(shared[app_name]["record"].get("adapter") or ""),
                            "reason": "already runs there and stays there"})
                continue
            try:
                member = profile if app_name == profile["name"] else self.catalog.get_profile(app_name)
                if member["type"] == "stack":
                    out.append({"app": app_name, "error": "nested stack: its services are placed when it deploys"})
                    continue
                member = apply_limits(member, caps)
                record = records.get(app_name) or {}
                old = str(record.get("node_id") or "")
                note = ""
                if not start_empty:
                    self._refuse_data_elsewhere(member, record, node_pin, snapshots)
                if old in {s.node.id for s in snapshots}:
                    if not node_pin and profile["type"] == "app":  # deployed again: it stays, and gives its memory back
                        node_pin, member = old, {**member, "min_ram_mb": 0}
                    elif node_pin and node_pin != old:
                        note = f"The copy on {old} is removed." + (" Its data stays there, and the new copy starts empty."
                                                                  if member["move_requires_restore"] else "")
                with self.controller.config_lock:
                    snap, adapter, reason = select_spread_node(
                        member, snapshots, self.controller.config, spread_used if profile.get("spread") else [],
                        target_node=node_pin or planned.get(app_name), target_tier=tier_pin
                    )
            except (KeyError, ValueError) as exc:
                out.append({"app": app_name, "error": str(exc.args[0]) if exc.args else "unknown error"})
                continue
            spread_used.append(snap.node.id)
            out.append({"app": app_name, "node_id": snap.node.id, "adapter": adapter,
                        "reason": f"{reason}. {note}" if note else reason})
        return out

    def get_credentials(self, name: str) -> dict[str, Any]:
        """Return generated credentials for an app (or every app in a stack) without deploying anything."""
        profile = self.catalog.get_profile(name)
        with self.controller.config_lock:
            key = self.controller.config.app_secret_key
        apps: list[dict[str, Any]] = []
        members = (
            [self.catalog.get_profile(step["app"]) for step in profile["services"]]
            if profile["type"] == "stack"
            else [profile]
        )
        seen: set[str] = set()
        for member in members:
            if member["name"] in seen or member["type"] != "app":
                continue
            seen.add(member["name"])
            creds = describe_app_credentials(member, key) if key else {}
            if creds:
                apps.append({"name": member["name"], "credentials": creds})
        return {
            "name": profile["name"],
            "type": profile["type"],
            "key_generated": bool(key),
            "apps": apps,
            "note": (
                "Values set with --env / env overrides at deploy time replace these generated defaults."
                if apps
                else (
                    "No generated credentials yet: deploy the app first."
                    if not key
                    else "This profile does not use generated credentials."
                )
            ),
        }

    def _find_service_node(self, app_name: str, node_id: str | None = None) -> NodeConfig:
        clean_name = validate_app_name(app_name)
        if node_id:
            with self.controller.config_lock:
                return self.controller.config.get_node(node_id)
        deployed = self.list_deployed()
        matches = [d for d in deployed if d.get("name") == clean_name]
        if not matches:
            raise KeyError(f"Service '{clean_name}' is not deployed on any online node")
        if len(matches) > 1:
            nodes = ", ".join(sorted(str(m["node_id"]) for m in matches))
            raise ValueError(f"'{clean_name}' is registered on {nodes}. Specify the worker explicitly")
        with self.controller.config_lock:
            return self.controller.config.get_node(str(matches[0]["node_id"]))

    def service_action(
        self,
        app_name: str,
        action: str,
        *,
        node_id: str | None = None,
        if_deployment_id: str | None = None,
        purge_data: bool = False,
        ingress_manager: Any | None = None,
        save_config_fn: Any | None = None,
        config_path: Path | str | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        clean_name = validate_app_name(app_name)
        with self._app_operation(clean_name, config_path):
            return self._service_action_locked(
                clean_name, action, reason=reason, node_id=node_id, if_deployment_id=if_deployment_id, purge_data=purge_data,
                ingress_manager=ingress_manager, save_config_fn=save_config_fn, config_path=config_path,
            )

    def _service_action_locked(
        self, clean_name: str, action: str, *, node_id: str | None, if_deployment_id: str | None = None,
        purge_data: bool = False, ingress_manager: Any | None = None, save_config_fn: Any | None = None,
        config_path: Path | str | None = None, cancel_pending: bool = False, reason: str = "",
    ) -> dict[str, Any]:
        node = self._find_service_node(clean_name, node_id=node_id)
        tracked_copy = False
        if config_path is not None:
            record = self.load_apps_state(config_path=config_path, strict=True).get(clean_name, {})
            pending = record.get("pending_move") or {}
            previous = record.get("previous_copy") or {}
            if action == "remove" and pending and record.get("node_id") == node.id:
                return {"ok": False, "name": clean_name, "node_id": node.id,
                        "error": "Finish the prepared move or remove the staged copy before removing its source"}
            if pending.get("to_node") == node.id:
                if action == "remove":
                    if not cancel_pending:
                        return {"ok": False, "name": clean_name, "node_id": node.id,
                                "error": f"Cancel this prepared move with pc apps move {clean_name} --cancel"}
                    from .config import load_config
                    routes = load_config(config_path).ingress_routes
                    if any(r.app_name == clean_name and r.target_node == node.id for r in routes):
                        return {"ok": False, "name": clean_name, "node_id": node.id,
                                "error": "Routes already point to the prepared destination. Retry the move with --finish"}
                if_deployment_id = pending["deployment_id"]
                tracked_copy = True
            elif previous.get("node_id") == node.id:
                if_deployment_id = previous["deployment_id"]
                tracked_copy = True
        payload = {"action": action, "purge_data": bool(purge_data)}
        if reason:
            payload["reason"] = reason
        if if_deployment_id is not None:
            payload["if_deployment_id"] = if_deployment_id
        code, resp = self._worker_request(
            node,
            "POST",
            f"/services/{clean_name}/" + ("action-if-current" if if_deployment_id is not None else "action"),
            payload=payload,
            timeout_sec=320.0 if action in {"start", "restart", "power_resume"} else 75.0,  # a game may need 30 s to save
        )
        if tracked_copy and action == "remove" and code in {404, 409}:
            # A repeated removal, or a reservation which never reached this worker. Retire only
            # our bookkeeping once the worker confirms the expected instance is absent.
            status, inventory = self._worker_request(node, "GET", "/services", timeout_sec=3.0)
            rows = inventory.get("services")
            if status == 200 and isinstance(rows, list) and all(
                isinstance(row, dict) and (row.get("name") != clean_name or
                  ("deployment_id" in row and row["deployment_id"] != if_deployment_id)) for row in rows
            ):
                self._remove_app_state(clean_name, node_id=node.id, config_path=config_path)
                return {"ok": True, "name": clean_name, "node_id": node.id, "expected_instance_absent": True}
        if code != 200 or not resp.get("ok"):
            return {"ok": False, "node_id": node.id, "name": clean_name, "error": resp.get("error") or f"HTTP {code}"}
        if action == "remove":
            try:
                if ingress_manager is not None:
                    ingress_manager.unexpose_for_app(clean_name, target_node=node.id, save_fn=save_config_fn)
                if config_path is not None:
                    self._remove_app_state(clean_name, node_id=node.id, config_path=config_path)
            except (OSError, ValueError, RuntimeError) as exc:
                return {"ok": False, "node_id": node.id, "name": clean_name,
                        "error": f"Worker removed the service. Check the master routes and placement record: {exc}"}
            if config_path is not None and not tracked_copy:
                notes = self._left_behind(clean_name, node.id, purged=bool(purge_data))
                if record.get("node_id") in (None, node.id):
                    notes += self._supersede_old_copies(clean_name)
                resp = {**resp, "notes": notes}
        return {"ok": True, "node_id": node.id, "name": clean_name, **resp}

    def _supersede_old_copies(self, name: str) -> list[str]:
        try:
            return [f"{n} still has an old copy. It is stopped when that phone is back and the dashboard runs; its data stays there"
                    for n in self.controller.failover.supersede_old_copies(name)]
        except (OSError, ValueError) as exc:
            return [f"Old copies on phones that are off could not be noted ({exc}). See `pc failover status`"]

    def _left_behind(self, name: str, node_id: str, *, purged: bool) -> list[str]:
        """What is still there after an app was removed, and what to do about it."""
        notes: list[str] = []
        try:
            if not purged and self.catalog.get_profile(name)["move_requires_restore"]:
                notes.append(f"Its data stays on {node_id}. To use it again: pc apps deploy {name} --node {node_id}")
            backups = self.controller.app_backups.old_archives(name)
            if backups:
                notes.append(f"{len(backups)} backup{'s' if len(backups) != 1 else ''} stay{'s' if len(backups) == 1 else ''} on the Master. "
                             f"To delete {'it' if len(backups) == 1 else 'them'} too: pc backup delete {name}")
        except (KeyError, OSError, ValueError) as exc:
            LOG.debug("Nothing to say about what '%s' left behind: %s", name, exc)
        return notes

    def _service_on_worker(self, node: NodeConfig, name: str, timeout: float = 3.0) -> dict[str, Any]:
        code, data = self._worker_request(node, "GET", "/services", timeout_sec=timeout)
        if code != 200 or not isinstance(data.get("services"), list):
            raise ValueError(f"Could not read services on {node.id}: {data.get('error') or f'HTTP {code}'}")
        for svc in data["services"]:
            if isinstance(svc, dict) and svc.get("name") == name:
                return svc
        raise ValueError(f"Service '{name}' is missing on {node.id}")

    def _check_move_destination(self, node: NodeConfig, profile: dict[str, Any], pending: dict[str, Any]) -> None:
        """Wait briefly for the staged worker and the profile's advertised TCP health port."""
        adapter = pending["adapter"]
        ports = pending["ports"]
        tcp_port = (profile.get("healthcheck") or {}).get("tcp")
        if tcp_port:
            spec = next((p for p in ports if p["proto"] == "tcp" and p["internal"] == tcp_port), None)
            if spec is not None:
                tcp_port = self._worker_port_for_adapter(profile, adapter, spec)
        install_only = (profile.get("mode") == "toolchain" and adapter != "tier3_docker"
                        and not profile["adapters"][adapter].get("start_cmd"))
        deadline = time.monotonic() + _MOVE_READY_TIMEOUT
        while True:
            remaining = max(0.1, deadline - time.monotonic())
            try:
                svc = self._service_on_worker(node, profile["name"], min(3.0, remaining))
            except ValueError as exc:
                error = str(exc)
            else:
                if svc.get("deployment_id") != pending["deployment_id"]:
                    raise ValueError("The prepared destination instance was replaced. Check both workers")
                if svc.get("adapter") != adapter or validate_ports_spec(svc.get("ports")) != ports:
                    raise ValueError("Destination adapter or port mappings changed since preparation")
                if svc.get("bootstrap_pending"):
                    started = self._service_action_locked(
                        profile["name"], "start", node_id=node.id, if_deployment_id=pending["deployment_id"],
                    )
                    if not started.get("ok"):
                        raise ValueError(f"Destination start failed: {started.get('error')}. Fix the cause and retry --finish")
                    svc = started.get("service") or {}
                    if svc.get("deployment_id") != pending["deployment_id"] or svc.get("bootstrap_pending"):
                        raise ValueError("The destination did not confirm first start of the staged instance")
                    deadline = time.monotonic() + _MOVE_READY_TIMEOUT
                status = svc.get("status")
                if install_only and status == "stopped" and not svc.get("last_error"):
                    return
                error = f"Destination service reports {status!r}"
                if status == "running" and ports_need_guard(ports):
                    missing = unconfirmed_guards({"ports": ports}, svc)
                    if missing:
                        # Routes have not switched yet, so the source keeps serving.
                        raise ValueError(
                            f"{node.id} did not confirm allow_from enforcement for {', '.join(missing)}. "
                            "Update PhoneCluster on that phone, then retry --finish or use --cancel"
                        )
                if status == "running":
                    if not tcp_port:
                        return
                    host = self.controller.transport.data_host(node)
                    timeout = min(1.5, max(0.1, deadline - time.monotonic()))
                    probe = self.controller.probe_tcp_endpoint(host, tcp_port, timeout_sec=timeout)
                    if probe.get("reachable"):
                        return
                    error = f"Destination TCP health port {tcp_port} on {node.id} is unreachable"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError(f"{error}. Check the destination and retry with --finish")
            time.sleep(min(1.0, remaining))

    def _stage_move(
        self, profile: dict[str, Any], src: str, dest: str, *, target_tier: int | None,
        adapter: str, rec: dict[str, Any], clean_env: dict[str, str], save: Any, config_path: Path | str,
        ports_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Create a destination registration without touching placement or ingress."""
        from .stack_sync import sanitize_env_for_export

        name = profile["name"]
        source_node = self._find_service_node(name, node_id=src)
        service = self._service_on_worker(source_node, name)
        if not isinstance(service.get("deployment_id"), str):
            raise ValueError(f"Sync and restart the updated worker on {src} so cleanup can identify the source instance")
        src_adapter = service.get("adapter") or rec.get("adapter")
        if src_adapter not in profile["adapters"]:
            raise ValueError(f"Unknown source adapter on {src}")
        # The source's live ports carry its allow_from; an explicit override replaces them.
        ports = (
            validate_ports_spec(ports_override)
            if ports_override is not None
            else validate_ports_spec(service.get("ports", rec.get("ports", profile["ports"])))
        )
        env = {**(rec.get("env") or {}), **clean_env}
        same_version: dict[str, Any] = {}
        image = str((profile["adapters"].get("tier3_docker") or {}).get("image") or "") if adapter == "tier3_docker" else ""
        running = str(service.get("image") or rec.get("image") or "")
        if profile["move_requires_restore"] and running and src_adapter == adapter == "tier3_docker":
            # The data comes along, and the catalog's version by now may not be able to read it.
            # Only `pc apps upgrade` changes the version of an app that keeps data.
            image = running
            same_version["_upgrade"] = {"image": running, "request": None, "keep_routes": False}
        pending = {
            "to_node": dest, "adapter": adapter, "deployment_id": uuid.uuid4().hex,
            "source_adapter": src_adapter, "source_deployment_id": service.get("deployment_id"),
            "ports": ports, "env": {**sanitize_env_for_export(env), **_generated_refs(env)},
            **({"image": image} if image else {}),
        }
        # Record the operation before contacting the destination. A lost reply can be recovered
        # by this exact ID, even if a different copy of the app already lives there.
        with self._edit_apps_state(config_path) as records:
            if records.get(name, {}) != rec:
                raise ValueError("The source deployment record changed during preparation")
            records[name] = {**rec, "app": name, "node_id": src, "pending_move": pending}
        try:
            deployed = self.deploy(
                name, target_node=dest, target_tier=target_tier, env_overrides=env, limits=rec.get("limits"),
                ports_override=ports, expose=False, create_only=True, _move_id=pending["deployment_id"],
                _relay_ingress=bool(rec.get("expose", True)), save_config_fn=save, **same_version,
            )
        except (ValueError, KeyError) as exc:
            raise ValueError(f"{exc}. Check {dest} and cancel with pc apps move {name} --cancel before retrying") from exc
        actual = deployed.get("service") or {}
        if actual.get("deployment_id") != pending["deployment_id"]:
            target = self._find_service_node(name, node_id=dest)
            try:
                actual = self._service_on_worker(target, name)
            except ValueError:
                actual = {}
        if actual.get("deployment_id") == pending["deployment_id"]:
            if actual.get("adapter") != adapter or validate_ports_spec(actual.get("ports")) != ports:
                raise ValueError(f"The staged adapter or ports differ from the plan. Use pc apps move {name} --cancel and retry")
            return pending
        error = deployed.get("error") or "Destination did not confirm the requested move ID"
        if deployed.get("status_code") in {400, 401, 403, 404, 409, 507}:
            self._remove_app_state(name, node_id=dest, config_path=config_path)
            raise ValueError(error)
        raise ValueError(f"{error}. Check pc apps ps. If staged, finish after restore. "
                         f"To cancel, run pc apps move {name} --cancel")

    def _finish_move(
        self, profile: dict[str, Any], src: str, node: NodeConfig, pending: dict[str, Any], *,
        config_path: Path | str, ingress_manager: Any | None, save: Any, purge_source: bool,
    ) -> dict[str, Any]:
        from .ingress import IngressManager

        name = profile["name"]
        dest = node.id
        adapter = pending["adapter"]
        phase = "readiness"
        try:
            self._check_move_destination(node, profile, pending)
            ports = pending["ports"]
            port_map = {
                (p["proto"], self._worker_port_for_adapter(profile, pending["source_adapter"], p)):
                    self._worker_port_for_adapter(profile, adapter, p)
                for p in ports
            }
            manager = ingress_manager or IngressManager(self.controller)
            # The per-app lock spans both writes. A failed placement write keeps the pending
            # record and the source, so --finish can repeat a route switch already on disk.
            phase = "ingress"
            offline_ports = manager.retarget_app(name, src, dest, port_map, save_fn=save)
            phase = "save_placement"
            with self._edit_apps_state(config_path) as records:
                current = records.get(name, {})
                if current.get("node_id") != src or current.get("pending_move") != pending:
                    raise ValueError("The prepared deployment changed. Check both workers before continuing")
                tier = next(t for t, key in _TIER_TO_ADAPTER.items() if key == adapter)
                records[name] = {"app": name, "node_id": dest, "adapter": adapter, "tier": tier,
                                 "installation_id": current.get("installation_id") or uuid.uuid4().hex,
                                 "revision": uuid.uuid4().hex, "deployment_id": pending["deployment_id"],
                                 "env": pending["env"], "ports": ports, "expose": current.get("expose", True),
                                 **{k: current[k] for k in ("limits", "secret_refs") if current.get(k)},
                                 **({"image": pending["image"]} if pending.get("image") else {}),
                                 "updated_at": int(time.time()),
                                 "previous_copy": {"node_id": src, "deployment_id": pending["source_deployment_id"]}}
            remove_cmd = f"pc apps remove {name} --node {src}"
            if purge_source:
                remove_cmd += " --purge-data"
            if offline_ports:  # not served by this process: usually by the dashboard service
                offline_ports = self._not_switched_yet(name, dest, offline_ports)
            if offline_ports:
                return {"ok": False, "phase": "awaiting_ingress", "ports_to_verify": offline_ports,
                        "error": f"Inspect the listed ingress ports. Reload Config from Disk in the dashboard or restart "
                                 f"pc ingress serve, verify traffic reaches {dest}, "
                                 f"then run {remove_cmd}. The old worker service is still registered"}
            phase = "source_cleanup"
            cleanup = self._service_action_locked(name, "remove", node_id=src, purge_data=purge_source,
                                                  if_deployment_id=pending["source_deployment_id"], config_path=config_path)
            if not cleanup.get("ok"):
                return {"ok": False, "phase": phase, "source_cleanup": cleanup,
                        "error": f"Destination is active. Check {src} and retry {remove_cmd}: {cleanup.get('error')}"}
            return {"ok": True, "phase": "complete", "source_cleanup": cleanup}
        except (OSError, ValueError, RuntimeError, KeyError) as exc:
            return {"ok": False, "phase": phase, "error": str(exc)}

    def _not_switched_yet(self, name: str, dest: str, ports: list[int]) -> list[int]:
        """Those of `ports` that the running dashboard on this computer does not send to `dest` yet.

        It reads the saved config again before it answers. Without a dashboard, or with a route that is not this
        app's own, nothing is certain, so the ports stay in the list.
        """
        import urllib.request

        with self.controller.config_lock:
            port, token = int(self.controller.config.dashboard_port or 0), self.controller.config.auth_token
        if not port or not token:
            return ports
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def ask(path: str, **headers: str) -> dict[str, Any]:
            with opener.open(urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers), timeout=10.0) as resp:
                data = json.loads(resp.read(4 * 1024 * 1024))
            return data if isinstance(data, dict) else {}

        try:
            if "login_required" not in ask("/api/auth/status"):
                return ports  # another program: it must not see the token
            routes = [r for r in ask("/api/ingress", Authorization=f"Bearer {token}").get("routes") or [] if isinstance(r, dict)]
        except (OSError, ValueError, RecursionError):
            return ports
        switched = {p for p in ports if (found := [r for r in routes if r.get("listen_port") == p and r.get("enabled")]) and all(
            r.get("app_name") == name and r.get("target_node") == dest and r.get("running") is True for r in found)}
        return [p for p in ports if p not in switched]

    def move_app(
        self,
        app_name: str,
        *,
        from_node: str | None = None,
        target_node: str | None = None,
        target_tier: int | None = None,
        dry_run: bool = False,
        purge_source: bool = False,
        prepare: bool = False,
        finish: bool = False,
        cancel: bool = False,
        env_overrides: dict[str, str] | None = None,
        config_path: Path | str | None = None,
        ingress_manager: Any | None = None,
        save_config_fn: Any | None = None,
        ports_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Stage a separate deployment, verify it, switch its routes, then remove the source.

        Ports recorded with an allow_from (or `ports_override`) are kept, and only destinations that
        can enforce them are chosen; a staged copy must confirm its guards before routes switch.
        """
        from .config import DEFAULT_CONFIG_PATH, save_config

        name = validate_app_name(app_name)
        profile = self.catalog.get_profile(name)
        if profile["type"] != "app":
            raise ValueError(f"'{name}' is a stack. Move its apps individually")
        if sum((prepare, finish, cancel)) > 1:
            raise ValueError("Choose one of --prepare, --finish and --cancel")
        if purge_source and not finish:
            raise ValueError("Use --purge-source only with --finish after checking the restored data")
        if (finish or cancel) and (env_overrides or target_tier is not None):
            raise ValueError("Set --env and --tier when preparing the destination")
        clean_env = validate_env_map(env_overrides)
        cfg = self.controller.config
        if config_path is None:
            config_path = cfg._source[0] if cfg._source else DEFAULT_CONFIG_PATH
        guard = nullcontext() if dry_run else self._app_operation(name, config_path)
        keep_ports: list[dict[str, Any]] | None = None
        with guard:
            rec = self.load_apps_state(config_path=config_path, strict=True).get(name, {})
            src = from_node or rec.get("node_id")
            if not src:
                src = self._find_service_node(name).id
            if rec.get("node_id") and rec["node_id"] != src:
                raise ValueError(f"Master records '{name}' on {rec['node_id']}. Check both workers with pc apps ps")
            if target_node == src:
                raise ValueError(f"App '{name}' is already on {src}")
            pending = rec.get("pending_move")
            if cancel:
                if not pending or (target_node and target_node != pending["to_node"]):
                    raise ValueError("No matching staged destination to cancel")
                dest = pending["to_node"]
                result = {"app": name, "from_node": src, "to_node": dest, "adapter": pending["adapter"]}
                if dry_run:
                    return {**result, "ok": True, "dry_run": True, "phase": "would_cancel"}
                outcome = self._service_action_locked(
                    name, "remove", node_id=dest, config_path=config_path, cancel_pending=True,
                )
                return {**result, **outcome, "phase": "cancelled" if outcome.get("ok") else "cancel"}
            if finish:
                if not pending or (target_node and target_node != pending["to_node"]):
                    raise ValueError("No matching prepared move. Check pc apps ps and the chosen destination")
                dest = pending["to_node"]
                reason = "prepared destination"
                with self.controller.config_lock:
                    node = self.controller.config.get_node(dest)
                    if node.cordoned or dest in self.controller.config.gateway.quarantined_nodes:
                        raise ValueError(f"Prepared destination {dest} is cordoned or quarantined")
                adapter = pending["adapter"]
            else:
                if pending:
                    raise ValueError(f"'{name}' is already staged on {pending['to_node']}. Use --finish or --cancel")
                previous = rec.get("previous_copy")
                if previous:
                    raise ValueError(f"Verify the active destination, then finish cleanup with pc apps remove {name} --node {previous['node_id']}")
                # A move must never drop a source allowlist: place it with the ports the app was
                # deployed with when they carry one (or the caller's ports_override).
                if ports_override is not None:
                    keep_ports = validate_ports_spec(ports_override)
                elif ports_need_guard(rec.get("ports") if isinstance(rec.get("ports"), list) else None):
                    keep_ports = validate_ports_spec(rec["ports"])
                place_profile = apply_limits(profile, rec.get("limits"))
                if keep_ports is not None:
                    place_profile = {**place_profile, "ports": keep_ports}
                if ports_need_guard(place_profile.get("ports")):
                    check_allow_from_supported(place_profile, target_tier=target_tier)
                move_exclude = {src}
                if not target_node:
                    from .scheduling_rules import anti_affinity_excluded_nodes

                    all_state = self.load_apps_state(config_path=config_path, strict=False)
                    aa_excl, _ = anti_affinity_excluded_nodes(name, place_profile.get("anti_affinity") or [], all_state)
                    move_exclude.update(aa_excl)
                snaps = self.controller.poll_health()
                with self.controller.config_lock:
                    snap, adapter, reason = select_node_for_app(
                        place_profile, snaps, self.controller.config, target_node=target_node,
                        target_tier=target_tier, exclude_nodes=move_exclude,
                    )
                node = snap.node
                dest = node.id
            result = {"app": name, "from_node": src, "to_node": dest, "adapter": adapter, "placement_reason": reason}
            if dry_run:
                return {**result, "ok": True, "dry_run": True, "requires_restore": profile["move_requires_restore"]}
            if profile["move_requires_restore"] and not (prepare or finish):
                return {**result, "ok": False, "phase": "requires_restore",
                        "error": f"Use pc apps move {name} --to {dest} --prepare, restore the app data, then use --finish"}

            def persist_config() -> None:
                save_config(self.controller.config, config_path)

            save = save_config_fn or persist_config
            phase = "prepare"
            try:
                if not finish:
                    pending = self._stage_move(
                        profile, src, dest, target_tier=target_tier,
                        adapter=adapter, rec=rec, clean_env=clean_env, save=save, config_path=config_path,
                        ports_override=keep_ports,
                    )
                    result["adapter"] = pending["adapter"]
                    if prepare:
                        return {**result, "ok": True, "phase": "prepared"}

            except (OSError, ValueError, RuntimeError, KeyError) as exc:
                return {**result, "ok": False, "phase": phase, "error": str(exc)}
            outcome = self._finish_move(
                profile, src, node, pending, config_path=config_path,
                ingress_manager=ingress_manager, save=save, purge_source=purge_source,
            )
            return {**result, **outcome}

    def audit_containers(self, config_path: Path | str | None = None) -> dict[str, Any]:
        """Query `GET /services/audit` across all configured cluster nodes in parallel."""
        with self.controller.config_lock:
            nodes = list(self.controller.config.nodes)
            cfg_source = getattr(self.controller.config, "_source", None)
        if config_path is None and isinstance(cfg_source, tuple) and cfg_source:
            config_path = cfg_source[0]

        tracked_cnames: set[str] = set()
        try:
            apps_state = self.load_apps_state(config_path=config_path, strict=False)
            for app_name in apps_state:
                tracked_cnames.add(f"pc-app-{app_name}")
        except Exception:
            pass

        if not nodes:
            return {
                "nodes": [],
                "containers_checked": 0,
                "flagged_count": 0,
                "managed_flagged_count": 0,
                "external_count": 0,
                "external_containers": [],
            }

        quick_check = getattr(type(self.controller), "quick_unreachable", None)

        def _query(node: NodeConfig) -> dict[str, Any]:
            # `pc doctor` audits right after a health poll: a phone that missed it is not worth 8 more seconds.
            why = quick_check(self.controller, node) if quick_check is not None else ""
            timeout = 1.0 if isinstance(why, str) and why else 8.0
            code, data = self._worker_request(node, "GET", "/services/audit", timeout_sec=timeout)
            if code != 200:
                return {
                    "node_id": node.id,
                    "online": False,
                    "containers_checked": 0,
                    "flagged_count": 0,
                    "managed_flagged_count": 0,
                    "external_count": 0,
                    "external_containers": [],
                    "containers": [],
                }
            containers_raw = data.get("containers") if isinstance(data.get("containers"), list) else []
            containers: list[dict[str, Any]] = []
            managed_flagged_n = 0
            ext_names: list[str] = []
            for item in containers_raw:
                if not isinstance(item, dict):
                    continue
                entry = dict(item)
                cname = str(entry.get("container") or entry.get("name") or "")
                # Older workers omitting managed_by_phonecluster default safely to True.
                is_managed = bool(entry.get("managed_by_phonecluster", True))
                if cname and cname in tracked_cnames:
                    is_managed = True
                entry["managed_by_phonecluster"] = is_managed
                if is_managed:
                    if entry.get("issues"):
                        managed_flagged_n += 1
                elif cname:
                    ext_names.append(cname)
                containers.append(entry)
            return {
                "online": True,
                **data,
                "node_id": str(data.get("node_id") or node.id),
                "containers": containers,
                "managed_flagged_count": managed_flagged_n,
                "external_count": len(ext_names),
                "external_containers": ext_names,
            }

        rows: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(nodes))) as pool:
            for r in pool.map(_query, nodes):
                rows.append(r)

        external_containers: list[str] = []
        for r in rows:
            nid = str(r.get("node_id") or "")
            for ext_name in (r.get("external_containers") or []):
                external_containers.append(f"{nid}:{ext_name}" if nid else str(ext_name))

        return {
            "nodes": rows,
            "containers_checked": sum(int(r.get("containers_checked") or 0) for r in rows),
            "flagged_count": sum(int(r.get("flagged_count") or 0) for r in rows),
            "managed_flagged_count": sum(int(r.get("managed_flagged_count") or 0) for r in rows),
            "external_count": len(external_containers),
            "external_containers": external_containers,
        }

    def service_logs(
        self,
        app_name: str,
        *,
        node_id: str | None = None,
        tail: int = 200,
    ) -> dict[str, Any]:
        clean_name = validate_app_name(app_name)
        node = self._find_service_node(clean_name, node_id=node_id)
        safe_tail = max(1, min(1000, int(tail)))
        code, resp = self._worker_request(
            node,
            "GET",
            f"/services/{clean_name}/logs?tail={safe_tail}",
            timeout_sec=12.0,
        )
        if code != 200:
            return {"ok": False, "node_id": node.id, "name": clean_name, "error": resp.get("error") or f"HTTP {code}"}
        return {"ok": True, "node_id": node.id, **resp}

    # ------------------------------------------------------------------
    # Profile Vault Backup & Restore (`pc apps backup` / `backups` / `restore`)
    # ------------------------------------------------------------------

    def _build_vault(self, config_path: Path | str | None = None) -> Any:
        from .config import DEFAULT_CONFIG_PATH
        from .state_vault import StateVault

        cfg_p = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
        return StateVault(self.controller, config_path=cfg_p, repo_root=self.repo_root)

    def backup_app(
        self,
        app_name: str = "",
        *,
        node_id: str | None = None,
        config_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Snapshot running profile(s) & Master state into the configured Profile Backup Vault."""
        vault = self._build_vault(config_path=config_path)
        nodes: list[NodeConfig] | None = None
        clean_filter = ""
        if app_name:
            clean_filter = validate_app_name(app_name)
            nodes = [self._find_service_node(clean_filter, node_id=node_id)]
        elif node_id:
            with self.controller.config_lock:
                nodes = [self.controller.config.get_node(node_id)]
        return vault.create_pre_update_snapshot(
            from_ref="manual-backup",
            to_ref=clean_filter or "all-profiles",
            nodes=nodes,
            app_filter=clean_filter,
        )

    def list_backups(self, *, config_path: Path | str | None = None) -> list[dict[str, Any]]:
        """List all recorded Profile Vault snapshots newest-first."""
        return self._build_vault(config_path=config_path).list_snapshots()

    def restore_backup(
        self,
        snapshot_id: str,
        *,
        source: str = "auto",
        restore_master: bool = True,
        restore_workers: bool = True,
        node_ids: list[str] | None = None,
        config_path: Path | str | None = None,
    ) -> dict[str, Any]:
        """Verify SHA-256 manifest and restore Master & Worker profiles from `snapshot_id`."""
        return self._build_vault(config_path=config_path).restore_snapshot(
            snapshot_id,
            source=source,
            restore_master=restore_master,
            restore_workers=restore_workers,
            node_ids=node_ids,
        )
