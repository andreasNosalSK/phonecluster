"""Declarative App & Stack Profile Manager, Smart Placement Engine & 2-Step Custom Import.

Zero external dependencies (Python 3.9+ stdlib only).
Loads built-in catalog (`apps/`) + custom user profiles (`apps/custom/`), validates strict
security boundaries (Snap confinement, forbidden Docker privileges, safe names/env), scores
candidate phones by tier, free RAM headroom, thermal headroom, and CPU load, and orchestrates
deployment over `MasterController.transport` + automatic `IngressManager` port exposure.
"""

from __future__ import annotations

import concurrent.futures
import http.client
import importlib.metadata
import json
import logging
import math
import os
import re
import socket
import tempfile
import time
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

from .allowfrom import format_allow_from, merge_allow_from, validate_allow_from
from .appsecrets import (
    describe_app_credentials,
    generate_app_secret_key,
    resolve_secret_refs,
)
from .auth import read_json_object_bounded, safe_json_dumps
from .config import (
    IngressRouteConfig,
    NodeConfig,
    format_host_port,
    is_loopback_or_unspecified_host,
    normalize_host,
    validate_app_name,
)
from .routing import resolve_node_tier_and_pool
from .supervisor import (
    allow_from_unsupported_reason,
    ports_need_guard,
    validate_docker_adapter,
    validate_env_map,
    validate_ports_spec,
    validate_relative_subpath,
)
from .workertls import build_worker_opener, worker_request

LOG = logging.getLogger("phonecluster.apps")

MAX_PROFILE_BYTES = 64 * 1024  # 64 KiB cap for custom profile JSON imports
_MAX_WORKER_SVC_RESP_BYTES = 1024 * 1024  # 1 MiB cap (accommodates JSON-escaped ANSI log tails)
_DIRECT_OPENER = build_worker_opener()  # Pinned TLS to workers (deploy env carries app passwords)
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
VALID_APP_CATEGORIES = (
    "printfarm",
    "embedded",
    "mechatronics",
    "materials",
    "electrical",
    "ai",
    "it",
    "homelab",
    "gaming",
    "compute",
)
VALID_APP_MODES = ("service", "toolchain")
_TIER_TO_ADAPTER = {
    3: "tier3_docker",
    2: "tier2_debian",
    1: "tier1_termux",
}


def default_apps_dir() -> Path:
    """Locate the built-in `apps/` catalog in a repo checkout or installed wheel."""
    repo_apps = Path(__file__).resolve().parent.parent / "apps"
    if repo_apps.is_dir():
        return repo_apps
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
                return str(parsed["error"])[:240]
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

def validate_profile(raw: Any) -> dict[str, Any]:
    """Strictly validate an `"app"` or `"stack"` profile dict and return a normalized copy."""
    if not isinstance(raw, dict):
        raise ValueError("Profile must be a JSON object")
    encoded_len = len(json.dumps(raw).encode("utf-8"))
    if encoded_len > MAX_PROFILE_BYTES:
        raise ValueError(f"Profile exceeds maximum allowed size ({MAX_PROFILE_BYTES // 1024} KB)")

    name = validate_app_name(str(raw.get("name") or ""))
    ptype = str(raw.get("type") or "app").strip().lower()
    if ptype not in {"app", "stack"}:
        raise ValueError(f"Profile 'type' must be 'app' or 'stack' (got {ptype!r})")
    desc = str(raw.get("description") or "").strip()[:300]

    category = str(raw.get("category") or "it").strip().lower() or "it"
    if category not in VALID_APP_CATEGORIES:
        raise ValueError(
            f"Profile 'category' must be one of {', '.join(VALID_APP_CATEGORIES)} (got {category!r})"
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
            clean_svcs.append(clean_step)
        return {
            "name": name,
            "type": "stack",
            "mode": "stack",
            "category": category,
            "tags": clean_tags,
            "hardware_notes": hw_notes,
            "description": desc,
            "services": clean_svcs,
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
        cf = float(raw_c)
        if not math.isfinite(cf) or not (0.1 <= cf <= 128.0):
            raise ValueError("max_cpus must be between 0.1 and 128.0")
        max_cpus = round(cf, 2)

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

    clean_profile = {
        "name": name,
        "type": "app",
        "mode": mode,
        "category": category,
        "tags": clean_tags,
        "hardware_notes": hw_notes,
        "description": desc,
        "arch": arch,
        "opt_in": opt_in,
        "autostart": autostart,
        "min_ram_mb": min_ram,
        "max_ram_mb": max_ram,
        "max_cpus": max_cpus,
        "thermal_pausable": thermal_pausable,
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
    ) -> list[dict[str, Any]]:
        profiles: dict[str, dict[str, Any]] = {}
        for folder, source in ((self.apps_dir, "builtin"), (self.custom_dir, "custom")):
            if not folder.is_dir():
                continue
            for p in sorted(folder.glob("*.json")):
                try:
                    raw = json.loads(p.read_text(encoding="utf-8"))
                    clean = validate_profile(raw)
                    clean["source"] = source
                    profiles[clean["name"]] = clean
                except (OSError, ValueError) as exc:
                    LOG.warning("Skipping invalid app profile %s: %s", p, exc)
        items = [profiles[k] for k in sorted(profiles.keys())]
        cat_f = str(category or "").strip().lower()
        if cat_f and cat_f != "all":
            if cat_f == "custom":
                items = [p for p in items if p.get("source") == "custom"]
            else:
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
        return items

    def get_profile(self, name: str) -> dict[str, Any]:
        clean_name = validate_app_name(name)
        for folder, source in ((self.custom_dir, "custom"), (self.apps_dir, "builtin")):
            cand = folder / f"{clean_name}.json"
            if cand.is_file():
                raw = json.loads(cand.read_text(encoding="utf-8"))
                clean = validate_profile(raw)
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
            self.custom_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(prefix=f".{name}.", suffix=".tmp", dir=str(self.custom_dir))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    if hasattr(os, "fchmod"):
                        try:
                            os.fchmod(fh.fileno(), 0o600)
                        except OSError:
                            pass
                    fh.write(json.dumps(clean, indent=2) + "\n")
                os.replace(tmp, target)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        return {
            "valid": True,
            "saved": not dry_run,
            "dry_run": dry_run,
            "name": name,
            "path": f"apps/custom/{name}.json",
            "risk_level": "medium" if shadows_builtin and review["risk_level"] == "low" else review["risk_level"],
            "warnings": warnings,
            "summary": review["summary"],
            "profile": {**clean, "source": "custom"},
        }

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

ALLOW_FROM_FEATURE = "port_allow_from"  # advertised by workers in GET /health `service_features`
MAX_RELAY_SOURCES = 16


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

def select_node_for_app(
    profile: dict[str, Any],
    snapshots: list[Any],
    config: Any,
    *,
    target_node: str | None = None,
    target_tier: int | None = None,
    exclude_nodes: set[str] | None = None,
) -> tuple[Any, str, str]:
    """Select the optimal `(NodeSnapshot, adapter_name, placement_reason)` for deploying `profile`.

    Considers:
    - Quarantine, cordon & thermal gate status
    - Matching tier adapter (`tier3_docker`, `tier2_debian`, `tier1_termux`)
    - Available RAM after subtracting already-reserved managed services (`mem_available_mb - ram_reserved_mb >= min_ram_mb`)
    - `preferred_tiers` priority, thermal headroom, free RAM headroom, and low CPU load
    - Ports with `allow_from`: only `tier3_docker` on workers that advertise the `port_allow_from` feature
    """
    adapters = profile.get("adapters") or {}
    pref_tiers = list(profile.get("preferred_tiers") or [3, 2, 1])
    min_ram = int(profile.get("min_ram_mb") or 0)
    needs_guard = ports_need_guard(profile.get("ports"))
    quarantined = set(config.gateway.quarantined_nodes)
    excluded = set(exclude_nodes or set())

    scored: list[tuple[tuple[int, float, float, float], Any, str, str]] = []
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

        eff_tier, _pool = resolve_node_tier_and_pool(node, h)
        if target_tier is not None and eff_tier != target_tier:
            rejections.append(f"{node.id}: tier {eff_tier} != requested tier {target_tier}")
            continue

        # Determine compatible adapter for this node
        adapter = _TIER_TO_ADAPTER.get(eff_tier, "")
        tools = h.get("tools") if isinstance(h.get("tools"), dict) else {}
        if adapter not in adapters:
            # Allow Tier 3 nodes with Debian/Linux host to fall back to tier2_debian if declared
            if eff_tier == 3 and "tier2_debian" in adapters and not tools.get("docker"):
                adapter = "tier2_debian"
            else:
                rejections.append(f"{node.id}: tier {eff_tier} has no matching adapter (available: {', '.join(adapters)})")
                continue

        if adapter == "tier3_docker" and tools and tools.get("docker") is False:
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
        temp_c = float(h.get("temp_c")) if isinstance(h.get("temp_c"), (int, float)) else 32.0
        thermal_headroom = th_pol["block_temp_c"] - temp_c
        ram_headroom = float(eff_free_ram - min_ram)
        cpu_load = float(h.get("cpu_pct") or 0.0)
        svc_cnt = int(h.get("managed_services_count") or 0)

        # Lower tuple is better: preferred tier first, then thermal+RAM headroom, then lowest load
        score_key = (tier_rank, -round(thermal_headroom, 1), -ram_headroom, cpu_load + svc_cnt * 10.0)
        reason = (
            f"Tier {eff_tier} ({adapter}), {eff_free_ram} MB free RAM, "
            f"{temp_c:.1f}C (headroom {thermal_headroom:+.1f}C)"
        )
        scored.append((score_key, snap, adapter, reason))

    if not scored:
        detail = "; ".join(rejections[:8]) if rejections else "no online nodes"
        raise ValueError(f"No eligible node found for '{profile['name']}': {detail}")

    scored.sort(key=lambda item: item[0])
    _, best_snap, best_adapter, best_reason = scored[0]
    return best_snap, best_adapter, best_reason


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

    @staticmethod
    def _apps_state_path(config_path: Path | str | None = None) -> Path:
        from .config import DEFAULT_CONFIG_PATH

        cfg_p = Path(config_path) if config_path is not None else DEFAULT_CONFIG_PATH
        return cfg_p.parent / "apps_state.json"

    def load_apps_state(self, *, config_path: Path | str | None = None) -> dict[str, dict[str, Any]]:
        """Load Master-side non-secret deployed apps state from `config/apps_state.json`."""
        p = self._apps_state_path(config_path)
        if not p.is_file() or p.is_symlink():
            return {}
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                apps_obj = raw.get("apps") if isinstance(raw.get("apps"), dict) else raw
                return {str(k): dict(v) for k, v in apps_obj.items() if isinstance(v, dict)}
        except (OSError, ValueError):
            pass
        return {}

    def _save_apps_state(self, apps_map: dict[str, dict[str, Any]], *, config_path: Path | str | None = None) -> None:
        from .state_vault import _atomic_write_bytes

        p = self._apps_state_path(config_path)
        payload = {"schema_version": 1, "apps": apps_map}
        try:
            _atomic_write_bytes(p, (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
        except OSError as exc:
            LOG.debug("Could not persist apps_state.json at %s: %s", p, exc)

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
        config_path: Path | str | None = None,
    ) -> None:
        from .stack_sync import sanitize_env_for_export
        import time as _t

        cur = self.load_apps_state(config_path=config_path)
        cur[app_name] = {
            "app": app_name,
            "node_id": node_id,
            "adapter": adapter,
            "tier": tier,
            "env": sanitize_env_for_export(env_overrides),
            "expose": bool(expose),
            "ports": list(ports or []),
            "updated_at": int(_t.time()),
        }
        self._save_apps_state(cur, config_path=config_path)

    def _remove_app_state(self, app_name: str, *, config_path: Path | str | None = None) -> None:
        cur = self.load_apps_state(config_path=config_path)
        if app_name in cur:
            cur.pop(app_name, None)
            self._save_apps_state(cur, config_path=config_path)

    def _worker_request(
        self,
        node: NodeConfig,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        timeout_sec: float = 15.0,
        max_attempts: int = 2,
    ) -> tuple[int, dict[str, Any]]:
        """Send an authenticated Master -> Worker request via `controller.transport.control_endpoint`."""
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
                with _DIRECT_OPENER.open(req, timeout=per_try_timeout) as resp:
                    data = read_json_object_bounded(resp, _MAX_WORKER_SVC_RESP_BYTES, deadline_sec=per_try_timeout)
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
        return 503, {"error": last_err or "worker unreachable"}

    def list_deployed(
        self,
        *,
        node_ids: list[str] | None = None,
        timeout_sec: float | None = None,
    ) -> list[dict[str, Any]]:
        """Query `GET /services` across configured (or selected) nodes in parallel with bounded latency."""
        with self.controller.config_lock:
            all_nodes = list(self.controller.config.nodes)
            cfg_timeout = float(getattr(self.controller.config, "health_timeout_sec", 2.5) or 2.5)
        if node_ids is not None:
            wanted = {str(n).strip() for n in node_ids if str(n).strip()}
            nodes = [n for n in all_nodes if n.id in wanted]
        else:
            nodes = all_nodes
        if not nodes:
            return []

        eff_timeout = float(timeout_sec) if timeout_sec is not None else min(2.0, max(0.5, cfg_timeout))

        def _query(node: NodeConfig) -> list[dict[str, Any]]:
            code, data = self._worker_request(node, "GET", "/services", timeout_sec=eff_timeout)
            if code != 200 or not isinstance(data.get("services"), list):
                return []
            rows: list[dict[str, Any]] = []
            for s in data["services"]:
                if isinstance(s, dict):
                    rows.append({**s, "node_id": node.id, "node_host": self.controller.transport.data_host(node)})
            return rows

        out: list[dict[str, Any]] = []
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
        exclude_nodes: set[str] | None = None,
        expose: bool = True,
        ingress_manager: Any | None = None,
        save_config_fn: Any | None = None,
        start_ingress_listener: bool = True,
        config_path: Path | str | None = None,
        _stack_services: dict[str, str] | None = None,
        _visited_stacks: frozenset[str] | None = None,
    ) -> dict[str, Any]:
        """Deploy an `"app"` or ordered `"stack"` profile with smart placement and optional Ingress exposure.

        `allow_from` (IPs / CIDRs) replaces the source allowlist of every published port (for a stack:
        of every service that publishes one). Placements that cannot enforce it are refused.
        """
        profile = self.catalog.get_profile(profile_name)
        if ports_override is not None and profile["type"] == "app":
            profile = {**profile, "ports": validate_ports_spec(ports_override)}
        clean_allow = validate_allow_from(allow_from)
        clean_env_ov = validate_env_map(env_overrides)

        if profile["type"] == "stack":
            visited = _visited_stacks or frozenset()
            if profile["name"] in visited:
                raise ValueError(f"Circular stack dependency detected involving '{profile['name']}'")
            if len(visited) >= 4:
                raise ValueError(f"Stack nesting depth exceeded while deploying '{profile['name']}'")
            next_visited = visited | {profile["name"]}
            # Check every service's allowlist before deploying any, so an unenforceable one cannot
            # leave the stack half deployed.
            step_allow: dict[int, list[str]] = {}
            for idx, step in enumerate(profile["services"]):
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
            step_results: list[dict[str, Any]] = []
            stack_services: dict[str, str] = dict(_stack_services or {})
            all_ok = True
            for idx, step in enumerate(profile["services"]):
                merged_env = {**step.get("env", {}), **clean_env_ov}
                res = self.deploy(
                    step["app"],
                    target_node=step.get("node") or target_node,
                    target_tier=step.get("tier") or target_tier,
                    env_overrides=merged_env,
                    ports_override=step.get("ports"),
                    allow_from=step_allow.get(idx),
                    exclude_nodes=exclude_nodes,
                    expose=expose,
                    ingress_manager=ingress_manager,
                    save_config_fn=save_config_fn,
                    start_ingress_listener=start_ingress_listener,
                    config_path=config_path,
                    _stack_services=stack_services,
                    _visited_stacks=next_visited,
                )
                step_results.append(res)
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
                except Exception:
                    pass
            return {
                "ok": all_ok,
                "type": "stack",
                "name": profile["name"],
                "services": step_results,
            }

        profile = apply_allow_from_override(profile, clean_allow)
        guarded = ports_need_guard(profile.get("ports"))
        if guarded:
            check_allow_from_supported(profile, target_tier=target_tier)

        snapshots = self.controller.poll_health()
        with self.controller.config_lock:
            snap, adapter, reason = select_node_for_app(
                profile,
                snapshots,
                self.controller.config,
                target_node=target_node,
                target_tier=target_tier,
                exclude_nodes=exclude_nodes,
            )
            node = snap.node
            # Include Gateway proxy env vars automatically when Network Guard is ON
            from .gateway import build_worker_proxy_env
            proxy_env = build_worker_proxy_env(
                self.controller.config,
                node,
                port_override=self.controller.gateway_port_override,
            )

        services_env = self._build_services_env(_stack_services)
        ad_cfg = profile["adapters"].get(adapter) or {}
        adapter_env = ad_cfg.get("env") if isinstance(ad_cfg.get("env"), dict) else {}
        # Strict env precedence: services_env < env_defaults < adapter_cfg.env < user env_overrides < Network Guard proxy_env
        combined_env = {**services_env, **profile.get("env_defaults", {}), **adapter_env, **clean_env_ov}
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
        expose_warnings: list[str] = []
        relay_from: list[str] = []
        if guarded:
            # A guarded port admits the Master only when a Master ingress route (which enforces the
            # same allowlist) relays to it.
            if expose and ingress_manager is not None and any(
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

        code, resp = self._worker_request(node, "POST", "/services/deploy", payload=deploy_payload, timeout_sec=320.0)
        if code != 200 or not resp.get("deployed"):
            return {
                "ok": False,
                "type": "app",
                "name": profile["name"],
                "node_id": node.id,
                "adapter": adapter,
                "placement_reason": reason,
                "error": resp.get("error") or f"HTTP {code}",
            }

        if guarded:
            missing = unconfirmed_guards(profile, resp.get("service"))
            if missing:
                # Never leave a port running that should be restricted but is not confirmed to be.
                rm_code, rm_resp = self._worker_request(
                    node, "POST", f"/services/{profile['name']}/action", payload={"action": "remove"}, timeout_sec=60.0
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
        if expose and ingress_manager is not None:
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

        eff_tier = 3 if adapter == "tier3_docker" else (2 if adapter == "tier2_debian" else 1)
        if config_path is not None:
            self._record_app_state(
                profile["name"],
                node_id=node.id,
                adapter=adapter,
                tier=eff_tier,
                env_overrides=clean_env_ov,
                expose=expose,
                ports=profile.get("ports"),
                config_path=config_path,
            )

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
        }
        if guarded:
            svc_rec = resp.get("service") or {}
            result["port_guards"] = list(svc_rec.get("port_guards") or [])
            # Docker setups in which LAN hosts can bypass the guard (old Docker, iptables disabled).
            result["warnings"].extend(str(w) for w in svc_rec.get("guard_warnings") or [])
        if generated_secret_keys:
            result["generated_secrets"] = generated_secret_keys
            result["credentials_hint"] = (
                f"Generated credentials for {', '.join(generated_secret_keys)}. "
                f"Show them with `pc apps credentials {profile['name']}` on the Master "
                "or the Login button in Apps & Stacks."
            )
        return result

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
        with self.controller.config_lock:
            return self.controller.config.get_node(str(matches[0]["node_id"]))

    def service_action(
        self,
        app_name: str,
        action: str,
        *,
        node_id: str | None = None,
        purge_data: bool = False,
        ingress_manager: Any | None = None,
        save_config_fn: Any | None = None,
        config_path: Path | str | None = None,
    ) -> dict[str, Any]:
        clean_name = validate_app_name(app_name)
        node = self._find_service_node(clean_name, node_id=node_id)
        code, resp = self._worker_request(
            node,
            "POST",
            f"/services/{clean_name}/action",
            payload={"action": action, "purge_data": bool(purge_data)},
            timeout_sec=30.0,
        )
        if code != 200 or not resp.get("ok"):
            return {"ok": False, "node_id": node.id, "name": clean_name, "error": resp.get("error") or f"HTTP {code}"}
        if action == "remove":
            if ingress_manager is not None:
                try:
                    ingress_manager.unexpose_for_app(clean_name, save_fn=save_config_fn)
                except Exception as exc:
                    LOG.warning("Failed cleaning up ingress routes for removed app '%s': %s", clean_name, exc)
            if config_path is not None:
                self._remove_app_state(clean_name, config_path=config_path)
        return {"ok": True, "node_id": node.id, "name": clean_name, **resp}

    def move_app(
        self,
        app_name: str,
        *,
        from_node: str | None = None,
        target_node: str | None = None,
        target_tier: int | None = None,
        dry_run: bool = False,
        purge_source: bool = False,
        config_path: Path | str | None = None,
        ingress_manager: Any | None = None,
        save_config_fn: Any | None = None,
        ports_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Migrate a managed app to another eligible uncordoned node cleanly (deploy new -> re-point Ingress -> stop old).

        The ports recorded at deploy time are kept when they carry an allow_from, unless
        `ports_override` names the ports to use instead.
        """
        clean_name = validate_app_name(app_name)
        profile = self.catalog.get_profile(clean_name)
        if profile["type"] != "app":
            raise ValueError(f"'{clean_name}' is a stack; move individual apps instead")

        src_id = from_node
        state_map = self.load_apps_state(config_path=config_path)
        rec = state_map.get(clean_name) or {}
        if not src_id:
            if rec.get("node_id"):
                src_id = str(rec["node_id"])
            else:
                src_node_obj = self._find_service_node(clean_name)
                src_id = src_node_obj.id

        if target_node and target_node == src_id:
            raise ValueError(f"App '{clean_name}' is already on node '{src_id}'")

        # Keep the deployed ports when they carry an allow_from (from --allow-from or a stack step):
        # a migration must never drop a source allowlist.
        saved_ports = rec.get("ports") if isinstance(rec.get("ports"), list) else None
        if ports_override is not None:
            keep_ports: list[dict[str, Any]] | None = validate_ports_spec(ports_override)
        else:
            keep_ports = validate_ports_spec(saved_ports) if saved_ports and ports_need_guard(saved_ports) else None
        if keep_ports is not None:
            profile = {**profile, "ports": keep_ports}
            check_allow_from_supported(profile, target_tier=target_tier)

        # Select best destination node excluding `src_id` (and skipping cordoned/quarantined/hot nodes)
        snapshots = self.controller.poll_health()
        with self.controller.config_lock:
            dest_snap, dest_adapter, reason = select_node_for_app(
                profile,
                snapshots,
                self.controller.config,
                target_node=target_node,
                target_tier=target_tier,
                exclude_nodes={src_id},
            )
        dest_id = dest_snap.node.id
        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "app": clean_name,
                "from_node": src_id,
                "to_node": dest_id,
                "adapter": dest_adapter,
                "placement_reason": reason,
            }

        saved_env = rec.get("env") if isinstance(rec.get("env"), dict) else {}
        saved_expose = bool(rec.get("expose", True))
        dep_res = self.deploy(
            clean_name,
            target_node=dest_id,
            target_tier=target_tier,
            env_overrides=saved_env,
            ports_override=keep_ports,
            exclude_nodes={src_id},
            expose=saved_expose,
            ingress_manager=ingress_manager,
            save_config_fn=save_config_fn,
            config_path=config_path,
        )
        if not dep_res.get("ok"):
            return {
                "ok": False,
                "app": clean_name,
                "from_node": src_id,
                "to_node": dest_id,
                "error": dep_res.get("error") or "destination deploy failed",
            }

        # Stop/remove old service instance on source node AFTER destination is live (keeps old data unless purge_source=True)
        src_cleanup: dict[str, Any] = {"ok": True}
        try:
            src_cleanup = self.service_action(
                clean_name,
                "remove",
                node_id=src_id,
                purge_data=purge_source,
                ingress_manager=None,  # Ingress already re-pointed to destination!
                config_path=None,
            )
        except Exception as exc:
            src_cleanup = {"ok": False, "error": str(exc)}

        return {
            "ok": True,
            "app": clean_name,
            "from_node": src_id,
            "to_node": dest_id,
            "adapter": dep_res.get("adapter"),
            "placement_reason": reason,
            "source_cleanup": src_cleanup,
        }

    def audit_containers(self) -> dict[str, Any]:
        """Query `GET /services/audit` across all configured cluster nodes in parallel."""
        with self.controller.config_lock:
            nodes = list(self.controller.config.nodes)
        if not nodes:
            return {"nodes": [], "containers_checked": 0, "flagged_count": 0}

        def _query(node: NodeConfig) -> dict[str, Any]:
            code, data = self._worker_request(node, "GET", "/services/audit", timeout_sec=8.0)
            if code != 200:
                return {"node_id": node.id, "online": False, "containers_checked": 0, "flagged_count": 0, "containers": []}
            return {"online": True, **data}

        rows: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(nodes))) as pool:
            for r in pool.map(_query, nodes):
                rows.append(r)
        return {
            "nodes": rows,
            "containers_checked": sum(int(r.get("containers_checked") or 0) for r in rows),
            "flagged_count": sum(int(r.get("flagged_count") or 0) for r in rows),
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
