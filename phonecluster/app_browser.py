"""Browse, search and explain app/stack profiles (`pc apps`, `pc apps info`, dashboard Deploy tab).

Pure functions over validated profiles from `AppCatalog`, so the CLI and the dashboard show the
same information. Nothing here deploys anything or reveals generated passwords. Stdlib only.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable, Iterable

from .apps import VALID_APP_CATEGORIES
from .appsecrets import _USERNAME_KEY_RE, _looks_like_username, collect_secret_refs, profile_secret_env

CATEGORY_LABELS: dict[str, str] = {
    "embedded": "Computer Eng / Embedded",
    "printfarm": "Print Farm & AI Monitoring",
    "mechatronics": "Mechatronics & Robotics",
    "materials": "Materials & Physics",
    "electrical": "Electrical & Electronics",
    "ai": "Local AI & LLM",
    "it": "IT, Networking & DevOps",
    "homelab": "Homelab & Smart Home",
    "gaming": "Gaming Servers",
    "compute": "Distributed Compute",
    "custom": "Your Custom Profiles",
}

TIER_LABELS: dict[int, str] = {
    3: "Tier 3 - Docker container",
    2: "Tier 2 - Debian (chroot) service",
    1: "Tier 1 - Termux process",
}
_TIER_ADAPTERS = {3: "tier3_docker", 2: "tier2_debian", 1: "tier1_termux"}


def category_label(cat: str) -> str:
    return CATEGORY_LABELS.get(cat, cat.title())


def profile_kind(p: dict[str, Any]) -> str:
    """'stack', 'toolchain' or 'app' (what the user deploys)."""
    if p.get("type") == "stack":
        return "stack"
    return "toolchain" if p.get("mode") == "toolchain" else "app"


def port_label(pt: dict[str, Any]) -> str:
    return f"{str(pt.get('proto') or 'tcp').upper()} {pt.get('expose') or pt.get('internal')}"


def _haystack(p: dict[str, Any]) -> str:
    return " ".join(
        [
            str(p.get("name") or ""),
            str(p.get("description") or ""),
            str(p.get("category") or ""),
            str(p.get("mode") or ""),
            str(p.get("hardware_notes") or ""),
            " ".join(str(t) for t in (p.get("tags") or [])),
            " ".join(str(s.get("app") or "") for s in (p.get("services") or []) if isinstance(s, dict)),
        ]
    ).lower()


def filter_profiles(
    profiles: Iterable[dict[str, Any]],
    *,
    query: str = "",
    category: str = "",
    tag: str = "",
    kind: str = "",
) -> list[dict[str, Any]]:
    """Filter and rank profiles. Every word of `query` must match; name and tag hits rank first."""
    words = [w for w in str(query or "").lower().split() if w]
    cat = str(category or "").strip().lower()
    want_tag = str(tag or "").strip().lower().lstrip("#")
    want_kind = str(kind or "").strip().lower()
    ranked: list[tuple[int, str, dict[str, Any]]] = []
    for p in profiles:
        if cat and cat != "all":
            if cat == "custom":
                if p.get("source") != "custom":
                    continue
            elif p.get("category") != cat:
                continue
        tags = [str(t).lower() for t in (p.get("tags") or [])]
        if want_tag and want_tag not in tags:
            continue
        if want_kind and want_kind != "all" and profile_kind(p) != want_kind:
            continue
        score = 0
        if words:
            hay = _haystack(p)
            if not all(w in hay for w in words):
                continue
            name = str(p.get("name") or "").lower()
            for w in words:
                if name == w:
                    score -= 100
                elif name.startswith(w):
                    score -= 30
                elif w in name:
                    score -= 20
                if w in tags:
                    score -= 10
        ranked.append((score, str(p.get("name") or ""), p))
    ranked.sort(key=lambda item: (item[0], item[1]))
    return [p for _, _, p in ranked]


def category_summary(profiles: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Categories in catalog order with counts and their most common tags."""
    counts: Counter[str] = Counter()
    tags_by_cat: dict[str, Counter[str]] = {}
    custom = 0
    for p in profiles:
        cat = str(p.get("category") or "it")
        counts[cat] += 1
        tags_by_cat.setdefault(cat, Counter()).update(str(t) for t in (p.get("tags") or []))
        if p.get("source") == "custom":
            custom += 1
    order = [c for c in VALID_APP_CATEGORIES if c in counts] + sorted(c for c in counts if c not in VALID_APP_CATEGORIES)
    out = [
        {
            "category": c,
            "label": category_label(c),
            "count": counts[c],
            "top_tags": [t for t, _ in tags_by_cat.get(c, Counter()).most_common(5)],
        }
        for c in order
    ]
    if custom:
        out.append({"category": "custom", "label": category_label("custom"), "count": custom, "top_tags": []})
    return out


def tag_counts(profiles: Iterable[dict[str, Any]], limit: int = 0) -> list[tuple[str, int]]:
    counter: Counter[str] = Counter()
    for p in profiles:
        counter.update(str(t) for t in (p.get("tags") or []))
    items = sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    return items[:limit] if limit > 0 else items


def _tier_detail(adapter: str, cfg: dict[str, Any]) -> str:
    if adapter == "tier3_docker":
        return f"image {cfg.get('image') or '?'}"
    if adapter == "tier2_debian":
        pkgs = list(cfg.get("apt") or []) + list(cfg.get("pip") or [])
        if pkgs:
            shown = ", ".join(str(x) for x in pkgs[:6]) + (" ..." if len(pkgs) > 6 else "")
            return f"Debian packages: {shown}"
        return "installer script" if cfg.get("install_script") else "Debian service"
    if adapter == "tier1_termux":
        pkgs = list(cfg.get("pkg") or [])
        return f"Termux packages: {', '.join(str(x) for x in pkgs[:6])}" if pkgs else "Termux process"
    return ""


def app_credentials(profile: dict[str, Any]) -> list[dict[str, str]]:
    """Env keys that get generated per-cluster secrets (or fixed user names). Never values of secrets."""
    name = str(profile.get("name") or "")
    env = profile_secret_env(profile)
    refs = collect_secret_refs(name, env)
    out: list[dict[str, str]] = []
    for key in sorted(env):
        if key in refs:
            out.append({"app": name, "env": key, "kind": "generated"})
        elif _USERNAME_KEY_RE.search(key) and _looks_like_username(env[key]):
            out.append({"app": name, "env": key, "kind": "username", "value": env[key]})
    return out


def _app_facts(p: dict[str, Any]) -> dict[str, Any]:
    adapters = p.get("adapters") if isinstance(p.get("adapters"), dict) else {}
    pref = [int(t) for t in (p.get("preferred_tiers") or []) if t in (1, 2, 3)]
    tiers: list[dict[str, Any]] = []
    for t in pref + [t for t in (3, 2, 1) if t not in pref]:
        adapter = _TIER_ADAPTERS[t]
        if adapter not in adapters:
            continue
        tiers.append(
            {
                "tier": t,
                "adapter": adapter,
                "label": TIER_LABELS[t],
                "detail": _tier_detail(adapter, adapters.get(adapter) or {})
                + ("; also Podman on a rooted Tier 2 phone when no Tier 3 phone fits"
                   if adapter == "tier3_docker" and "tier2_debian" not in adapters else ""),
                "preferred": t in pref,
            }
        )
    ports = [
        {
            "proto": str(pt.get("proto") or "tcp"),
            "internal": pt.get("internal"),
            "expose": pt.get("expose") or pt.get("internal"),
            "allow_from": list(pt.get("allow_from") or []),
        }
        for pt in (p.get("ports") or [])
        if isinstance(pt, dict)
    ]
    return {
        "tiers": tiers,
        "ports": ports,
        "min_ram_mb": int(p.get("min_ram_mb") or 0),
        "max_ram_mb": int(p.get("max_ram_mb") or 0),
        "max_cpus": p.get("max_cpus"),
        "thermal_pausable": bool(p.get("thermal_pausable")),
        "persistent_dir": str(p.get("persistent_dir") or ""),
        "arches": list(p.get("arches") or ([p["arch"]] if p.get("arch") else [])),
        "opt_in": bool(p.get("opt_in")),
        "require_cluster_login": bool(p.get("require_cluster_login")),
    }


def build_app_info(
    profile: dict[str, Any],
    *,
    get_profile: Callable[[str], dict[str, Any]],
    placement: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Everything `pc apps info` shows: ports, tiers, generated logins and what deploy will do."""
    name = str(profile.get("name") or "")
    kind = profile_kind(profile)
    info: dict[str, Any] = {
        "name": name,
        "type": profile.get("type") or "app",
        "kind": kind,
        "category": profile.get("category") or "it",
        "category_label": category_label(str(profile.get("category") or "it")),
        "source": profile.get("source") or "builtin",
        "tags": list(profile.get("tags") or []),
        "description": str(profile.get("description") or ""),
        "hardware_notes": str(profile.get("hardware_notes") or ""),
        "deploy_command": f"pc apps deploy {name}",
    }
    credentials: list[dict[str, str]] = []
    steps: list[str] = []
    if kind == "stack":
        members: list[dict[str, Any]] = []
        for step in profile.get("services") or []:
            app_name = str(step.get("app") or "")
            try:
                member = get_profile(app_name)
            except (KeyError, ValueError) as exc:
                members.append({"app": app_name, "error": str(exc)})
                continue
            facts = _app_facts(member) if member.get("type") == "app" else {"tiers": [], "ports": []}
            if member.get("type") == "app":
                credentials.extend(app_credentials(member))
            members.append(
                {
                    "app": app_name,
                    "description": str(member.get("description") or ""),
                    "pinned_node": step.get("node"),
                    "pinned_tier": step.get("tier"),
                    "tiers": [t["tier"] for t in facts["tiers"]],
                    "ports": facts["ports"],
                    "min_ram_mb": facts.get("min_ram_mb", 0),
                }
            )
        info["services"] = members
        info["ports"] = [dict(pt, app=m["app"]) for m in members for pt in m.get("ports") or []]
        order = " -> ".join(m["app"] for m in members)
        steps.append(f"Deploy {len(members)} services in order: {order}.")
        steps.append("Each service is placed on its own best phone (free RAM, temperature, preferred tier).")
    else:
        facts = _app_facts(profile)
        info.update(facts)
        credentials.extend(app_credentials(profile))
        if facts["tiers"]:
            first = facts["tiers"][0]
            others = ", ".join(f"Tier {t['tier']}" for t in facts["tiers"][1:])
            steps.append(
                f"Pick the best phone with at least {facts['min_ram_mb']} MB free RAM that is not too hot, "
                f"preferring Tier {first['tier']}" + (f" (falls back to {others})." if others else ".")
            )
            steps.append(f"Install it there: {first['detail']}" + (" (and the matching setup on other tiers)." if others else "."))
        else:
            steps.append("This profile has no tier adapters, so it cannot be deployed.")
        if facts["persistent_dir"]:
            steps.append(f"Keep its data in the app data folder '{facts['persistent_dir']}' on that phone (kept on remove).")
        if facts["ports"]:
            plist = ", ".join(port_label(pt) for pt in facts["ports"])
            steps.append(f"Open {plist} and publish the same port(s) on the Master (skip with --no-expose).")
        steps.append(
            "Supervise it: restart on crash"
            + (", pause it while the phone is too hot." if facts["thermal_pausable"] else ".")
        )
    generated = [c for c in credentials if c["kind"] == "generated"]
    if generated:
        keys = ", ".join(sorted({c["env"] for c in generated}))
        steps.append(f"Generate cluster-unique logins ({keys}). Show them with: pc apps credentials {name}")
        info["credentials_command"] = f"pc apps credentials {name}"
    info["credentials"] = credentials
    info["steps"] = steps
    info["placement"] = placement
    return info


def render_profile_rows(profiles: list[dict[str, Any]], width: int = 100) -> list[str]:
    """One compact line per profile: NAME KIND TIERS RAM PORTS [TH-PAUSE] description (fits `width`).

    TH-PAUSE marks apps that pause automatically while their phone is too hot.
    """
    if not profiles:
        return []
    name_w = max(len(str(p.get("name") or "")) for p in profiles)  # never cut names: people copy them
    lines: list[str] = []
    for p in profiles:
        kind = profile_kind(p)
        if kind == "stack":
            tiers = f"{len(p.get('services') or [])} svc"
            ram = ""
            ports = ""
        else:
            tiers = "/".join(f"T{t}" for t in (p.get("preferred_tiers") or []))
            ram = f"{int(p.get('min_ram_mb') or 0)}M"
            ports = ",".join(str(pt.get("expose") or pt.get("internal")) for pt in (p.get("ports") or []))
        heat = "TH-PAUSE" if p.get("thermal_pausable") else ""
        head = f"{str(p.get('name') or ''):<{name_w}}  {kind:<9} {tiers:<8} {ram:>5}  {ports[:13]:<13} {heat:<8} "
        room = max(10, width - len(head))
        desc = str(p.get("description") or "")
        if len(desc) > room:
            desc = desc[: room - 1].rstrip() + "…"
        lines.append(head + desc)
    return lines


def render_app_info(info: dict[str, Any]) -> list[str]:
    """Plain-text `pc apps info` output."""
    out: list[str] = []
    title = f"{info['name']} ({info['kind']}, {info['category_label']})"
    out.append(title)
    out.append("=" * min(len(title), 78))
    if info["description"]:
        out.append(info["description"])
    if info["hardware_notes"]:
        out.append(f"Hardware: {info['hardware_notes']}")
    if info["tags"]:
        out.append("Tags: " + " ".join(f"#{t}" for t in info["tags"]))
    if info["source"] == "custom":
        out.append("Source: your custom profile (apps/custom/)")
    out.append("")
    if info["kind"] == "stack":
        out.append("Services:")
        for m in info.get("services") or []:
            if m.get("error"):
                out.append(f"  - {m['app']}: {m['error']}")
                continue
            ports = ", ".join(port_label(pt) for pt in m.get("ports") or []) or "no ports"
            tiers = "/".join(f"T{t}" for t in m.get("tiers") or []) or "-"
            pin = f", pinned to {m['pinned_node']}" if m.get("pinned_node") else (
                f", pinned to Tier {m['pinned_tier']}" if m.get("pinned_tier") else ""
            )
            out.append(f"  - {m['app']:<24} {tiers:<9} {ports}{pin}")
    else:
        out.append("Runs on:")
        for t in info.get("tiers") or []:
            mark = "preferred" if t["preferred"] else "fallback"
            out.append(f"  - {t['label']} ({mark}): {t['detail']}")
        if not info.get("tiers"):
            out.append("  - (no tier adapters)")
        res = f"Needs:   {info['min_ram_mb']} MB RAM"
        if info.get("max_ram_mb"):
            res += f" (capped at {info['max_ram_mb']} MB)"
        if info.get("max_cpus"):
            res += f", up to {info['max_cpus']} CPU"
        if info.get("arches"):
            res += f", {'/'.join(info['arches'])}"
        out.append(res)
        if info.get("ports"):
            plist = []
            for pt in info["ports"]:
                txt = port_label(pt)
                if pt.get("internal") and pt.get("internal") != pt.get("expose"):
                    txt += f" (inside: {pt['internal']})"
                if pt.get("allow_from"):
                    txt += f" only from {', '.join(pt['allow_from'])}"
                plist.append(txt)
            out.append("Ports:   " + "; ".join(plist))
        else:
            out.append("Ports:   none")
        if info.get("thermal_pausable"):
            out.append("Heat:    pauses automatically when the phone gets too hot")
    creds = info.get("credentials") or []
    if creds:
        out.append("Logins:  " + ", ".join(
            f"{c['env']}={c['value']}" if c["kind"] == "username" else f"{c['env']} (generated)"
            for c in creds
        ) + (f"  -> {info['credentials_command']}" if info.get("credentials_command") else ""))
    else:
        out.append("Logins:  none generated")
    out.append("")
    out.append("What `deploy` will do:")
    for idx, step in enumerate(info.get("steps") or [], 1):
        out.append(f"  {idx}. {step}")
    placement = info.get("placement")
    if placement is not None:
        out.append("")
        out.append("Placement right now:")
        if not placement:
            out.append("  (no phones checked)")
        for pl in placement:
            if pl.get("error"):
                out.append(f"  - {pl['app']}: cannot place: {pl['error']}")
            else:
                out.append(f"  - {pl['app']} -> {pl['node_id']} ({pl['adapter']}): {pl['reason']}")
    out.append("")
    out.append(f"Deploy:  {info['deploy_command']}   (options: --node ID, --tier N, --env KEY=VALUE, --no-expose)")
    return out


def summarize_deploy(res: dict[str, Any], master_host: str = "") -> tuple[list[str], list[str]]:
    """Short deploy output: (stdout lines, stderr warning lines)."""
    out: list[str] = []
    warn: list[str] = []
    name = str(res.get("name") or "")
    host = master_host or "<master-ip>"

    def _routes(entry: dict[str, Any]) -> list[str]:
        lines = []
        for rt in entry.get("ingress_routes") or []:
            proto = str(rt.get("proto") or "tcp").upper()
            only = f" (only from {', '.join(rt['allow_from'])})" if rt.get("allow_from") else ""
            lines.append(f"{proto} {host}:{rt.get('listen_port')} -> {rt.get('target_node')}:{rt.get('target_port')}{only}")
        return lines

    if res.get("type") == "stack":
        services = [s for s in res.get("services") or [] if isinstance(s, dict)]
        ok_count = sum(1 for s in services if s.get("ok"))
        head = "Deployed" if res.get("ok") else "Stack deploy stopped"
        out.append(f"{head} stack '{name}': {ok_count}/{len(services)} services running.")
        for s in services:
            state = "ok" if s.get("ok") else f"FAILED: {s.get('error')}"
            out.append(f"  {str(s.get('name') or '?'):<24} {s.get('node_id', '?')} ({s.get('adapter', '-')}) {state}")
            for r in _routes(s):
                out.append(f"      open {r}")
            warn.extend(f"{s.get('name')}: {w}" for w in s.get("warnings") or [])
        if any(s.get("generated_secrets") for s in services):
            out.append(f"  Logins: pc apps credentials {name}")
        return out, warn

    if not res.get("ok"):
        return [], [f"Deploy failed for '{name}': {res.get('error')}"]
    tier_txt = {"tier3_docker": "Docker", "tier2_debian": "Debian", "tier1_termux": "Termux"}.get(
        str(res.get("adapter") or ""), str(res.get("adapter") or "")
    )
    out.append(f"Deployed '{name}' on {res.get('node_id')} ({tier_txt}).")
    if res.get("placement_reason"):
        out.append(f"  Why:    {res['placement_reason']}")
    for r in _routes(res):
        out.append(f"  Open:   {r}")
    if res.get("generated_secrets") or res.get("credentials_hint"):
        out.append(f"  Login:  pc apps credentials {name}")
    out.append(f"  Logs:   pc apps logs {name}")
    warn.extend(str(w) for w in res.get("warnings") or [])
    return out, warn
