"""Stack Dependency Ordering & Anti-Affinity Placement Primitives.

Provides:
- `validate_depends_on_health` & `validate_anti_affinity`: strict app-name validation
  (`^[a-z0-9][a-z0-9_-]{0,47}$`), max 16 entries, deduplication, and self-reference rejection.
- `topological_deploy_order`: deterministic Kahn topological sort for stack services
  respecting `depends_on_health`, with explicit cycle path detection and rejection.
- `wait_for_dependencies_healthy`: polls TCP/HTTP health probes for every dependency
  before starting the dependent service (injectable `now_fn` / `sleep_fn` for tests).
- `apply_anti_affinity_filter` & `anti_affinity_excluded_nodes`: hard (or optional soft)
  node separation for redundant pairs (honoring symmetric rules AND `pending_move`
  destinations to preserve two-step move semantics).

Zero external dependencies (Python 3.9+ stdlib only). Non-root safe (unprivileged).
"""

from __future__ import annotations

import heapq
import math
import time
from collections.abc import Mapping
from typing import Any, Callable

from .config import validate_app_name

MAX_SCHEDULING_RULE_ENTRIES = 16


# ---------------------------------------------------------------------------
# Strict Rule Validators
# ---------------------------------------------------------------------------

def _validate_app_ref_list(
    raw: Any,
    *,
    field_name: str,
    app_name: str = "",
) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{field_name} must be a list of app names (got {type(raw).__name__})")
    if len(raw) > MAX_SCHEDULING_RULE_ENTRIES:
        raise ValueError(
            f"{field_name} accepts at most {MAX_SCHEDULING_RULE_ENTRIES} entries (got {len(raw)})"
        )
    clean_self = validate_app_name(app_name) if app_name else ""
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError(f"{field_name} entries must be app name strings (got {item!r})")
        clean = validate_app_name(item)
        if clean_self and clean == clean_self:
            raise ValueError(f"{field_name} cannot reference itself ('{clean_self}')")
        if clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def validate_depends_on_health(raw: Any, *, app_name: str = "") -> list[str]:
    """Validate `depends_on_health` app list (max 16 valid app names, no self-reference)."""
    return _validate_app_ref_list(raw, field_name="depends_on_health", app_name=app_name)


def validate_anti_affinity(raw: Any, *, app_name: str = "") -> list[str]:
    """Validate `anti_affinity` peer app list (max 16 valid app names, no self-reference)."""
    return _validate_app_ref_list(raw, field_name="anti_affinity", app_name=app_name)


# ---------------------------------------------------------------------------
# Topological Deploy Ordering & Cycle Detection
# ---------------------------------------------------------------------------

def _step_app_name(step: Mapping[str, Any]) -> str:
    raw = step.get("app") if "app" in step else step.get("name")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Stack service step must define a valid 'app' name (got {step!r})")
    return validate_app_name(raw)


def _find_dependency_cycle(nodes: list[str], deps_map: dict[str, list[str]]) -> list[str]:
    """Find a concrete cycle `[a, b, ..., a]` inside `deps_map` for clear error messages."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    pos: dict[str, int] = {}

    def _dfs(u: str) -> list[str] | None:
        state[u] = 1
        pos[u] = len(stack)
        stack.append(u)
        for v in deps_map.get(u, []):
            st = state.get(v, 0)
            if st == 1:
                return stack[pos[v] :] + [v]
            if st == 0:
                cyc = _dfs(v)
                if cyc:
                    return cyc
        stack.pop()
        pos.pop(u, None)
        state[u] = 2
        return None

    for n in nodes:
        if state.get(n, 0) == 0:
            cyc = _dfs(n)
            if cyc:
                return cyc
    return []


def topological_deploy_order(
    services: list[dict[str, Any]],
    catalog: Any = None,
) -> list[dict[str, Any]]:
    """Order stack service definitions respecting `depends_on_health` (rejects cycles).

    Preserves original declaration order as a tie-breaker among ready services.
    """
    if not isinstance(services, list):
        raise ValueError("services must be a list of service dicts")
    if not services:
        return []

    indexed_steps: list[tuple[int, str, dict[str, Any]]] = []
    name_to_idx: dict[str, int] = {}
    for idx, step in enumerate(services):
        if not isinstance(step, dict):
            raise ValueError(f"Stack service step #{idx} must be a JSON object")
        app = _step_app_name(step)
        if app in name_to_idx:
            raise ValueError(f"Duplicate service '{app}' in stack deployment definition")
        name_to_idx[app] = idx
        indexed_steps.append((idx, app, step))

    # Collect merged dependencies (step-level + optional catalog profile-level)
    deps_by_app: dict[str, list[str]] = {}
    for _idx, app, step in indexed_steps:
        step_deps = validate_depends_on_health(step.get("depends_on_health"), app_name=app)
        prof_deps: list[str] = []
        if catalog is not None and callable(getattr(catalog, "get_profile", None)):
            try:
                prof = catalog.get_profile(app)
                if isinstance(prof, Mapping) and prof.get("depends_on_health") is not None:
                    prof_deps = validate_depends_on_health(prof.get("depends_on_health"), app_name=app)
            except (KeyError, ValueError):
                prof_deps = []
        merged: list[str] = []
        for dep in prof_deps + step_deps:
            if dep not in merged:
                merged.append(dep)
        deps_by_app[app] = merged

    # Build in-stack adjacency: dep -> dependents
    dependents: dict[str, list[str]] = {app: [] for _, app, _ in indexed_steps}
    in_degree: dict[str, int] = {app: 0 for _, app, _ in indexed_steps}
    in_stack_deps: dict[str, list[str]] = {}

    for _idx, app, _step in indexed_steps:
        local_deps = [d for d in deps_by_app[app] if d in name_to_idx]
        in_stack_deps[app] = local_deps
        for dep in local_deps:
            dependents[dep].append(app)
            in_degree[app] += 1

    # Min-heap keyed by original declaration index for deterministic ordering
    ready_heap: list[tuple[int, str]] = [
        (idx, app) for idx, app, _ in indexed_steps if in_degree[app] == 0
    ]
    heapq.heapify(ready_heap)

    ordered: list[dict[str, Any]] = []
    step_by_app = {app: step for _, app, step in indexed_steps}

    while ready_heap:
        _orig_idx, app = heapq.heappop(ready_heap)
        ordered.append(step_by_app[app])
        for child in dependents[app]:
            in_degree[child] -= 1
            if in_degree[child] == 0:
                heapq.heappush(ready_heap, (name_to_idx[child], child))

    if len(ordered) != len(indexed_steps):
        remaining = [app for _, app, _ in indexed_steps if in_degree[app] > 0]
        cycle = _find_dependency_cycle(remaining, in_stack_deps)
        if cycle:
            cycle_str = " -> ".join(cycle)
            raise ValueError(f"Circular depends_on_health dependency detected: {cycle_str}")
        raise ValueError(
            f"Circular depends_on_health dependency detected involving: {', '.join(remaining)}"
        )

    return ordered


# ---------------------------------------------------------------------------
# Dependency Healthcheck Waiter
# ---------------------------------------------------------------------------

def _interpret_probe_result(res: Any) -> tuple[bool, str]:
    if isinstance(res, bool):
        return res, ("healthy" if res else "unhealthy")
    if isinstance(res, Mapping):
        for key in ("ok", "healthy", "reachable"):
            if key in res:
                ok = bool(res[key])
                detail = str(res.get("detail") or res.get("error") or ("healthy" if ok else "unhealthy"))
                return ok, detail
    ok = bool(res)
    return ok, ("healthy" if ok else "unhealthy")


def wait_for_dependencies_healthy(
    deps: list[str],
    *,
    probe_fn: Callable[[str], Any],
    timeout_sec: float = 30.0,
    poll_interval: float = 0.5,
    sleep_fn: Callable[[float], None] | None = None,
    now_fn: Callable[[], float] | None = None,
) -> dict[str, Any]:
    """Wait until every app in `deps` passes its TCP/HTTP health probe or timeout expires."""
    clean_deps = validate_depends_on_health(deps)
    if not clean_deps:
        return {
            "ok": True,
            "ready": [],
            "unhealthy": [],
            "details": {},
            "elapsed_sec": 0.0,
            "attempts": 0,
        }
    if not callable(probe_fn):
        raise ValueError("probe_fn must be callable")
    if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)) or not math.isfinite(float(timeout_sec)) or float(timeout_sec) < 0:
        raise ValueError("timeout_sec must be a finite non-negative number")
    if isinstance(poll_interval, bool) or not isinstance(poll_interval, (int, float)) or not math.isfinite(float(poll_interval)) or float(poll_interval) <= 0:
        raise ValueError("poll_interval must be a finite positive number")

    clock = now_fn or time.monotonic
    sleeper = sleep_fn or time.sleep
    start = float(clock())
    deadline = start + float(timeout_sec)

    ready: set[str] = set()
    details: dict[str, str] = {}
    attempts = 0

    while True:
        attempts += 1
        for dep in clean_deps:
            if dep in ready:
                continue
            try:
                ok, detail = _interpret_probe_result(probe_fn(dep))
            except Exception as exc:
                ok, detail = False, str(exc)
            details[dep] = detail
            if ok:
                ready.add(dep)

        unhealthy = [d for d in clean_deps if d not in ready]
        now_t = float(clock())
        if not unhealthy:
            return {
                "ok": True,
                "ready": sorted(ready),
                "unhealthy": [],
                "details": details,
                "elapsed_sec": round(max(0.0, now_t - start), 3),
                "attempts": attempts,
            }
        remaining = deadline - now_t
        if remaining <= 0:
            return {
                "ok": False,
                "ready": sorted(ready),
                "unhealthy": sorted(unhealthy),
                "details": details,
                "elapsed_sec": round(max(0.0, now_t - start), 3),
                "attempts": attempts,
            }
        sleeper(min(float(poll_interval), remaining))


# ---------------------------------------------------------------------------
# Anti-Affinity Node Filtering (Deploy & Two-Step Move Aware)
# ---------------------------------------------------------------------------

def _candidate_node_id(candidate: Any) -> str:
    if isinstance(candidate, str):
        return candidate
    if isinstance(candidate, Mapping):
        return str(candidate.get("node_id") or candidate.get("id") or "")
    node = getattr(candidate, "node", None)
    if node is not None and hasattr(node, "id"):
        return str(node.id)
    if hasattr(candidate, "id"):
        return str(candidate.id)
    return ""


def _iter_deployed_records(
    deployed_services: list[dict[str, Any]] | Mapping[str, Any] | None,
) -> list[tuple[str, Mapping[str, Any]]]:
    if not deployed_services:
        return []
    out: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(deployed_services, Mapping):
        for app_name, rec in sorted(deployed_services.items()):
            if isinstance(rec, Mapping):
                out.append((str(app_name), rec))
    else:
        for rec in deployed_services:
            if not isinstance(rec, Mapping):
                continue
            name = str(rec.get("name") or rec.get("app") or "").strip()
            if name:
                out.append((name, rec))
    return out


def anti_affinity_excluded_nodes(
    app_name: str,
    anti_affinity: list[str] | None,
    deployed_services: list[dict[str, Any]] | Mapping[str, Any] | None,
) -> tuple[set[str], dict[str, list[str]]]:
    """Compute `{conflicting_node_ids}` and `{node_id: [peer_apps]}` for `app_name`.

    Checks BOTH direct (`peer in anti_affinity`) and symmetric (`app_name in peer.anti_affinity`)
    rules, and also treats `pending_move.to_node` as occupied so two-step moves never stage
    anti-affine peers onto the same physical phone.
    """
    clean_app = validate_app_name(app_name)
    peers = set(validate_anti_affinity(anti_affinity, app_name=clean_app))
    conflicts: dict[str, list[str]] = {}

    for svc_name, rec in _iter_deployed_records(deployed_services):
        if svc_name == clean_app:
            continue
        status = str(rec.get("status") or "").strip().lower()
        if status == "removed":
            continue
        raw_peer_aa = rec.get("anti_affinity")
        if raw_peer_aa is None and isinstance(rec.get("manifest"), Mapping):
            raw_peer_aa = rec["manifest"].get("anti_affinity")
        peer_aa: set[str] = set()
        if isinstance(raw_peer_aa, (list, tuple)):
            peer_aa = {str(x).strip() for x in raw_peer_aa if isinstance(x, str) and x.strip()}

        is_conflict = (svc_name in peers) or (clean_app in peer_aa)
        if not is_conflict:
            continue

        occupied_nodes: list[str] = []
        primary_nid = str(rec.get("node_id") or "").strip()
        if primary_nid:
            occupied_nodes.append(primary_nid)
        pending_move = rec.get("pending_move")
        if isinstance(pending_move, Mapping):
            staged_nid = str(pending_move.get("to_node") or "").strip()
            if staged_nid and staged_nid not in occupied_nodes:
                occupied_nodes.append(staged_nid)

        for nid in occupied_nodes:
            peer_list = conflicts.setdefault(nid, [])
            if svc_name not in peer_list:
                peer_list.append(svc_name)

    return set(conflicts.keys()), conflicts


def apply_anti_affinity_filter(
    app_name: str,
    anti_affinity: list[str] | None,
    candidate_nodes: list[Any],
    deployed_services: list[dict[str, Any]] | Mapping[str, Any] | None,
    *,
    allow_soft_fallback: bool = False,
) -> tuple[list[Any], list[str]]:
    """Filter `candidate_nodes` to exclude any node hosting an anti-affine peer app.

    Returns `(filtered_candidates, notes)`.
    When `allow_soft_fallback=False` (default), returns an empty list if every candidate
    conflicts so strict placement or `move_app` fails cleanly instead of colocation.
    """
    excluded_ids, conflicts = anti_affinity_excluded_nodes(
        app_name,
        anti_affinity,
        deployed_services,
    )
    if not excluded_ids:
        return list(candidate_nodes), []

    eligible: list[Any] = []
    notes: list[str] = []
    for cand in candidate_nodes:
        nid = _candidate_node_id(cand)
        if nid and nid in excluded_ids:
            conflicting_peers = ", ".join(sorted(conflicts.get(nid, [])))
            notes.append(f"{nid}: anti_affinity conflict with {conflicting_peers}")
        else:
            eligible.append(cand)

    if not eligible and allow_soft_fallback and candidate_nodes:
        notes.append(
            f"soft fallback: all candidates had anti_affinity conflicts for '{app_name}'; allowing colocation"
        )
        return list(candidate_nodes), notes

    return eligible, notes


__all__ = [
    "MAX_SCHEDULING_RULE_ENTRIES",
    "anti_affinity_excluded_nodes",
    "apply_anti_affinity_filter",
    "topological_deploy_order",
    "validate_anti_affinity",
    "validate_depends_on_health",
    "wait_for_dependencies_healthy",
]
