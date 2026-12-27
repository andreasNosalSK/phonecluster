"""Automatic app failover (`pc failover status | restore | events`).

When the Master daemon sees a worker phone offline for longer than a grace period, it acts on
the apps that phone was running:

- **Stateless apps** (profiles without persistent mounts, or apps marked `"auto"`) are redeployed
  on another suitable phone with the normal placement rules.
- **Stateful apps** are NOT moved by default. The Master raises an alert and offers
  `pc failover restore <app> --to <node>`, which restores the newest verified backup on another
  phone. Apps marked `"auto_restore"` do that automatically when a fresh verified backup exists and the
  operator set `"fencing": "operator"` (an unreachable copy can't keep writing).
- **Pinned apps** (`"pinned"`) are never moved.

When the dead phone comes back, the old copy of every app that moved away is stopped and
unregistered there before anything else happens (its data is kept on disk), so two copies never
keep running. Everything is recorded in `config/failover_state.json` and sent as alerts.

```json
"failover": {
  "enabled": true,
  "grace_sec": 300,             // offline at least this long ...
  "min_failed_polls": 3,        // ... and missed at least this many health polls in a row
  "recovery_sec": 120,          // a returning phone must stay up this long to count as back
  "max_down_fraction": 0.5,     // hold off when more than half the workers drop at once
  "auto_restore_max_age_hours": 48,
  "return_action": "remove",    // old copy on a returning phone: "remove" (keeps data) | "stop"
  "apps": {"homeassistant": {"mode": "auto_restore", "fencing": "operator"}, "zigbee2mqtt": {"mode": "pinned"}}
}
```

Queued moves are rechecked right before their first side effect (deployment record, fresh poll, policy, fencing
and the down fraction); a move held by a wider outage is retried once fewer phones are offline.

Hysteresis: a phone must be unreachable for `grace_sec` AND `min_failed_polls` polls in a row
(a reboot or a Wi-Fi blip clears the counter), and a Master restart starts the timers again. If
most workers vanish together the Master assumes its own network is down and does nothing.

Waiting times are measured with the monotonic clock: a Raspberry Pi has no clock battery, so its time of day jumps
by hours when the network comes up. Both clocks are injectable; tests never sleep. Python 3.9+ standard library only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import exclusive_file_lock, validate_app_name, validate_node_id

LOG = logging.getLogger(__name__)

VALID_MODES = frozenset({"auto", "manual", "auto_restore", "pinned"})
VALID_RETURN_ACTIONS = frozenset({"remove", "stop"})
VALID_FENCING = frozenset({"operator", "none"})
STATE_FILENAME = "failover_state.json"
MAX_EVENTS = 200
FENCE_RETRY_SEC = 60.0

# Node watch states
ONLINE, SUSPECT, DOWN, RECOVERING = "online", "suspect", "down", "recovering"
UNHEALTHY = "unhealthy"


def source_unreachable(snap: Any) -> bool:
    """Only a missed transport probe counts. A missing sample or an HTTP error cannot authorize a move."""
    if getattr(snap, "online", None) is not False:
        return False
    missed = getattr(snap, "unreachable", None)
    if missed is not None:
        return missed is True
    # Older pollers only supplied an error string. Require evidence of a connection failure.
    error = str(getattr(snap, "error", "")).lower()
    return not error.startswith("http ") and any(
        reason in error for reason in ("timed out", "timeout", "connection refused", "unreachable", "no route to host")
    )


def record_generation(rec: dict[str, Any] | None) -> str:
    """Fingerprint an app's deployment record. A redeploy, move or settings change gives a new value."""
    raw = json.dumps(rec or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def too_many_down(total: int, down: int, max_fraction: float) -> bool:
    """True when so many workers vanished together that the Master's own network is the likely fault."""
    return total >= 2 and down > max(1, int(total * max_fraction))


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

def _num(data: dict[str, Any], key: str, default: float, lo: float, hi: float, *, integer: bool = True) -> Any:
    raw = data.get(key, default)
    if isinstance(raw, bool):
        raise ValueError(f"failover.{key} must be a number")
    try:
        val = int(raw) if integer else float(raw)
    except (TypeError, ValueError):
        raise ValueError(f"failover.{key} must be a number (got {raw!r})") from None
    if not (lo <= val <= hi):
        raise ValueError(f"failover.{key} must be between {lo:g} and {hi:g} (got {val})")
    return val


@dataclass
class FailoverPolicy:
    enabled: bool = False
    grace_sec: int = 300
    min_failed_polls: int = 3
    recovery_sec: int = 120
    max_down_fraction: float = 0.5
    auto_restore_max_age_hours: float = 48.0
    return_action: str = "remove"
    apps: dict[str, dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "FailoverPolicy":
        data = dict(raw or {})
        ret = str(data.get("return_action", "remove") or "remove").strip().lower()
        if ret not in VALID_RETURN_ACTIONS:
            raise ValueError(f"failover.return_action must be 'remove' or 'stop' (got {ret!r})")
        apps_raw = data.get("apps") or {}
        if not isinstance(apps_raw, dict):
            raise ValueError("failover.apps must be an object of app name -> settings")
        apps: dict[str, dict[str, Any]] = {}
        for name, over in apps_raw.items():
            clean = validate_app_name(str(name))
            if isinstance(over, str):
                over = {"mode": over}
            if not isinstance(over, dict):
                raise ValueError(f"failover.apps.{clean} must be an object like {{\"mode\": \"auto\"}}")
            mode = str(over.get("mode", "")).strip().lower()
            if mode and mode not in VALID_MODES:
                raise ValueError(f"failover.apps.{clean}.mode must be one of {', '.join(sorted(VALID_MODES))} (got {mode!r})")
            fencing = str(over.get("fencing", "") or "").strip().lower()
            if fencing and fencing not in VALID_FENCING:
                raise ValueError(f"failover.apps.{clean}.fencing must be 'operator' or 'none' (got {fencing!r})")
            entry = {**over, "mode": mode} if mode else dict(over)
            if fencing:
                entry["fencing"] = fencing
            apps[clean] = entry
        return cls(
            enabled=bool(data.get("enabled", False)),
            grace_sec=_num(data, "grace_sec", 300, 30, 7 * 86400),
            min_failed_polls=_num(data, "min_failed_polls", 3, 1, 1000),
            recovery_sec=_num(data, "recovery_sec", 120, 0, 86400),
            max_down_fraction=_num(data, "max_down_fraction", 0.5, 0.0, 1.0, integer=False),
            auto_restore_max_age_hours=_num(data, "auto_restore_max_age_hours", 48, 1, 24 * 365, integer=False),
            return_action=ret,
            apps=apps,
        )

    def mode_for(self, app: str, *, stateful: bool) -> str:
        mode = str(self.apps.get(app, {}).get("mode") or "")
        if stateful and mode == "auto":
            return "manual"  # Never deploy an empty instance of a data-bearing profile.
        if mode:
            return mode
        return "manual" if stateful else "auto"

    def fenced_by_operator(self, app: str) -> bool:
        """The operator guarantees an unreachable copy of this app cannot keep writing (see SETUP_GUIDE)."""
        return str(self.apps.get(app, {}).get("fencing") or "") == "operator"


# ---------------------------------------------------------------------------
# Node tracker (pure state machine)
# ---------------------------------------------------------------------------

@dataclass
class NodeWatch:
    state: str = ONLINE
    first_fail_at: float = 0.0
    fail_count: int = 0
    ok_since: float = 0.0
    down_since: float = 0.0
    handled: bool = False
    left_alone: bool = False  # down, but the charge loop has its power off: noted once, looked at again every round
    last_error: str = ""


class NodeHealthTracker:
    """Turn raw online/offline polls into debounced `down` / `returned` / `recovered` events."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        self.nodes: dict[str, NodeWatch] = {}
        self._clock = clock  # the one `observe` is fed from, whatever time `describe` is asked with

    def observe(self, node_id: str, online: bool, now: float, pol: FailoverPolicy, error: str = "",
                *, unreachable: bool = True) -> str | None:
        w = self.nodes.setdefault(node_id, NodeWatch())
        if not online and not unreachable:
            # Break both streaks. Neither a relocation nor a recovery is justified.
            changed = w.state != UNHEALTHY
            w.state, w.last_error = UNHEALTHY, error
            w.fail_count, w.first_fail_at, w.ok_since = 0, 0.0, 0.0
            return UNHEALTHY if changed else None
        if online:
            w.fail_count = 0
            w.first_fail_at = 0.0
            if w.state == SUSPECT:
                w.state = ONLINE  # a blip: never reached the grace period
                return "blip"
            if w.state in (DOWN, UNHEALTHY):
                w.state = RECOVERING
                w.ok_since = now
                if pol.recovery_sec <= 0:
                    w.state, w.handled, w.left_alone, w.down_since = ONLINE, False, False, 0.0
                    return "returned+recovered"
                return "returned"
            if w.state == RECOVERING and now - w.ok_since >= pol.recovery_sec:
                w.state, w.handled, w.left_alone, w.down_since = ONLINE, False, False, 0.0
                return "recovered"
            return None
        w.last_error = error
        if w.state in (ONLINE, UNHEALTHY):
            w.state, w.first_fail_at, w.fail_count = SUSPECT, now, 1
        elif w.state == RECOVERING:
            w.state = DOWN  # flapped again before it proved stable; apps were already handled
            return None
        else:
            w.fail_count += 1
        if (w.state == SUSPECT and w.fail_count >= pol.min_failed_polls
                and now - w.first_fail_at >= pol.grace_sec):
            w.state, w.down_since, w.handled = DOWN, w.first_fail_at, False
            return "down"
        return None

    def describe(self, node_id: str, now: float, pol: FailoverPolicy) -> dict[str, Any]:
        w = self.nodes.get(node_id)
        if w is None:
            return {"state": "unknown"}
        if self._clock is not None:
            now = float(self._clock())
        out: dict[str, Any] = {"state": w.state, "missed_polls": w.fail_count}
        if w.state == SUSPECT:
            out["offline_for_sec"] = int(now - w.first_fail_at)
            out["failover_in_sec"] = max(0, int(pol.grace_sec - (now - w.first_fail_at)))
            out["polls_needed"] = max(0, pol.min_failed_polls - w.fail_count)
        elif w.state in (DOWN, RECOVERING):
            out["offline_for_sec"] = int(now - w.down_since) if w.down_since else 0
            out["handled"] = w.handled
        if w.state == RECOVERING:
            out["back_in_sec"] = max(0, int(pol.recovery_sec - (now - w.ok_since)))
        if w.last_error and w.state != ONLINE:
            out["last_error"] = w.last_error[:200]
        return out


# ---------------------------------------------------------------------------
# Persistent state (config/failover_state.json)
# ---------------------------------------------------------------------------

class FailoverStateStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()

    def load(self, *, strict: bool = False) -> dict[str, Any]:
        import json

        try:
            if self.path.is_symlink():
                raise ValueError(f"Refusing symlink at {self.path}")
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("schema_version", 1) != 1:
                raise ValueError("Invalid failover journal")
            for key, typ in (("events", list), ("pending", dict), ("stale_copies", dict)):
                if key in raw and not isinstance(raw[key], typ):
                    raise ValueError(f"Invalid {key} in failover journal")
            if any(not isinstance(p, dict) or not p.get("from_node") for p in raw.get("pending", {}).values()):
                raise ValueError("Invalid pending incident")
            if any(not isinstance(copies, list) or any(not isinstance(c, dict) or not c.get("node_id") for c in copies)
                   for copies in raw.get("stale_copies", {}).values()):
                raise ValueError("Invalid stale copy record")
        except FileNotFoundError:
            raw = {}
        except (OSError, ValueError) as exc:
            msg = f"Failover paused. Cannot read {self.path}: {exc}"
            if strict:
                raise ValueError(msg) from exc
            raw = {"state_error": msg}
        raw.setdefault("schema_version", 1)
        for key, typ in (("events", list), ("pending", dict), ("stale_copies", dict)):
            if not isinstance(raw.get(key), typ):
                raw[key] = typ()
        return raw

    @contextmanager
    def edit(self) -> Iterator[dict[str, Any]]:
        import json

        from .state_vault import _atomic_write_bytes

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, exclusive_file_lock(self.path.with_name(f".{self.path.name}.lock")):
            data = self.load(strict=True)
            before = json.dumps(data, sort_keys=True)
            yield data
            data["events"] = data["events"][-MAX_EVENTS:]
            after = json.dumps(data, sort_keys=True)
            if after != before:  # SD-card friendly: write only real changes
                _atomic_write_bytes(self.path, (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"))


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------

class _StaleAutoRestore(Exception):
    """The queued decision is obsolete. Do not offer a restore for its old source."""


class _HeldForOutage(_StaleAutoRestore):
    """Too many workers are offline right now. Keep the move and retry once fewer are."""


NO_FENCING_REASON = ("nothing guarantees that the copy left on the offline phone has stopped writing. "
                     "Add \"fencing\": \"operator\" to this app's failover settings once that is ensured, "
                     "or restore it by hand")


class FailoverManager:
    """Watches worker health and moves, restores or fences apps. See module docstring."""

    def __init__(
        self,
        controller: Any,
        *,
        config_path: Path | str | None = None,
        now_fn: Callable[[], float] | None = None,
        backups: Any | None = None,
        run_async: bool = True,
    ) -> None:
        self.controller = controller
        self._config_path = Path(config_path) if config_path is not None else None
        self._now = now_fn or time.time  # for what is written down
        self._steady = now_fn or time.monotonic  # for waiting
        self._backups = backups
        self._run_async = run_async
        self.tracker = NodeHealthTracker(self._steady)
        self._known_deployments: dict[tuple[str, str], str] = {}
        self._queue: "queue.Queue[tuple[str, dict[str, Any]]]" = queue.Queue()
        self._queued: set[tuple[str, str, str]] = set()
        self._queued_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._last_policy_error = ""
        self._held_alerted = False
        self._fence_next: dict[str, float] = {}
        self._last_snapshots: list[Any] | None = None
        self._store: FailoverStateStore | None = None
        # Queued moves held at run time because too many phones were offline: (app, from_node) -> job.
        self._held_moves: dict[tuple[str, str], dict[str, Any]] = {}
        self._unsaved_offers: list[dict[str, Any]] = []  # the disk was full; written down as soon as there is room

    # -- plumbing ---------------------------------------------------------

    def config_path(self) -> Path:
        if self._config_path is not None:
            return self._config_path
        from .config import DEFAULT_CONFIG_PATH

        src = getattr(self.controller.config, "_source", None)
        return Path(src[0]) if src else DEFAULT_CONFIG_PATH

    def store(self) -> FailoverStateStore:
        path = self.config_path().parent / STATE_FILENAME
        if self._store is None or self._store.path != path:
            self._store = FailoverStateStore(path)
        return self._store

    @property
    def backups(self) -> Any:
        if self._backups is None:
            self._backups = getattr(self.controller, "app_backups", None)
        return self._backups

    def policy(self) -> FailoverPolicy:
        with self.controller.config_lock:
            raw = dict(getattr(self.controller.config, "failover", {}) or {})
        return FailoverPolicy.from_dict(raw)

    def _alert(self, key: str, title: str, message: str, severity: str = "warning", node_id: str = "") -> None:
        alerts = getattr(self.controller, "alerts", None)
        if alerts is None:
            return
        try:
            alerts.dispatch(key, title, message, severity=severity, node_id=node_id)
        except Exception as exc:
            LOG.warning("Failover alert dispatch failed: %s", exc)

    @staticmethod
    def _lost_settings(app: str, rec: dict[str, Any]) -> str:
        """Passwords given with --env are never stored on the Master, so the new copy runs without them."""
        names = [str(n) for n in rec.get("private_env") or []]
        if not names:
            return ""
        return (f" It runs without the values you gave for {', '.join(names)}: only the old phone knew them. Give them again: "
                f"pc apps deploy {app} " + " ".join(f"--env {n}=..." for n in names))

    def _new_event(self, kind: str, message: str, **fields: Any) -> dict[str, Any]:
        return {"at": int(self._now()), "kind": kind, "message": message, **{k: v for k, v in fields.items() if v is not None}}

    def _event(self, kind: str, message: str, **fields: Any) -> dict[str, Any]:
        """Add a line to the history. A full or read-only disk must not stop what comes after it, such as the alert."""
        ev = self._new_event(kind, message, **fields)
        LOG.info("Failover: %s", message)
        try:
            with self.store().edit() as st:
                st["events"].append(ev)
        except (OSError, ValueError) as exc:
            LOG.warning("Could not note in the failover history: %s (%s)", message, exc)
        return ev

    @contextmanager
    def _app_lock(self, app: str) -> Iterator[None]:
        """Serialize with deployment, backup, move, remove and other recovery actions."""
        with self.controller.apps._app_operation(validate_app_name(app), self.config_path()):
            yield

    def _is_stateful(self, app: str) -> bool:
        try:
            return bool(self.controller.apps.catalog.get_profile(app).get("move_requires_restore"))
        except (KeyError, ValueError, OSError):
            return True

    def _apps_on(self, node_id: str) -> dict[str, dict[str, Any]]:
        recs = self.controller.apps.load_apps_state(config_path=self.config_path())
        return {k: v for k, v in sorted(recs.items()) if isinstance(v, dict) and v.get("node_id") == node_id}

    def _worker_ids(self) -> list[str]:
        with self.controller.config_lock:
            return [n.id for n in self.controller.config.nodes if n.role == "worker"]

    def _intentionally_off(self, node_id: str) -> bool:
        loop = getattr(self.controller, "charge_loop", None)
        try:
            return bool(loop is not None and loop.is_node_intentionally_off(node_id))
        except Exception:
            return False

    def _ingress_and_save(self) -> tuple[Any, Any]:
        ingress = getattr(self.controller, "_battery_ingress_manager", None)
        save = getattr(self.controller, "_battery_save_config_fn", None)
        if save is None:
            from .config import save_config

            cfg_path = self.config_path()

            def save() -> None:
                save_config(self.controller.config, cfg_path)
        if ingress is None:
            from .ingress import IngressManager

            ingress = IngressManager(self.controller)
        return ingress, save

    def watching(self) -> bool:
        """True while a phone is being judged (gone, or back but not yet trusted), so polls should be close together."""
        return any(w.state in (SUSPECT, RECOVERING) for w in list(self.tracker.nodes.values()))

    # -- daemon tick ------------------------------------------------------

    def tick(self, snapshots: list[Any]) -> list[tuple[str, str]]:
        """Feed one round of health polls. Returns the `(action, app)` work queued this round."""
        now, steady = float(self._now()), float(self._steady())
        try:
            pol = self.policy()
            st = self.store().load(strict=True)
        except ValueError as exc:
            if str(exc) != self._last_policy_error:
                self._last_policy_error = str(exc)
                LOG.warning("Automatic failover is paused: %s", exc)
                self._alert("failover:paused", "Automatic failover paused", str(exc), severity="critical")
            return []
        self._last_policy_error = ""
        workers = set(self._worker_ids())
        self._last_snapshots = list(snapshots)
        planned: list[tuple[str, str]] = []
        stale_nodes = {c.get("node_id") for copies in st["stale_copies"].values() for c in copies if not c.get("stopped")}

        for snap in snapshots:
            nid = snap.node.id
            if nid not in workers:
                continue
            pending = {app: row for app, row in st["pending"].items()
                       if isinstance(row, dict) and row.get("from_node") == nid and not row.get("uncertain_target")}
            if pending and snap.online:
                # Restarting the daemon must not bypass the recovery window for a persisted incident.
                self.tracker.nodes.setdefault(nid, NodeWatch(state=DOWN, handled=True))
            if snap.online and isinstance(snap.health, dict):
                services = snap.health.get("managed_services")
                for svc in (services if isinstance(services, list) else []):
                    if (isinstance(svc, dict) and isinstance(svc.get("name"), str)
                            and svc["name"] not in pending and svc.get("deployment_id")):
                        self._known_deployments[(nid, str(svc["name"]))] = str(svc["deployment_id"])
            change = self.tracker.observe(nid, bool(snap.online), steady, pol, error=getattr(snap, "error", "") or "",
                                          unreachable=source_unreachable(snap))
            if pol.enabled and change == "down":
                self._event("node_down", f"{nid} has been unreachable for {pol.grace_sec}s or more", node_id=nid)
            elif pol.enabled and change == UNHEALTHY:
                self._event("node_unhealthy", f"Cannot verify {nid}'s health. Its services may still be running.",
                            node_id=nid)
            elif pol.enabled and change in ("returned", "returned+recovered"):
                self._event("node_returned", f"{nid} is reachable again", node_id=nid)
            # Fence first, on the very first successful contact: before both copies can serve.
            if snap.online and nid in stale_nodes and steady >= self._fence_next.get(nid, 0.0):
                self._fence_next[nid] = steady + FENCE_RETRY_SEC
                planned += self._enqueue("fence", nid, {"node_id": nid})
            # A service can start later than its phone. Retry while the incident remains open.
            if pending and snap.online and self.tracker.nodes[nid].state == ONLINE:
                planned += self._enqueue("recover", nid, {"node_id": nid, "pending": pending})

        if not pol.enabled:
            return self._drain(planned)
        self._save_waiting_offers()
        down = [n for n in workers if self.tracker.nodes.get(n, NodeWatch()).state in (DOWN, SUSPECT)]
        unhandled = [n for n in sorted(workers) if (w := self.tracker.nodes.get(n)) and w.state == DOWN and not w.handled]
        with self._queued_lock:
            held = dict(self._held_moves)
        if (unhandled or held) and self._power_hold():
            if not self._held_alerted:
                self._held_alerted = True
                self._event("held", f"No apps are being moved: {self._power_hold()}")
            return self._drain(planned)
        if unhandled or held:
            if too_many_down(len(workers), len(down), pol.max_down_fraction):
                if not self._held_alerted:
                    self._held_alerted = True
                    msg = (f"{len(down)} of {len(workers)} worker phones are offline at once. That usually means the "
                           "Master lost its own network, so no apps are being moved. Check the Wi-Fi/USB links")
                    self._event("held", msg)
                    self._alert("failover:held", "Failover on hold", msg, severity="critical")
                return self._drain(planned)
            self._held_alerted = False
            for nid in unhandled:
                planned += self._on_down(nid, pol, now)
            for (app, nid), job in sorted(held.items()):
                if self._still_down(nid):
                    planned += self._enqueue(job["action"], app,
                                             {"app": app, "from_node": nid, "generation": job["generation"]})
                else:
                    self._release_move(app, nid)  # the phone is back; its app returns with it
        return self._drain(planned)

    def _enqueue(self, action: str, key: str, payload: dict[str, Any]) -> list[tuple[str, str]]:
        tag = (action, key, str(payload.get("from_node") or payload.get("node_id") or ""))
        with self._queued_lock:
            if tag in self._queued:
                return []
            self._queued.add(tag)
        self._queue.put((action, {**payload, "_tag": tag}))
        return [(action, key)]

    def _drain(self, planned: list[tuple[str, str]]) -> list[tuple[str, str]]:
        if self._queue.empty():
            return planned
        if not self._run_async:
            self.run_queued()
        elif self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(target=self.run_queued, name="failover", daemon=True)
            self._thread.start()
        return planned

    def run_queued(self) -> None:
        while True:
            try:
                action, payload = self._queue.get_nowait()
            except queue.Empty:
                return
            try:
                if action == "redeploy":
                    self._auto_redeploy(payload["app"], payload["from_node"], generation=payload.get("generation"))
                elif action == "restore":
                    self._auto_restore(payload["app"], payload["from_node"], generation=payload.get("generation"))
                elif action == "fence":
                    self.fence_node(payload["node_id"])
                elif action == "recover":
                    self._on_recovered(payload["node_id"], payload["pending"])
            except Exception:
                LOG.exception("Failover %s crashed for %s", action, payload)
            finally:
                with self._queued_lock:
                    self._queued.discard(payload.get("_tag"))

    def _on_down(self, nid: str, pol: FailoverPolicy, now: float) -> list[tuple[str, str]]:
        w = self.tracker.nodes[nid]
        if self._intentionally_off(nid):
            if w.left_alone:
                return []
            w.left_alone = True
            self._event("skipped", f"{nid} was switched off on purpose by the charge loop; its apps were left alone", node_id=nid)
            return []
        w.handled = True
        planned: list[tuple[str, str]] = []
        offers: list[dict[str, Any]] = []
        apps = self._apps_on(nid)
        if not apps:
            self._event("no_apps", f"{nid} is down but runs no managed apps", node_id=nid)
            return []
        try:
            for app, rec in apps.items():
                if rec.get("pending_move") or rec.get("previous_copy"):
                    msg = (f"'{app}' was running on {nid}, which is offline. It has an unfinished move, so it was left alone. "
                           f"See `pc apps ps`, then finish or cancel the move")
                    self._event("skipped", msg, app=app, node_id=nid)
                    self._alert(f"failover:{app}:down", f"'{app}' is down", msg, severity="critical", node_id=nid)
                    continue
                stateful = self._is_stateful(app)
                mode = pol.mode_for(app, stateful=stateful)
                if mode == "pinned":
                    msg = f"'{app}' is pinned to {nid} and stays down until that phone returns"
                    self._event("pinned", msg, app=app, node_id=nid)
                    self._alert(f"failover:{app}:pinned", f"'{app}' is down (pinned)", msg, severity="critical", node_id=nid)
                    continue
                job = {"app": app, "from_node": nid, "generation": record_generation(rec)}
                if mode == "auto":
                    planned += self._enqueue("redeploy", app, job)
                    continue
                arc = self.backups.latest_archive(app, verified_only=True) if self.backups is not None else None
                age_h = (now - float(arc.get("created_at") or 0)) / 3600 if arc else None
                unfenced = mode == "auto_restore" and stateful and not pol.fenced_by_operator(app)
                if (mode == "auto_restore" and not unfenced and arc and age_h is not None
                        and age_h <= pol.auto_restore_max_age_hours):
                    planned += self._enqueue("restore", app, job)
                    continue
                reason = ""
                if unfenced:
                    reason = NO_FENCING_REASON
                elif mode == "auto_restore":
                    reason = ("no verified backup exists" if not arc else
                              f"the newest verified backup is {age_h:.0f} h old (limit {pol.auto_restore_max_age_hours:g} h)")
                offers.append(self._restore_offer(app, nid, rec, arc, now, reason=reason))
        finally:
            self._save_offers(offers)  # also when a later app failed
        return planned

    def _save_waiting_offers(self) -> None:
        if not self._unsaved_offers:
            return
        with self._queued_lock:
            offers, self._unsaved_offers = self._unsaved_offers, []
        self._save_offers([
            o for o in offers if self._still_down(o["row"]["from_node"])
            and record_generation(self._apps_on(o["row"]["from_node"]).get(o["row"]["app"])) == o["row"]["generation"]
        ], tell=False)

    def _save_offers(self, offers: list[dict[str, Any]], *, tell: bool = True) -> None:
        """Record the offers of one round with a single write: the health loop waits for the SD card here."""
        if not offers:
            return
        saved = []
        try:
            with self.store().edit() as st:
                for offer in offers:
                    app = offer["row"]["app"]
                    if st["pending"].get(app, {}).get("uncertain_target"):
                        continue  # Keep the more urgent possible duplicate visible.
                    st["pending"][app] = offer["row"]
                    st["events"].append(offer["event"])
                    saved.append(offer)
        except OSError as exc:
            LOG.warning("Could not note which apps are down: %s", exc)
            saved = offers  # the owner must hear about it all the same
            with self._queued_lock:
                self._unsaved_offers += [o for o in offers if o not in self._unsaved_offers]
        if not tell:
            return
        for offer in saved:
            app, msg = offer["row"]["app"], offer["event"]["message"]
            LOG.info("Failover: %s", msg)
            self._alert(f"failover:{app}:down", f"'{app}' is down", msg, severity="critical", node_id=offer["row"]["from_node"])

    def _restore_offer(self, app: str, nid: str, rec: dict[str, Any], arc: dict[str, Any] | None, now: float, *,
                       reason: str = "") -> dict[str, Any]:
        """The journal row and event that tell the user how to bring `app` back by hand."""
        suggestion = self._suggest_node(app, nid)
        row = {
            "app": app, "from_node": nid, "since": int(now), "suggested_node": suggestion or "",
            "expected_deployment_id": rec.get("deployment_id") or self._known_deployments.get((nid, app), ""),
            "generation": record_generation(rec),
            "backup_snapshot_id": (arc or {}).get("snapshot_id") or "",
            "backup_created_at": (arc or {}).get("created_at"),
            "note": reason,
        }
        if arc:
            from .app_backups import describe_age

            to = suggestion or "<node>"
            msg = (f"'{app}' keeps data and was running on {nid}, which is offline. It was not moved automatically. "
                   f"To bring it back elsewhere from the backup taken {describe_age(arc.get('created_at'), now)}, run: "
                   f"pc failover restore {app} --to {to}. Changes made after that backup will be missing.")
        else:
            msg = (f"'{app}' keeps data and was running on {nid}, which is offline. There is no verified backup, "
                   f"so it cannot be restored elsewhere; it stays down until {nid} returns.")
        if reason:
            msg += f" (Automatic restore skipped: {reason}.)"
        return {"row": row, "event": self._new_event("restore_offered" if arc else "no_backup", msg, app=app, node_id=nid)}

    def _suggest_node(self, app: str, exclude: str) -> str:
        try:
            from .apps import select_node_for_app

            prof = self.controller.apps.catalog.get_profile(app)
            # Reuse this round's polls: never block the health sampler with a second sweep.
            snaps = self._last_snapshots if self._last_snapshots is not None else self.controller.poll_health()
            with self.controller.config_lock:
                snap, _adapter, _reason = select_node_for_app(prof, snaps, self.controller.config, exclude_nodes={exclude})
            return str(snap.node.id)
        except Exception:
            return ""

    def _on_recovered(self, nid: str, pending: dict[str, Any]) -> None:
        """Resolve only the expected running copy. This runs on the action queue, off the sampler."""
        pending = {app: row for app, row in pending.items() if not row.get("uncertain_target")}
        if not pending:
            return
        snapshots = self._last_snapshots
        snap = next((s for s in snapshots or [] if s.node.id == nid), None)
        if not snap or not snap.online or self.tracker.nodes[nid].state != ONLINE:
            return
        services = snap.health.get("managed_services") if isinstance(snap.health, dict) else None
        rows = [s for s in services if isinstance(s, dict)] if isinstance(services, list) else []
        # Health deliberately truncates the inventory. Query only this worker, once per batch.
        missing = {app for app in pending if not any(s.get("name") == app for s in rows)}
        if missing:
            try:
                full = self.controller.apps.list_deployed(node_ids=[nid], require_complete=True)
            except (OSError, KeyError, ValueError):
                full = []
            rows.extend(s for s in full if s.get("node_id") == nid and isinstance(s.get("name"), str)
                        and s["name"] in missing)
        for app, incident in pending.items():
            matches = [s for s in rows if s.get("name") == app]
            if len(matches) != 1:
                continue
            service = matches[0]
            if (service.get("status") != "running" or service.get("bootstrap_pending")
                    or service.get("inspection_ok") is False or service.get("ready") is False
                    or service.get("desired_state", "running") != "running"):
                continue
            with self.controller.apps._app_operation(validate_app_name(app), self.config_path()):
                rec = self._apps_on(nid).get(app)
                if not rec or rec.get("pending_move") or rec.get("previous_copy"):
                    continue
                expected = incident.get("expected_deployment_id") or rec.get("deployment_id")
                if (not expected or service.get("deployment_id") != expected
                        or (rec.get("deployment_id") and rec["deployment_id"] != expected)):
                    continue
                with self.store().edit() as st:
                    # The inventory read or operation lock can span a newer poll or incident.
                    if self._last_snapshots is not snapshots or st["pending"].get(app) != incident:
                        continue
                    msg = f"{nid} reports '{app}' running again. No restore needed."
                    del st["pending"][app]
                    st["events"].append(self._new_event("resolved", msg, app=app, node_id=nid))
            LOG.info("Failover: %s", msg)
            self._alert(f"failover:{app}:resolved", f"'{app}' is back", msg, severity="info", node_id=nid)

    # -- actions ----------------------------------------------------------

    def _record_stale_copy(self, app: str, node_id: str, reason: str, rec: dict[str, Any]) -> None:
        dep = rec.get("deployment_id") or self._known_deployments.get((node_id, app), "")
        with self.store().edit() as st:
            copies = [c for c in st["stale_copies"].get(app, []) if c.get("node_id") != node_id]
            copies.append({"node_id": node_id, "deployment_id": dep, "installation_id": rec.get("installation_id"),
                           "since": int(self._now()), "reason": reason})
            st["stale_copies"][app] = copies

    def supersede_old_copies(self, app: str) -> list[str]:
        """The app was removed, or started anew without its data: what is left on absent phones may never run again.

        Returns the phones that still have to be told.
        """
        waiting = [c for c in self.store().load()["stale_copies"].get(app, []) if not c.get("stopped")]
        if any(not c.get("superseded") for c in waiting):
            with self.store().edit() as st:
                for c in st["stale_copies"].get(app, []):
                    c["superseded"] = True
        return sorted({str(c.get("node_id")) for c in waiting})

    def _drop_stale_copy(self, app: str, node_id: str) -> None:
        with self.store().edit() as st:
            copies = [c for c in st["stale_copies"].get(app, []) if c.get("node_id") != node_id]
            if copies:
                st["stale_copies"][app] = copies
            else:
                st["stale_copies"].pop(app, None)

    def _still_down(self, node_id: str) -> bool:
        w = self.tracker.nodes.get(node_id)
        return w is not None and w.state == DOWN

    def _power_hold(self) -> str:
        """Phones that go dark in a power cut come back by themselves; moving their apps would only add load."""
        guard = getattr(self.controller, "ups_guard", None)
        return guard.hold_reason() if guard is not None else ""

    def _outage_hold(self, pol: FailoverPolicy, snaps: list[Any]) -> str:
        """Resample the down fraction from the tracker and a fresh poll. Returns why to hold, or ''."""
        why = self._power_hold()
        if why:
            return why
        workers = set(self._worker_ids())
        states = dict(self.tracker.nodes)
        down = {n for n in workers if states.get(n, NodeWatch()).state in (DOWN, SUSPECT)}
        down.update(s.node.id for s in snaps if s.node.id in workers and source_unreachable(s))
        if too_many_down(len(workers), len(down), pol.max_down_fraction):
            return f"{len(down)} of {len(workers)} worker phones are offline at once"
        return ""

    def _recheck_queued(self, app: str, rec: dict[str, Any], src: str, generation: str | None, *,
                        want_mode: str, stateful: bool, snaps: list[Any] | None = None,
                        operation_id: str = "") -> FailoverPolicy:
        """Re-validate a queued automatic move under the app lock, right before its first side effect."""
        if generation is not None and record_generation(rec) != generation:
            raise _StaleAutoRestore("the app was redeployed or its settings changed after the move was queued")
        incident = self.store().load(strict=True)["pending"].get(app, {})
        if incident.get("uncertain_target") and (not operation_id or incident.get("operation_id") != operation_id):
            raise _StaleAutoRestore("a previous destination needs manual reconciliation")
        if snaps is None:
            snaps = self.controller.poll_health()
        current = self.controller.apps.load_apps_state(config_path=self.config_path(), strict=True).get(app)
        if current != rec or rec.get("node_id") != src or rec.get("pending_move") or rec.get("previous_copy"):
            raise _StaleAutoRestore("the app or its placement changed during the health check")
        src_snap = next((s for s in snaps if s.node.id == src), None)
        if not source_unreachable(src_snap) or not self._still_down(src):
            raise _StaleAutoRestore(f"{src} is no longer confirmed offline")
        if self._intentionally_off(src):
            raise _StaleAutoRestore(f"{src} was switched off on purpose by the charge loop")
        try:
            pol = self.policy()
        except ValueError as exc:
            raise _StaleAutoRestore(f"the failover settings are invalid ({exc})") from exc
        if not pol.enabled or pol.mode_for(app, stateful=stateful) != want_mode:
            raise _StaleAutoRestore("automatic failover is no longer enabled for this app")
        if want_mode == "auto_restore" and stateful and not pol.fenced_by_operator(app):
            raise _StaleAutoRestore(NO_FENCING_REASON)
        held = self._outage_hold(pol, snaps)
        if held:
            raise _HeldForOutage(held)
        return pol

    def _hold_move(self, action: str, app: str, from_node: str, generation: str | None, why: str,
                   until: str = "It runs once fewer phones are offline") -> dict[str, Any]:
        with self._queued_lock:
            first = (app, from_node) not in self._held_moves
            self._held_moves[(app, from_node)] = {"action": action, "generation": generation}
        if first:
            what = "restore" if action == "restore" else "move"
            self._event("held", f"Held the queued {what} of '{app}' off {from_node}: {why}. "
                                f"{until}", app=app, node_id=from_node)
        return {"ok": False, "skipped": True, "held": True}

    def _release_move(self, app: str, from_node: str) -> None:
        with self._queued_lock:
            self._held_moves.pop((app, from_node), None)

    def _auto_redeploy(self, app: str, from_node: str, *, generation: str | None = None) -> dict[str, Any]:
        with self._app_lock(app):
            rec = self.controller.apps.load_apps_state(config_path=self.config_path()).get(app) or {}
            if rec.get("node_id") != from_node:
                self._release_move(app, from_node)
                return {"ok": False, "skipped": True}
            try:
                self._recheck_queued(app, rec, from_node, generation, want_mode="auto", stateful=self._is_stateful(app))
                res = self._deploy_elsewhere(app, rec, from_node, target_node=None, target_tier=None,
                                             reason="auto failover", auto_mode="auto", generation=generation)
            except _HeldForOutage as exc:
                return self._hold_move("redeploy", app, from_node, generation, str(exc))
            except _StaleAutoRestore as exc:
                self._release_move(app, from_node)
                self._event("skipped", f"Did not move '{app}' off {from_node}: {exc}; left in place",
                            app=app, node_id=from_node)
                return {"ok": False, "skipped": True}
            except OSError as exc:  # nothing may start before it is written down; tried again every round
                self._alert(f"failover:{app}:failed", f"Failover of '{app}' waits",
                            f"Cannot move '{app}' off {from_node} yet: {exc}. Check the storage of the Master",
                            severity="critical", node_id=from_node)
                return self._hold_move("redeploy", app, from_node, generation, str(exc), "It is tried again every round")
            self._release_move(app, from_node)
        if res.get("ok"):
            msg = (f"'{app}' was moved from {from_node} (offline) to {res['node_id']}. "
                   f"The old copy will be removed from {from_node} when it returns.{self._lost_settings(app, rec)}")
            self._event("moved", msg, app=app, node_id=from_node, to_node=res["node_id"])
            self._alert(f"failover:{app}:moved", f"'{app}' moved to {res['node_id']}", msg, severity="warning", node_id=from_node)
        else:
            msg = f"Could not move '{app}' off {from_node}: {res.get('error')}"
            if not res.get("uncertain_target"):
                msg += f". Retry with: pc failover restore {app} --to <node>"
            self._event("move_failed", msg, app=app, node_id=from_node)
            self._alert(f"failover:{app}:failed", f"Failover of '{app}' failed", msg, severity="critical", node_id=from_node)
            with self.store().edit() as st:
                if st["pending"].get(app, {}).get("uncertain_target"):
                    return res
                st["pending"][app] = {"app": app, "from_node": from_node, "since": int(self._now()),
                                      "expected_deployment_id": rec.get("deployment_id") or self._known_deployments.get((from_node, app), ""),
                                      "suggested_node": "", "note": str(res.get("error") or "")[:300], "stateless": True}
        return res

    def _auto_restore(self, app: str, from_node: str, *, generation: str | None = None) -> dict[str, Any]:
        if not self._still_down(from_node):
            self._release_move(app, from_node)
            return {"ok": False, "skipped": True}
        try:
            res = self.restore(app, to_node=None, confirmed=True, reason="auto restore", _auto_from=from_node,
                               _generation=generation)
        except _HeldForOutage as exc:
            return self._hold_move("restore", app, from_node, generation, str(exc))
        except _StaleAutoRestore as exc:
            self._release_move(app, from_node)
            self._event("skipped", f"Skipped automatic restore of '{app}': {exc}", app=app, node_id=from_node)
            return {"ok": False, "skipped": True}
        except (ValueError, KeyError, RuntimeError, OSError) as exc:
            res = {"ok": False, "error": str(exc)}
        self._release_move(app, from_node)
        if not res.get("ok"):
            arc = self.backups.latest_archive(app, verified_only=True) if self.backups is not None else None
            self._save_offers([self._restore_offer(app, from_node, self._apps_on(from_node).get(app, {}), arc, float(self._now()),
                                                   reason=f"automatic restore failed: {res.get('error')}")])
        return res

    def _undo_unrecorded(self, app: str, rec: dict[str, Any], res: dict[str, Any]) -> None:
        """Undo only the new instance whose ID the worker actually returned. Keep all data."""
        target = res["node_id"]
        service = res.get("service")
        dep = service.get("deployment_id") if isinstance(service, dict) else None
        apps = self.controller.apps
        try:
            current = apps.load_apps_state(config_path=self.config_path(), strict=True).get(app)
            if current == rec and isinstance(dep, str) and dep:
                with self.controller.config_lock:
                    node = self.controller.config.get_node(target)
                code, reply = apps._worker_request(
                    node, "POST", f"/services/{app}/action-if-current",
                    payload={"action": "remove", "if_deployment_id": dep, "purge_data": False}, timeout_sec=60.0,
                )
                if code == 200 and reply.get("ok"):
                    res["error"] += ". Removed the unrecorded service and kept its data"
                    return
        except (OSError, KeyError, ValueError, RuntimeError) as exc:
            LOG.warning("Cannot confirm cleanup of %s on %s: %s", app, target, exc)
        self._mark_uncertain(app, rec, res, target, dep)

    def _mark_uncertain(self, app: str, rec: dict[str, Any], res: dict[str, Any], target: str,
                        dep: str | None = None) -> None:
        src = rec["node_id"]
        msg = f"Two copies of '{app}' may be running. Inspect {src} and {target} before retrying."
        res.update(uncertain_target=target, error=f"{msg} {res['error']}")
        self._alert(f"failover:{app}:cleanup", "Check both copies", msg, severity="critical", node_id=target)
        with self.store().edit() as st:
            incident = st["pending"][app]
            incident.update(phase="check_destination", target_deployment_id=dep or incident["operation_id"], note=msg)
        self._event("cleanup_failed", msg, app=app, node_id=target)

    def reconcile(self, app: str, *, confirmed: bool = False,
                  expected_operation_id: str | None = None) -> dict[str, Any]:
        """Check interrupted placement. Clear only the journal, never a service or its data.

        `expected_operation_id` is the operation the operator was shown; any other one is refused.
        """
        app = validate_app_name(app)
        with self._app_lock(app):
            incident = self.store().load(strict=True)["pending"].get(app, {})
            target = incident.get("uncertain_target")
            src = incident.get("from_node")
            if not target or not src or src == target or not incident.get("operation_id"):
                raise ValueError(f"No identifiable interrupted recovery of '{app}'")
            if expected_operation_id is not None and incident["operation_id"] != expected_operation_id:
                raise ValueError(f"This is not the interrupted recovery of '{app}' you looked at. "
                                 "Check both phones again")
            apps = self.controller.apps
            rec = apps.load_apps_state(config_path=self.config_path(), strict=True).get(app, {})
            owner = rec.get("node_id")
            if owner not in (src, target) or rec.get("pending_move") or rec.get("previous_copy"):
                raise ValueError("Placement changed. Inspect the Master record and both workers")
            if owner == src:
                # The original phone may have failed permanently. Only the operator can
                # attest that a timed-out request is no longer in flight on the destination.
                if record_generation(rec) != incident.get("generation"):
                    raise ValueError("The original placement changed. Inspect both workers")
                rows = apps.list_deployed(node_ids=[target], require_complete=True)
                if any(row.get("name") == app for row in rows):
                    raise ValueError(f"An instance is still registered on {target}. Inspect both copies")
            else:
                # A crash can also occur just after the Master committed the new owner.
                rows = [r for r in apps.list_deployed(node_ids=[src, target], require_complete=True)
                        if r.get("name") == app]
                if (len(rows) != 1 or rows[0].get("node_id") != target or rows[0].get("status") != "running"
                        or rows[0].get("bootstrap_pending") or rows[0].get("inspection_ok") is False
                        or rows[0].get("deployment_id") != incident["operation_id"]
                        or rec.get("deployment_id") != incident["operation_id"]
                        or (incident.get("installation_id") and rec.get("installation_id") != incident["installation_id"])):
                    raise ValueError("Cannot confirm one expected running instance on the committed destination")
            result = {"app": app, "owner": owner, "from_node": src, "target": target,
                      "operation_id": incident["operation_id"], "cleared": False}
            if not confirmed:
                return result
            if apps.load_apps_state(config_path=self.config_path(), strict=True).get(app) != rec:
                raise ValueError("Placement changed while checking the workers")
            with self.store().edit() as st:
                if st["pending"].get(app) != incident:
                    raise ValueError("The incident changed while checking the workers")
                del st["pending"][app]
                remaining = [c for c in st["stale_copies"].get(app, []) if c.get("node_id") != src]
                if remaining:
                    st["stale_copies"][app] = remaining
                else:
                    st["stale_copies"].pop(app, None)
            self._event("reconciled", f"Operator confirmed '{app}' placement on {owner}", app=app, node_id=owner)
            return {**result, "cleared": True}

    def _journal(self, app: str, rec: dict[str, Any], target: str, operation_id: str, phase: str) -> None:
        src = rec["node_id"]
        with self.store().edit() as st:
            previous = st["pending"].get(app, {})
            if previous.get("uncertain_target") and previous.get("operation_id") != operation_id:
                raise ValueError(f"Check the existing copy of '{app}' and reconcile the earlier incident first")
            st["pending"][app] = {
                "app": app, "from_node": src, "since": int(self._now()), "suggested_node": "",
                "uncertain_target": target, "operation_id": operation_id, "phase": phase,
                "generation": record_generation(rec), "installation_id": rec.get("installation_id"),
                "expected_deployment_id": rec.get("deployment_id") or self._known_deployments.get((src, app), ""),
                "note": f"Recovery on {target} started. Check {src} and {target} before retrying.",
            }

    def _deploy_elsewhere(self, app: str, rec: dict[str, Any], from_node: str, *, target_node: str | None,
                          target_tier: int | None, reason: str, auto_mode: str = "", generation: str | None = None,
                          require_offline_poll: bool = True, plan: dict[str, Any] | None = None,
                          operation_id: str = "") -> dict[str, Any]:
        """Register the old copy as stale, then deploy the app on another phone using its saved settings."""
        dispatched = ""
        operation_id = operation_id or uuid.uuid4().hex

        def recheck(snaps: list[Any], target: str, adapter: str, persistent_dir: str) -> str:
            nonlocal dispatched
            stateful = self._is_stateful(app)
            arc = (plan or {}).get("backup")
            if stateful != bool(arc):
                raise ValueError("The app's data requirements changed. Review the recovery plan again")
            if arc and (adapter, persistent_dir) != (plan["adapter"], plan["persistent_dir"]):
                raise ValueError("The destination adapter or data directory changed after the restore")
            if auto_mode:
                policy = self._recheck_queued(app, rec, from_node, generation, want_mode=auto_mode,
                                              stateful=stateful, snaps=snaps, operation_id=operation_id)
                if arc:
                    self._check_age(arc, policy)
            else:
                src = next((s for s in snaps if s.node.id == from_node), None)
                if require_offline_poll and not source_unreachable(src):
                    raise ValueError(f"{from_node} is no longer confirmed offline. Check both phones before retrying")
                if self.controller.apps.load_apps_state(config_path=self.config_path(), strict=True).get(app) != rec:
                    raise ValueError("The app changed during placement. Check both phones before retrying")
            # Write ahead of the start request. A crash or full disk after dispatch must
            # leave a visible incident and suppress further automatic moves on restart.
            self._journal(app, rec, target, operation_id, "deploying")
            dispatched = target
            return operation_id

        self._record_stale_copy(app, from_node, reason, rec)
        ingress, save = self._ingress_and_save()
        ports = rec.get("ports") if isinstance(rec.get("ports"), list) and rec.get("ports") else None
        same_version: dict[str, Any] = {}
        if (plan or {}).get("backup") and target_node and rec.get("image") and rec.get("adapter") == plan["adapter"] == "tier3_docker":
            # The catalog may have moved on, and a newer version often cannot read the restored files. Only
            # `pc apps upgrade` changes the version of an app that keeps data.
            same_version["_upgrade"] = {"image": str(rec["image"]), "request": None, "keep_routes": False}
        try:
            res = self.controller.apps.deploy(
                app, target_node=target_node, target_tier=target_tier,
                env_overrides=rec.get("env") if isinstance(rec.get("env"), dict) else None,
                ports_override=ports, limits=rec.get("limits"), exclude_nodes={from_node},
                expose=bool(rec.get("expose", True)), ingress_manager=ingress, save_config_fn=save,
                start_ingress_listener=getattr(self.controller, "_battery_ingress_manager", None) is not None,
                config_path=self.config_path(), _failover_check=recheck, **same_version,
            )
        except _StaleAutoRestore:
            self._drop_stale_copy(app, from_node)
            raise
        except (ValueError, KeyError, OSError, RuntimeError) as exc:
            res = {"ok": False, "error": str(exc)}
        if res.get("record_failed"):
            self._undo_unrecorded(app, rec, res)
            if not res.get("uncertain_target"):
                with self.store().edit() as st:
                    st["pending"].pop(app, None)
        elif dispatched and not res.get("ok"):
            self._mark_uncertain(app, rec, res, dispatched)
        elif plan and plan.get("backup") and not res.get("ok"):
            self._alert(f"failover:{app}:staged", f"Check the staged data for '{app}'",
                        f"Data was staged on {target_node} but deployment did not complete. {res.get('error')}",
                        severity="critical", node_id=target_node or "")
        cur = self.controller.apps.load_apps_state(config_path=self.config_path()).get(app) or {}
        if cur.get("node_id") == from_node:
            self._drop_stale_copy(app, from_node)  # nothing moved, so the old copy is still the real one
        if res.get("ok"):
            with self.store().edit() as st:
                st["pending"].pop(app, None)
            moved = self._retarget_hostname_routes(app, from_node, str(res.get("node_id") or ""),
                                                   str(rec.get("adapter") or ""), str(res.get("adapter") or ""),
                                                   ingress, save)
            if moved:
                res["hostname_routes"] = moved
        return res

    def _retarget_hostname_routes(self, app: str, from_node: str, to_node: str, old_adapter: str,
                                  new_adapter: str, ingress: Any, save: Any) -> list[str]:
        """Point the app's friendly HTTPS hostnames (`*.home.arpa`) at the phone it now runs on."""
        if not to_node:
            return []
        with self.controller.config_lock:
            routes = [dict(r) for r in getattr(self.controller.config, "hostname_routes", []) or [] if isinstance(r, dict)]
            try:
                src = self.controller.config.get_node(from_node)
                dst = self.controller.config.get_node(to_node)
            except KeyError:
                return []
        transport = getattr(self.controller, "transport", None)
        old_hosts = {h for h in (src.host, getattr(src, "wifi_host", ""), getattr(src, "usb_host", "")) if h}
        try:
            if transport is not None:
                old_hosts.add(transport.data_host(src))
            new_host = transport.data_host(dst) if transport is not None else dst.host
        except Exception:
            new_host = dst.host
        port_map: dict[int, int] = {}
        try:
            prof = self.controller.apps.catalog.get_profile(app)
            for spec in prof.get("ports") or []:
                a = self.controller.apps._worker_port_for_adapter(prof, old_adapter or new_adapter, spec)
                b = self.controller.apps._worker_port_for_adapter(prof, new_adapter or old_adapter, spec)
                port_map[int(a)] = int(b)
        except Exception:
            port_map = {}
        moved: list[str] = []
        for r in routes:
            if r.get("app_name") != app or r.get("target_host") not in old_hosts:
                continue
            updated = {**r, "target_host": new_host,
                       "target_port": port_map.get(int(r.get("target_port") or 0), int(r.get("target_port") or 0))}
            try:
                ingress.register_hostname_route(updated, save_fn=save)
                moved.append(str(r.get("hostname")))
            except Exception as exc:
                self._event("hostname_failed",
                            f"Could not point https://{r.get('hostname')} at {to_node}: {exc}. "
                            f"Update it with `pc ingress hostname-add` or the dashboard", app=app, node_id=from_node)
        if moved:
            self._event("hostnames_moved", f"{', '.join(moved)} now point at {to_node} ({new_host})",
                        app=app, node_id=from_node, to_node=to_node)
        return moved

    def _check_age(self, arc: dict[str, Any], pol: FailoverPolicy) -> None:
        age = float(self._now()) - float(arc.get("created_at") or 0)
        if not 0 <= age <= pol.auto_restore_max_age_hours * 3600:
            raise ValueError(f"backup age outside automatic restore limit ({pol.auto_restore_max_age_hours:g} h)")

    def _plan(self, app: str, to_node: str | None, snapshot_id: str, require_offline_poll: bool,
              *, auto_from: str | None = None, generation: str | None = None) -> dict[str, Any]:
        from .apps import select_node_for_app

        rec = self.controller.apps.load_apps_state(config_path=self.config_path()).get(app)
        if auto_from and (rec or {}).get("node_id") != auto_from:
            raise _StaleAutoRestore("the recorded source changed")
        if not rec or not rec.get("node_id"):
            raise KeyError(f"'{app}' is not deployed (no record in apps_state.json)")
        src = str(rec["node_id"])
        if to_node == src:
            raise ValueError(f"'{app}' is already recorded on {src}")
        if rec.get("pending_move") or rec.get("previous_copy"):
            raise ValueError(f"'{app}' has an unfinished move. Check `pc apps ps` first")
        snaps = self.controller.poll_health()
        src_snap = next((s for s in snaps if s.node.id == src), None)
        if auto_from and not source_unreachable(src_snap):
            raise _StaleAutoRestore(f"{src} is no longer confirmed offline")
        if require_offline_poll and src_snap is not None and src_snap.online:
            raise ValueError(f"{src} is online. Use `pc apps move {app} --to <node>` to move a running app")
        if require_offline_poll and not source_unreachable(src_snap):
            raise ValueError(f"{src} is not confirmed offline. Check its health before restoring")
        uncertain = self.store().load(strict=True)["pending"].get(app, {}).get("uncertain_target")
        if uncertain:
            if auto_from:
                raise _StaleAutoRestore(f"Check the previous destination {uncertain} first")
            raise ValueError(f"Check the existing copy of '{app}' on {uncertain} first. Run pc failover reconcile {app}")
        if not auto_from and self.controller.apps.load_apps_state(config_path=self.config_path(), strict=True).get(app) != rec:
            raise ValueError("The placement changed while planning the restore. Retry")
        stateful = self._is_stateful(app)
        profile = self.controller.apps.catalog.get_profile(app)
        arc: dict[str, Any] | None = None
        tier: int | None = None
        if stateful:
            if self.backups is None:
                raise RuntimeError("Scheduled backups are not available on this Master")
            if snapshot_id:
                from .app_backups import verified_snapshot

                entry = self.backups.store().load(strict=True)["apps"].get(app) or {}
                arc = verified_snapshot(entry, rec, snapshot_id)
                if arc is None:
                    raise ValueError(f"Backup '{snapshot_id}' has no valid verification for this installation")
            else:
                arc = self.backups.latest_archive(app, verified_only=True)
            if arc is None:
                raise ValueError(f"No verified backup of '{app}' exists, so it cannot be restored elsewhere. "
                                 f"It will come back when {src} returns")
            tier = int(arc["tier"]) if isinstance(arc.get("tier"), int) and not isinstance(arc.get("tier"), bool) else None
        if auto_from:
            # Recheck the decision under the app lock after the potentially slow poll.
            current = self.controller.apps.load_apps_state(config_path=self.config_path()).get(app)
            if current != rec:
                raise _StaleAutoRestore("the app changed while the restore was being planned")
            pol = self._recheck_queued(app, rec, src, generation, want_mode="auto_restore", stateful=stateful,
                                       snaps=snaps)
            if arc is not None:
                self._check_age(arc, pol)
        with self.controller.config_lock:
            snap, _adapter, placement = select_node_for_app(
                profile, snaps, self.controller.config, target_node=to_node, target_tier=tier, exclude_nodes={src},
            )
        return {"rec": rec, "from_node": src, "stateful": stateful, "backup": arc, "tier": tier,
                "generation": record_generation(rec), "adapter": _adapter,
                "persistent_dir": profile.get("persistent_dir") or app,
                "dest": snap.node, "to_node": snap.node.id, "placement_reason": placement}

    def plan_restore(self, app: str, *, to_node: str | None = None, snapshot_id: str = "") -> dict[str, Any]:
        """Describe what `restore` would do (target phone, backup, data-loss window). No side effects."""
        clean = validate_app_name(app)
        plan = self._plan(clean, validate_node_id(to_node) if to_node else None, snapshot_id, True)
        return {k: v for k, v in plan.items() if k not in ("rec", "dest")} | {"app": clean}

    def restore(
        self,
        app: str,
        *,
        to_node: str | None,
        confirmed: bool = False,
        snapshot_id: str = "",
        expected_plan: dict[str, Any] | None = None,
        reason: str = "manual restore",
        require_offline_poll: bool = True,
        _auto_from: str | None = None,
        _generation: str | None = None,
    ) -> dict[str, Any]:
        """Bring `app` back on another phone. Stateful apps get the newest verified backup first.

        An offline poll cannot prove a partitioned writer stopped. Stateful restores need
        operator fencing and explicit confirmation.
        """
        clean = validate_app_name(app)
        target = validate_node_id(to_node) if to_node else None
        with self._app_lock(clean):
            plan = self._plan(clean, target, snapshot_id, require_offline_poll, auto_from=_auto_from,
                              generation=_generation)
            src, dest, arc, rec = plan["from_node"], plan["dest"], plan["backup"], plan["rec"]
            if expected_plan and any(expected_plan.get(key) != plan[key] for key in
                                     ("from_node", "to_node", "generation", "adapter", "persistent_dir", "backup")):
                raise ValueError("The restore plan changed after confirmation. Review the current plan and retry")
            if arc is not None and not confirmed:
                raise PermissionError(
                    f"Restoring '{clean}' loses changes made after its backup. Re-run with --yes to confirm")
            restored_files = 0
            operation_id = uuid.uuid4().hex
            if arc is not None:
                def before_send() -> None:
                    self._journal(clean, rec, dest.id, operation_id, "restoring")

                try:
                    resp = self.backups.restore_to_node(
                        clean, dest, arc, adapter=plan["adapter"], persistent_dir=plan["persistent_dir"],
                        before_send=before_send,
                    )
                except (ValueError, RuntimeError, OSError) as exc:
                    if self.store().load()["pending"].get(clean, {}).get("operation_id") == operation_id:
                        self._alert(f"failover:{clean}:copy", f"Restore of '{clean}' interrupted",
                                    f"Inspect the data on {dest.id} before retrying. {exc}",
                                    severity="critical", node_id=dest.id)
                    raise
                restored_files = int(resp.get("files_restored") or 0)
            res = self._deploy_elsewhere(clean, rec, src, target_node=dest.id, target_tier=plan["tier"], reason=reason,
                                         auto_mode="auto_restore" if _auto_from else "", generation=_generation,
                                         require_offline_poll=require_offline_poll, plan=plan, operation_id=operation_id)
        out = {**res, "app": clean, "from_node": src, "to_node": dest.id, "placement_reason": plan["placement_reason"],
               "restored_files": restored_files, "backup": arc}
        now = float(self._now())
        if res.get("ok"):
            if arc is not None:
                from .app_backups import describe_age

                msg = (f"'{clean}' was restored on {dest.id} from the backup taken {describe_age(arc.get('created_at'), now)} "
                       f"({arc.get('snapshot_id')}). Changes made on {src} after that backup are not included. "
                       f"The old copy on {src} keeps its data and will be stopped when {src} returns.")
            else:
                msg = f"'{clean}' was redeployed on {dest.id} (it keeps no data). The old copy on {src} will be removed when it returns."
            msg += self._lost_settings(clean, rec)
            self._event("restored", msg, app=clean, node_id=src, to_node=dest.id)
            self._alert(f"failover:{clean}:restored", f"'{clean}' restored on {dest.id}", msg, severity="warning", node_id=src)
        else:
            self._event("restore_failed", f"Restoring '{clean}' on {dest.id} failed: {res.get('error')}", app=clean, node_id=src)
        return out

    def fence_node(self, node_id: str) -> list[dict[str, Any]]:
        """Stop/unregister old copies of moved apps on a phone that came back (keeps their data)."""
        pol = self.policy()
        st = self.store().load()
        results: list[dict[str, Any]] = []
        with self.controller.config_lock:
            node = self.controller.config.get_node(node_id)
        for app, copies in sorted(st["stale_copies"].items()):
            for copy in copies:
                if copy.get("node_id") != node_id or copy.get("stopped"):
                    continue
                with self._app_lock(app):
                    if copy in self.store().load()["stale_copies"].get(app, []):
                        results.append(self._fence_one(app, node, copy, pol))
        return results

    def _fence_one(self, app: str, node: Any, copy: dict[str, Any], pol: FailoverPolicy) -> dict[str, Any]:
        apps = self.controller.apps
        rec = apps.load_apps_state(config_path=self.config_path(), strict=True).get(app) or {}
        confirmed = copy.get("superseded") or (rec.get("node_id") and (
            not copy.get("installation_id") or copy["installation_id"] == rec.get("installation_id")))
        if (not confirmed or
                self.store().load(strict=True)["pending"].get(app, {}).get("uncertain_target")):
            return {"app": app, "node_id": node.id, "action": "retry", "error": "Unconfirmed placement or installation"}
        if rec.get("node_id") == node.id:
            self._drop_stale_copy(app, node.id)  # the app was deliberately placed back here
            return {"app": app, "node_id": node.id, "action": "none", "reason": "app now lives here"}
        code, inv = apps._worker_request(node, "GET", "/services", timeout_sec=5.0)
        rows = inv.get("services") if code == 200 else None
        if not isinstance(rows, list):
            return {"app": app, "node_id": node.id, "action": "retry", "error": inv.get("error") or f"HTTP {code}"}
        live = next((r for r in rows if isinstance(r, dict) and r.get("name") == app), None)
        if live is None:
            self._drop_stale_copy(app, node.id)
            self._event("fenced", f"No old copy of '{app}' was left on {node.id}", app=app, node_id=node.id)
            return {"app": app, "node_id": node.id, "action": "none", "reason": "already gone"}
        expected = str(copy.get("deployment_id") or "")
        actual = str(live.get("deployment_id") or "")
        if not actual:
            return {"app": app, "node_id": node.id, "action": "retry", "error": "Missing worker deployment ID"}
        mismatch = bool(expected and actual and expected != actual)
        action = "stop" if (pol.return_action == "stop" or mismatch) else "remove"
        payload: dict[str, Any] = {"action": action, "purge_data": False}
        payload["if_deployment_id"] = actual
        path = f"/services/{app}/action-if-current"
        rc, resp = apps._worker_request(node, "POST", path, payload=payload, timeout_sec=60.0)
        if rc != 200 or not resp.get("ok"):
            err = resp.get("error") or f"HTTP {rc}"
            msg = (f"{node.id} is back, but stopping the old copy of '{app}' failed: {err}. Two copies may be running. "
                   f"Stop it by hand: pc apps remove {app} --node {node.id}")
            self._event("fence_failed", msg, app=app, node_id=node.id)
            self._alert(f"failover:{app}:fence", f"Old copy of '{app}' still on {node.id}", msg, severity="critical", node_id=node.id)
            return {"app": app, "node_id": node.id, "action": action, "ok": False, "error": err}
        if action == "remove":
            self._drop_stale_copy(app, node.id)
            why = f"so only the copy on {rec['node_id']} runs" if rec.get("node_id") else "because you removed the app meanwhile"
            msg = (f"{node.id} is back. The old copy of '{app}' was stopped and unregistered there {why}. "
                   f"Its data was kept on {node.id} in case you need it.")
        else:
            with self.store().edit() as st:
                for c in st["stale_copies"].get(app, []):
                    if c.get("node_id") == node.id:
                        c["stopped"] = True
            why = "it is not the copy the Master expected" if mismatch else "return_action is 'stop'"
            msg = (f"{node.id} is back. The old copy of '{app}' was stopped there ({why}). "
                   f"Remove it once you have checked it: pc apps remove {app} --node {node.id}")
        self._event("fenced", msg, app=app, node_id=node.id)
        self._alert(f"failover:{app}:fenced", f"Old copy of '{app}' stopped on {node.id}", msg, severity="warning", node_id=node.id)
        return {"app": app, "node_id": node.id, "action": action, "ok": True}

    # -- status -----------------------------------------------------------

    def held_moves(self) -> list[dict[str, Any]]:
        with self._queued_lock:
            return [{"app": a, "from_node": n, "action": j["action"]} for (a, n), j in sorted(self._held_moves.items())]

    def recovery_outlook(self, app: str, usable: dict[str, Any] | None, *, pol: FailoverPolicy,
                         now: float) -> dict[str, Any]:
        """What automatic failover would do for `app` if its phone failed now. Mirrors `_on_down`."""
        stateful = self._is_stateful(app)
        mode = pol.mode_for(app, stateful=stateful)
        out: dict[str, Any] = {"mode": mode, "keeps_data": stateful, "automatic": "blocked", "why": ""}
        if not pol.enabled:
            out.update(automatic="off", why="Automatic failover is off")
        elif mode == "pinned":
            out["why"] = "Pinned: it stays down until this phone returns"
        elif mode == "auto":
            out.update(automatic="ready", why="Keeps no data, so it moves to another phone automatically")
        elif mode == "manual":
            out["why"] = ("Keeps data, so it is not moved automatically. The alert gives the restore command"
                          if usable else "Keeps data and has no verified backup, so it stays down until this phone returns")
        else:
            age_h = (now - float(usable.get("created_at") or 0)) / 3600 if usable else 0.0
            if stateful and not pol.fenced_by_operator(app):
                out["why"] = 'Automatic restore needs "fencing": "operator" in this app\'s failover settings'
            elif not usable:
                out["why"] = "No verified backup yet"
            elif age_h > pol.auto_restore_max_age_hours:
                out["why"] = (f"The newest verified backup is {age_h:.0f} h old "
                              f"(limit {pol.auto_restore_max_age_hours:g} h)")
            else:
                out.update(automatic="ready", why="Restores automatically on another phone from the newest verified backup")
        return out

    def status(self, *, event_limit: int = 20) -> dict[str, Any]:
        now = float(self._now())
        try:
            pol = self.policy()
            err = ""
        except ValueError as exc:
            pol, err = FailoverPolicy(), str(exc)
        st = self.store().load()
        nodes = {nid: self.tracker.describe(nid, now, pol) for nid in self._worker_ids()}
        apps_state = self.controller.apps.load_apps_state(config_path=self.config_path())
        stateful = {app: self._is_stateful(app) for app in sorted(apps_state)}
        modes = {app: pol.mode_for(app, stateful=stateful[app]) for app in sorted(apps_state)}
        held = self.held_moves()
        return {
            "enabled": pol.enabled,
            "policy_error": err or st.get("state_error", ""),
            "now": int(now),
            "grace_sec": pol.grace_sec,
            "min_failed_polls": pol.min_failed_polls,
            "recovery_sec": pol.recovery_sec,
            "return_action": pol.return_action,
            "nodes": nodes,
            "app_modes": modes,
            "operator_fenced": sorted(a for a in apps_state if pol.fenced_by_operator(a)),
            "needs_fencing": [a for a, m in modes.items()
                              if m == "auto_restore" and stateful[a] and not pol.fenced_by_operator(a)],
            "held_moves": held,
            "pending": list(st["pending"].values()),
            "stale_copies": [{"app": a, **c} for a, cs in sorted(st["stale_copies"].items()) for c in cs],
            "events": list(reversed(st["events"][-max(0, int(event_limit)):])),
        }


__all__ = [
    "FailoverManager",
    "FailoverPolicy",
    "FailoverStateStore",
    "NodeHealthTracker",
    "NodeWatch",
]
