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

All timing uses an injectable clock; tests never sleep. Python 3.9+ standard library only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import queue
import threading
import time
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
    last_error: str = ""


class NodeHealthTracker:
    """Turn raw online/offline polls into debounced `down` / `returned` / `recovered` events."""

    def __init__(self) -> None:
        self.nodes: dict[str, NodeWatch] = {}

    def observe(self, node_id: str, online: bool, now: float, pol: FailoverPolicy, error: str = "") -> str | None:
        w = self.nodes.setdefault(node_id, NodeWatch())
        if online:
            w.fail_count = 0
            w.first_fail_at = 0.0
            if w.state == SUSPECT:
                w.state = ONLINE  # a blip: never reached the grace period
                return "blip"
            if w.state == DOWN:
                w.state = RECOVERING
                w.ok_since = now
                if pol.recovery_sec <= 0:
                    w.state, w.handled, w.down_since = ONLINE, False, 0.0
                    return "returned+recovered"
                return "returned"
            if w.state == RECOVERING and now - w.ok_since >= pol.recovery_sec:
                w.state, w.handled, w.down_since = ONLINE, False, 0.0
                return "recovered"
            return None
        w.last_error = error
        if w.state == ONLINE:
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

    def load(self) -> dict[str, Any]:
        import json

        try:
            if self.path.is_symlink():
                raise ValueError(f"Refusing symlink at {self.path}")
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raw = {}
        except (OSError, ValueError) as exc:
            LOG.warning("Ignoring unreadable failover state %s: %s", self.path, exc)
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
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
            data = self.load()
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
        self._now = now_fn or time.time
        self._backups = backups
        self._run_async = run_async
        self.tracker = NodeHealthTracker()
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

    def _event(self, kind: str, message: str, **fields: Any) -> dict[str, Any]:
        ev = {"at": int(self._now()), "kind": kind, "message": message, **{k: v for k, v in fields.items() if v is not None}}
        with self.store().edit() as st:
            st["events"].append(ev)
        LOG.info("Failover: %s", message)
        return ev

    @contextmanager
    def _app_lock(self, app: str) -> Iterator[None]:
        """Serialize failover work on one app between the daemon and `pc failover restore`."""
        d = self.config_path().parent
        d.mkdir(parents=True, exist_ok=True)
        with exclusive_file_lock(d / f".failover-{app}.lock"):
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

    # -- daemon tick ------------------------------------------------------

    def tick(self, snapshots: list[Any]) -> list[tuple[str, str]]:
        """Feed one round of health polls. Returns the `(action, app)` work queued this round."""
        now = float(self._now())
        try:
            pol = self.policy()
        except ValueError as exc:
            if str(exc) != self._last_policy_error:
                self._last_policy_error = str(exc)
                LOG.warning("Automatic failover is paused: %s", exc)
            return []
        self._last_policy_error = ""
        workers = set(self._worker_ids())
        self._last_snapshots = list(snapshots)
        planned: list[tuple[str, str]] = []
        st = self.store().load()
        stale_nodes = {c.get("node_id") for copies in st["stale_copies"].values() for c in copies if not c.get("stopped")}

        for snap in snapshots:
            nid = snap.node.id
            if nid not in workers:
                continue
            if snap.online and isinstance(snap.health, dict):
                for svc in snap.health.get("managed_services") or []:
                    if isinstance(svc, dict) and svc.get("name") and svc.get("deployment_id"):
                        self._known_deployments[(nid, str(svc["name"]))] = str(svc["deployment_id"])
            change = self.tracker.observe(nid, bool(snap.online), now, pol, error=getattr(snap, "error", "") or "")
            if pol.enabled and change == "down":
                self._event("node_down", f"{nid} has been unreachable for {pol.grace_sec}s or more", node_id=nid)
            elif pol.enabled and change in ("returned", "returned+recovered"):
                self._event("node_returned", f"{nid} is reachable again", node_id=nid)
            if change in ("recovered", "returned+recovered") and st["pending"]:
                planned += self._on_recovered(nid)
            # Fence first, on the very first successful contact: before both copies can serve.
            if snap.online and nid in stale_nodes and now >= self._fence_next.get(nid, 0.0):
                self._fence_next[nid] = now + FENCE_RETRY_SEC
                planned += self._enqueue("fence", nid, {"node_id": nid})

        if not pol.enabled:
            return self._drain(planned)
        down = [n for n in workers if self.tracker.nodes.get(n, NodeWatch()).state in (DOWN, SUSPECT)]
        unhandled = [n for n in sorted(workers) if (w := self.tracker.nodes.get(n)) and w.state == DOWN and not w.handled]
        with self._queued_lock:
            held = dict(self._held_moves)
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
            except Exception:
                LOG.exception("Failover %s crashed for %s", action, payload)
            finally:
                with self._queued_lock:
                    self._queued.discard(payload.get("_tag"))

    def _on_down(self, nid: str, pol: FailoverPolicy, now: float) -> list[tuple[str, str]]:
        w = self.tracker.nodes[nid]
        w.handled = True
        if self._intentionally_off(nid):
            self._event("skipped", f"{nid} was switched off on purpose by the charge loop; its apps were left alone", node_id=nid)
            return []
        planned: list[tuple[str, str]] = []
        apps = self._apps_on(nid)
        if not apps:
            self._event("no_apps", f"{nid} is down but runs no managed apps", node_id=nid)
            return []
        for app, rec in apps.items():
            if rec.get("pending_move"):
                self._event("skipped", f"'{app}' has a move in progress; left alone", app=app, node_id=nid)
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
            self._offer_restore(app, nid, arc, now, reason=reason)
        return planned

    def _offer_restore(self, app: str, nid: str, arc: dict[str, Any] | None, now: float, *, reason: str = "") -> None:
        suggestion = self._suggest_node(app, nid)
        with self.store().edit() as st:
            st["pending"][app] = {
                "app": app, "from_node": nid, "since": int(now), "suggested_node": suggestion or "",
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
        self._event("restore_offered" if arc else "no_backup", msg, app=app, node_id=nid)
        self._alert(f"failover:{app}:down", f"'{app}' is down", msg, severity="critical", node_id=nid)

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

    def _on_recovered(self, nid: str) -> list[tuple[str, str]]:
        with self.store().edit() as st:
            back = [a for a, p in st["pending"].items() if p.get("from_node") == nid]
            for a in back:
                st["pending"].pop(a, None)
        for app in back:
            msg = f"{nid} is back and '{app}' is running there again; no restore needed"
            self._event("resolved", msg, app=app, node_id=nid)
            self._alert(f"failover:{app}:resolved", f"'{app}' is back", msg, severity="info", node_id=nid)
        return []

    # -- actions ----------------------------------------------------------

    def _record_stale_copy(self, app: str, node_id: str, reason: str) -> None:
        dep = self._known_deployments.get((node_id, app), "")
        with self.store().edit() as st:
            copies = [c for c in st["stale_copies"].get(app, []) if c.get("node_id") != node_id]
            copies.append({"node_id": node_id, "deployment_id": dep, "since": int(self._now()), "reason": reason})
            st["stale_copies"][app] = copies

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

    def _outage_hold(self, pol: FailoverPolicy, snaps: list[Any]) -> str:
        """Resample the down fraction from the tracker and a fresh poll. Returns why to hold, or ''."""
        workers = set(self._worker_ids())
        states = dict(self.tracker.nodes)
        down = {n for n in workers if states.get(n, NodeWatch()).state in (DOWN, SUSPECT)}
        down.update(s.node.id for s in snaps if s.node.id in workers and not s.online)
        if too_many_down(len(workers), len(down), pol.max_down_fraction):
            return f"{len(down)} of {len(workers)} worker phones are offline at once"
        return ""

    def _recheck_queued(self, app: str, rec: dict[str, Any], src: str, generation: str | None, *,
                        want_mode: str, stateful: bool, snaps: list[Any] | None = None) -> FailoverPolicy:
        """Re-validate a queued automatic move under the app lock, right before its first side effect."""
        if generation is not None and record_generation(rec) != generation:
            raise _StaleAutoRestore("the app was redeployed or its settings changed after the move was queued")
        if snaps is None:
            snaps = self.controller.poll_health()
        src_snap = next((s for s in snaps if s.node.id == src), None)
        if src_snap is None or src_snap.online or not self._still_down(src):
            raise _StaleAutoRestore(f"{src} came back before the move ran")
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

    def _hold_move(self, action: str, app: str, from_node: str, generation: str | None, why: str) -> dict[str, Any]:
        with self._queued_lock:
            first = (app, from_node) not in self._held_moves
            self._held_moves[(app, from_node)] = {"action": action, "generation": generation}
        if first:
            what = "restore" if action == "restore" else "move"
            self._event("held", f"Held the queued {what} of '{app}' off {from_node}: {why}. "
                                "It runs once fewer phones are offline", app=app, node_id=from_node)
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
            except _HeldForOutage as exc:
                return self._hold_move("redeploy", app, from_node, generation, str(exc))
            except _StaleAutoRestore as exc:
                self._release_move(app, from_node)
                self._event("skipped", f"Did not move '{app}' off {from_node}: {exc}; left in place",
                            app=app, node_id=from_node)
                return {"ok": False, "skipped": True}
            self._release_move(app, from_node)
            res = self._deploy_elsewhere(app, rec, from_node, target_node=None, target_tier=None, reason="auto failover")
        if res.get("ok"):
            msg = (f"'{app}' was moved from {from_node} (offline) to {res['node_id']}. "
                   f"The old copy will be removed from {from_node} when it returns.")
            self._event("moved", msg, app=app, node_id=from_node, to_node=res["node_id"])
            self._alert(f"failover:{app}:moved", f"'{app}' moved to {res['node_id']}", msg, severity="warning", node_id=from_node)
        else:
            msg = (f"Could not move '{app}' off {from_node}: {res.get('error')}. "
                   f"It stays down. Retry with: pc failover restore {app} --to <node>")
            self._event("move_failed", msg, app=app, node_id=from_node)
            self._alert(f"failover:{app}:failed", f"Failover of '{app}' failed", msg, severity="critical", node_id=from_node)
            with self.store().edit() as st:
                st["pending"][app] = {"app": app, "from_node": from_node, "since": int(self._now()),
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
            self._offer_restore(app, from_node, arc, float(self._now()), reason=f"automatic restore failed: {res.get('error')}")
        return res

    def _deploy_elsewhere(self, app: str, rec: dict[str, Any], from_node: str, *, target_node: str | None,
                          target_tier: int | None, reason: str) -> dict[str, Any]:
        """Register the old copy as stale, then deploy the app on another phone using its saved settings."""
        self._record_stale_copy(app, from_node, reason)
        ingress, save = self._ingress_and_save()
        ports = rec.get("ports") if isinstance(rec.get("ports"), list) and rec.get("ports") else None
        try:
            res = self.controller.apps.deploy(
                app, target_node=target_node, target_tier=target_tier,
                env_overrides=rec.get("env") if isinstance(rec.get("env"), dict) else None,
                ports_override=ports, exclude_nodes={from_node},
                expose=bool(rec.get("expose", True)), ingress_manager=ingress, save_config_fn=save,
                start_ingress_listener=getattr(self.controller, "_battery_ingress_manager", None) is not None,
                config_path=self.config_path(),
            )
        except (ValueError, KeyError, OSError, RuntimeError) as exc:
            res = {"ok": False, "error": str(exc)}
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
        if auto_from and (src_snap is None or src_snap.online):
            raise _StaleAutoRestore(f"{src} is no longer confirmed offline")
        if require_offline_poll and src_snap is not None and src_snap.online:
            raise ValueError(f"{src} is online. Use `pc apps move {app} --to <node>` to move a running app")
        stateful = self._is_stateful(app)
        profile = self.controller.apps.catalog.get_profile(app)
        arc: dict[str, Any] | None = None
        tier: int | None = None
        if stateful:
            if self.backups is None:
                raise RuntimeError("Scheduled backups are not available on this Master")
            if snapshot_id:
                entry = self.backups.store().load()["apps"].get(app) or {}
                arc = next((dict(a) for a in entry.get("archives") or [] if a.get("snapshot_id") == snapshot_id), None)
                if arc is None:
                    raise ValueError(f"No backup '{snapshot_id}' of '{app}' is recorded. See `pc backup status`")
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
                age = float(self._now()) - float(arc.get("created_at") or 0)
                if not 0 <= age <= pol.auto_restore_max_age_hours * 3600:
                    raise ValueError(f"backup age outside automatic restore limit ({pol.auto_restore_max_age_hours:g} h)")
        with self.controller.config_lock:
            snap, _adapter, placement = select_node_for_app(
                profile, snaps, self.controller.config, target_node=to_node, target_tier=tier, exclude_nodes={src},
            )
        return {"rec": rec, "from_node": src, "stateful": stateful, "backup": arc, "tier": tier,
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
        reason: str = "manual restore",
        require_offline_poll: bool = True,
        _auto_from: str | None = None,
        _generation: str | None = None,
    ) -> dict[str, Any]:
        """Bring `app` back on another phone. Stateful apps get the newest verified backup first.

        Refuses when the app's current phone is reachable (use `pc apps move` then), so a restore
        can never create a second live copy. Stateful restores need `confirmed=True`.
        """
        clean = validate_app_name(app)
        target = validate_node_id(to_node) if to_node else None
        with self._app_lock(clean):
            plan = self._plan(clean, target, snapshot_id, require_offline_poll, auto_from=_auto_from,
                              generation=_generation)
            src, dest, arc, rec = plan["from_node"], plan["dest"], plan["backup"], plan["rec"]
            if arc is not None and not confirmed:
                raise PermissionError(
                    f"Restoring '{clean}' loses changes made after its backup. Re-run with --yes to confirm")
            restored_files = 0
            if arc is not None:
                self._record_stale_copy(clean, src, reason)
                try:
                    resp = self.backups.restore_to_node(clean, dest, arc)
                except Exception:
                    self._drop_stale_copy(clean, src)
                    raise
                restored_files = int(resp.get("files_restored") or 0)
            res = self._deploy_elsewhere(clean, rec, src, target_node=dest.id, target_tier=plan["tier"], reason=reason)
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
                results.append(self._fence_one(app, node, copy, pol))
        return results

    def _fence_one(self, app: str, node: Any, copy: dict[str, Any], pol: FailoverPolicy) -> dict[str, Any]:
        apps = self.controller.apps
        rec = apps.load_apps_state(config_path=self.config_path()).get(app) or {}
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
        mismatch = bool(expected and actual and expected != actual)
        action = "stop" if (pol.return_action == "stop" or mismatch) else "remove"
        payload: dict[str, Any] = {"action": action, "purge_data": False}
        dep = actual or expected
        if dep:
            payload["if_deployment_id"] = dep
        path = f"/services/{app}/" + ("action-if-current" if dep else "action")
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
            msg = (f"{node.id} is back. The old copy of '{app}' was stopped and unregistered there so only the copy on "
                   f"{rec.get('node_id')} runs. Its data was kept on {node.id} in case you need it.")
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
            "policy_error": err,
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
