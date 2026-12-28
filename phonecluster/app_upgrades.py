"""Upgrade deployed container apps to the version in the catalog, and go back (`pc apps upgrade | rollback`).

The catalog's image versions move on, but an app that already runs stays on the image it was deployed with.
This compares the two and upgrades one app at a time, on the phone it runs on:

1. The phone downloads the new image while the old version keeps running.
2. An app that keeps data gets a fresh backup, and that backup is checked. No good backup, no upgrade.
3. The new version replaces the old one with the same settings, logins, limits, ports and routes.
4. The Master waits until it stays up, answers on its port and passes its own health check.
5. If it does not, the phone puts back exactly what it replaced. The phone keeps that definition itself
   (`previous` in its services.json), because the profile may have changed in more than the image.

Files are never overwritten: after a failed upgrade the old version sees what the new one left, and the result
names the backup from before. `config/app_upgrades.json` holds the last upgrade of each app, and an entry that
says `pending` while one is under way, so that a Master that died halfway can tell what happened.

Lock order: the backup job lock, then the app's operation lock. One operation lock spans steps 2 to 5.
"""

from __future__ import annotations

import json
import logging
import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import IngressRouteConfig, exclusive_file_lock, validate_app_name
from .pin_updates import parse_image_reference, parse_version
from .profile_updates import bump_kind

LOG = logging.getLogger("phonecluster.app_upgrades")

UPGRADE_FEATURE = "app_upgrade"  # advertised by workers in GET /health `service_features`
HISTORY_FILENAME = "app_upgrades.json"
MAX_HISTORY_APPS = 200
DEFAULT_WAIT_SEC = 300.0  # the first start of a new version migrates its data, on an old phone
MIN_WAIT_SEC, MAX_WAIT_SEC = 30.0, 3600.0
DOWNLOAD_WAIT_SEC = 3600.0
MIN_FREE_GB = 1.0
POLL_SEC = 3.0
DOWNLOADS_AHEAD = 4  # `--all`: the next upgrades whose phones may download already
STABLE_SEC = 10.0
STABLE_AFTER_RESTART_SEC = 45.0
MAX_RESTARTS = 5
HEALTH_START_SEC = 120.0  # how long a health check the old version did not have may say "starting"
GUIDE = "docs/SETUP_GUIDE.md, \"Put the data from before an upgrade back\""


class UpgradeRefused(ValueError):
    """Nothing was changed. `kind`: "major" needs --allow-major, "phone" concerns only the app's own phone."""

    def __init__(self, message: str, kind: str = "") -> None:
        super().__init__(message)
        self.kind = kind


class _Changed(Exception):
    """Another command replaced the app while this one was watching it."""


# --------------------------------------------------------------------------- comparing images


def version_label(image: str) -> str:
    """`17.2` for `postgres:17.2`: what people call the version."""
    try:
        ref = parse_image_reference(image)
    except ValueError:
        return image[:80]
    return ref.tag or (ref.digest[:19] if ref.digest else "latest")


def compare_images(running: str, target: str, *, stateful: bool) -> dict[str, Any]:
    """How `target` relates to `running`: `status` is current, update, downgrade or unknown.

    `major` marks a step that needs an explicit yes: the app keeps data and the first number of its version changes
    (below 1.0 also the second), or the size of the step cannot be told.
    """
    def out(status: str, reason: str, major: bool = False) -> dict[str, Any]:
        return {"status": status, "major": major, "reason": reason}

    try:
        a, b = parse_image_reference(running), parse_image_reference(target)
    except ValueError as exc:
        return out("unknown", f"Cannot compare the versions: {exc}")
    va, vb = parse_version(a.tag), parse_version(b.tag)
    for ref, ver in ((a, va), (b, vb)):
        if ver is None and not ref.digest:
            if ref is a and vb is not None:  # `ServiceSupervisor._newer_than` compares the two images on the phone
                return out("unknown", f"'{a.tag or 'latest'}' names no fixed version. The phone compares both and keeps the running "
                                      f"one if that is newer than {b.tag}.", stateful)
            return out("unknown", f"'{ref.tag or 'latest'}' names no fixed version, so there is nothing to compare.", stateful)
    if running == target:
        return out("current", "Up to date.")
    old, new = version_label(running), version_label(target)
    if (a.registry, a.repository) != (b.registry, b.repository):
        return out("update", f"The catalog now uses another image: {target}." + (
            " The app keeps data, and the new image may not be able to read it." if stateful else ""), stateful)
    if va is None or vb is None or va.family != vb.family:
        return out("update", f"{old} → {new}." + (
            " The app keeps data, and the size of this step cannot be told from the names." if stateful else ""), stateful)
    shorter = min(va.precision, vb.precision)
    if vb.key < va.key and not (va.precision != vb.precision and va.nums[:shorter] == vb.nums[:shorter]):
        return out("downgrade", f"The catalog has an older version: {old} → {new}." + (
            " The app keeps data, and an older version often cannot read newer files." if stateful else ""), stateful)
    if stateful and bump_kind(a.tag, b.tag) == "major":
        return out("update", f"Big step: {old} → {new}. The app keeps data, and the new version may not be able to "
                             "read the old files.", True)
    return out("update", f"{old} → {new}.")


def _merged_ports(wanted: list[dict[str, Any]], recorded: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The app's ports as they are, unless the new version no longer listens on one of them.

    Then the profile's list counts, with the recorded entry for every port that stayed. A port that is new keeps
    the app's restriction to certain hosts, so an upgrade never opens an app wider.
    """
    have = {(p.get("proto"), p.get("internal")): p for p in recorded}
    want = {(p.get("proto"), p.get("internal")) for p in wanted}
    if set(have) <= want:
        return list(recorded)
    limit = next((p["allow_from"] for p in recorded if p.get("allow_from")), None)
    return [have.get((p.get("proto"), p.get("internal"))) or ({**p, "allow_from": limit} if limit else p) for p in wanted]


# --------------------------------------------------------------------------- config/app_upgrades.json


class UpgradeHistory:
    """Per app: `last` (how the last try ended), `rollback` (what to go back to) and `pending` (under way)."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def load(self) -> dict[str, dict[str, Any]]:
        try:
            if self.path.is_symlink():
                raise ValueError("it is a symlink")
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            apps = raw.get("apps") if isinstance(raw, dict) and raw.get("schema_version") == 1 else None
            if not isinstance(apps, dict) or any(
                not isinstance(e, dict) or any(not isinstance(e.get(k, {}), dict) for k in ("last", "rollback", "pending"))
                for e in apps.values()
            ):
                raise ValueError("unexpected content")
            return apps
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            raise UpgradeRefused(f"Cannot read the upgrade history {self.path}: {exc}. Upgrades and going back wait "
                                 "until it is repaired or moved away") from exc

    @contextmanager
    def edit(self, app: str) -> Iterator[dict[str, Any]]:
        from .state_vault import _atomic_write_bytes

        self.path.parent.mkdir(parents=True, exist_ok=True)
        with exclusive_file_lock(self.path.with_name(f".{self.path.name}.lock")):
            apps = self.load()
            entry = apps.setdefault(app, {})
            yield entry
            idle = sorted((n for n, e in apps.items() if n != app and not e.get("pending")),
                          key=lambda n: float((apps[n].get("last") or {}).get("at") or 0))
            for name in idle[:max(0, len(apps) - MAX_HISTORY_APPS)]:
                del apps[name]
            payload = {"schema_version": 1, "apps": apps}
            _atomic_write_bytes(self.path, (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)


def _superseded(pending: dict[str, Any], rec: dict[str, Any] | None) -> bool:
    """The app was deployed again, moved or restored since that upgrade was cut short, so there is nothing to finish."""
    now_id = (rec or {}).get("deployment_id")
    return bool(now_id) and now_id not in {pending.get(k) for k in ("previous_deployment_id", "deployment_id", "rollback_id")}


def _process_alive(pid: Any) -> bool:
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass
    return True


class AppUpgradeManager:
    """`controller.app_upgrades`: compare, upgrade and go back. The three timing functions are for tests."""

    def __init__(self, controller: Any, *, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic, now: Callable[[], float] = time.time) -> None:
        self.controller = controller
        self._sleep, self._clock, self._now = sleep, clock, now
        self._seen_images: dict[tuple[str, str], str] = {}  # (app, deployment) -> image, for records without one

    # -- plumbing ---------------------------------------------------------

    def config_path(self) -> Path:
        return self.controller.app_backups.config_path()

    def history(self) -> UpgradeHistory:
        return UpgradeHistory(self.config_path().parent / HISTORY_FILENAME)

    def _records(self, *, strict: bool = True) -> dict[str, dict[str, Any]]:
        return self.controller.apps.load_apps_state(config_path=self.config_path(), strict=strict)

    def _node(self, node_id: str) -> Any:
        with self.controller.config_lock:
            return self.controller.config.get_node(node_id)

    def _profile(self, app: str) -> tuple[dict[str, Any] | None, str]:
        try:
            profile = self.controller.apps.catalog.get_profile(app)
        except KeyError:
            return None, "The catalog has no profile for this app any more, so there is nothing to compare."
        except (ValueError, OSError) as exc:
            return None, f"The profile of this app cannot be read: {exc}"
        if profile.get("type") != "app" or not (profile.get("adapters") or {}).get("tier3_docker", {}).get("image"):
            return None, "The catalog no longer runs this app in a container."
        return profile, ""

    # -- what is outdated ---------------------------------------------------

    def check_deployed_upgrades(self, *, ask_workers: bool = True) -> list[dict[str, Any]]:
        """One entry per deployed app. Asks a phone only when the Master's record does not name the image."""
        records = {app: r for app, r in sorted(self._records(strict=False).items()) if r.get("node_id")}
        history_error = ""
        try:
            history = self.history().load()
        except UpgradeRefused as exc:
            history, history_error = {}, str(exc)
        if ask_workers:
            self._ask_images(records)
        out: list[dict[str, Any]] = []
        for app, rec in records.items():
            row: dict[str, Any] = {
                "app": app, "node_id": str(rec["node_id"]), "applicable": rec.get("adapter") == "tier3_docker",
                "running_image": "", "target_image": "", "running_version": "", "target_version": "",
                "stateful": False, "up_to_date": None, "update_available": False, "downgrade": False, "major": False, "reason": "",
            }
            out.append(row)
            if not row["applicable"]:
                row["reason"] = "Runs without a container. The updates of its phone cover it."
                continue
            row["running_image"] = image = str(rec.get("image") or self._seen_images.get((app, str(rec.get("deployment_id") or ""))) or "")
            row["running_version"] = version_label(image) if image else ""
            profile, why = self._profile(app)
            row["stateful"] = profile is None or bool(profile.get("move_requires_restore"))
            if profile is None:
                row["reason"] = why
            else:
                row["target_image"] = target = str(profile["adapters"]["tier3_docker"]["image"])
                row["target_version"] = version_label(target)
                if not image:
                    row["reason"] = f"{row['node_id']} did not say which version runs. Is it on, and is its PhoneCluster up to date?"
                else:
                    diff = compare_images(image, target, stateful=row["stateful"])
                    row.update(major=diff["major"], reason=diff["reason"], downgrade=diff["status"] == "downgrade",
                               up_to_date={"unknown": None, "current": True}.get(diff["status"], False),
                               update_available=diff["status"] == "update")
            self._add_history(row, rec, history.get(app) or {}, history_error)
        return out

    def _add_history(self, row: dict[str, Any], rec: dict[str, Any], entry: dict[str, Any], error: str) -> None:
        if error:
            row["history_error"] = error
        if entry.get("last"):
            row["last"] = {k: entry["last"].get(k) for k in
                           ("result", "at", "from_image", "to_image", "snapshot_id", "message") if entry["last"].get(k)}
        pending, back = entry.get("pending") or {}, entry.get("rollback") or {}
        if pending and not _superseded(pending, rec):
            running = _process_alive(pending.get("pid")) and 0 <= self._now() - float(pending.get("at") or 0) < 2 * 3600
            row["upgrade_running" if running else "interrupted"] = True
            row["rollback"] = self._rollback_info(pending)
        elif back and back.get("deployment_id") == rec.get("deployment_id"):
            row["rollback"] = self._rollback_info(back)

    def _rollback_info(self, info: dict[str, Any]) -> dict[str, Any]:
        return {"image": info.get("previous_image") or "", "version": version_label(str(info.get("previous_image") or "")),
                "at": info.get("at"), "snapshot_id": info.get("snapshot_id") or "", "warnings": self._data_warnings(info)}

    def _ask_images(self, records: dict[str, dict[str, Any]]) -> None:
        missing = {app: r for app, r in records.items() if r.get("adapter") == "tier3_docker" and not r.get("image")
                   and (app, str(r.get("deployment_id") or "")) not in self._seen_images}
        if not missing:
            return
        try:
            rows = self.controller.apps.list_deployed(node_ids=sorted({str(r["node_id"]) for r in missing.values()}))
        except (OSError, ValueError, KeyError) as exc:
            LOG.debug("Could not ask the phones for their images: %s", exc)
            return
        for row in rows:
            rec = missing.get(str(row.get("name")))
            if rec and row.get("node_id") == rec["node_id"] and row.get("image") and (
                    not rec.get("deployment_id") or rec["deployment_id"] == row.get("deployment_id")):
                self._seen_images[(str(row["name"]), str(rec.get("deployment_id") or ""))] = str(row["image"])

    # -- may it happen now? -------------------------------------------------

    def _preflight(self, app: str, rec: dict[str, Any] | None) -> tuple[Any, Any, dict[str, Any]]:
        """`(node, health snapshot, the app on its phone)`, or UpgradeRefused with the reason."""
        if not rec or not rec.get("node_id"):
            raise UpgradeRefused(f"'{app}' is not deployed. See `pc apps ps`")
        if rec.get("adapter") != "tier3_docker":
            raise UpgradeRefused(f"'{app}' runs without a container. The updates of its phone cover it")
        if rec.get("previous_copy"):
            left = rec["previous_copy"]["node_id"]
            raise UpgradeRefused(f"An old copy of '{app}' is still registered on {left}. Remove it first (its data stays there): "
                                 f"`pc apps remove {app} --node {left}`")
        if rec.get("pending_move"):
            raise UpgradeRefused(f"'{app}' has an unfinished move. Finish or cancel it first: `pc apps move {app} --finish` or `--cancel`")
        hold = self.controller.ups_guard.hold_reason()
        if hold:
            raise UpgradeRefused(f"Not now: {hold}. Try again when the power is back to normal")
        try:
            waiting = self.controller.failover.store().load(strict=True)["pending"].get(app)
        except ValueError as exc:
            raise UpgradeRefused(str(exc)) from exc
        if waiting:
            todo = f"`pc failover reconcile {app}`" if waiting.get("uncertain_target") else "`pc failover status`"
            raise UpgradeRefused(f"'{app}' is waiting for a failover decision. See {todo} first", "phone")
        node_id = str(rec["node_id"])
        try:
            node = self._node(node_id)
        except KeyError:
            raise UpgradeRefused(f"{node_id}, the phone of '{app}', is no longer in the cluster", "phone") from None
        snap = next(iter(self.controller.poll_health(node_ids=[node_id])), None)
        if snap is None or not snap.online:
            raise UpgradeRefused(f"{node_id} is not reachable. Switch it on and try again", "phone")
        try:
            svc = self.controller.apps._service_on_worker(node, app, 10.0)
        except ValueError as exc:
            raise UpgradeRefused(f"{exc}. Check `pc apps ps`", "phone") from exc
        return node, snap, svc

    def _check_phone(self, app: str, profile: dict[str, Any], rec: dict[str, Any], snap: Any, svc: dict[str, Any]) -> None:
        from .apps import select_node_for_app

        node_id = snap.node.id
        health = snap.health if isinstance(snap.health, dict) else {}
        if rec.get("deployment_id") and svc.get("deployment_id") != rec["deployment_id"]:
            raise UpgradeRefused(f"{node_id} runs another deployment of '{app}' than the Master recorded. Check `pc apps ps`, "
                                 f"then deploy it again: `pc apps deploy {app} --node {node_id}`", "phone")
        if svc.get("desired_state") == "stopped" or svc.get("bootstrap_pending"):
            raise UpgradeRefused(f"'{app}' is stopped. Start it first, so the upgrade can tell whether the new version works", "phone")
        try:
            with self.controller.config_lock:  # the same rules as a deploy: too hot, cordoned, quarantined ...
                _snap, adapter, _why = select_node_for_app({**profile, "min_ram_mb": 0}, [snap], self.controller.config, target_node=node_id)
        except ValueError as exc:
            raise UpgradeRefused(str(exc), "phone") from exc
        if adapter != "tier3_docker":
            raise UpgradeRefused(f"{node_id} reports no working container engine", "phone")
        free, total = health.get("disk_free_gb"), health.get("disk_total_gb")
        if isinstance(free, (int, float)) and isinstance(total, (int, float)) and total > 0 and free < MIN_FREE_GB:
            raise UpgradeRefused(f"{node_id} has only {free:.1f} GB of free storage. Free up at least {MIN_FREE_GB:g} GB first", "phone")

    def plan_app_upgrade(self, app: str, *, skip_backup: bool = False, wait_sec: float = DEFAULT_WAIT_SEC) -> dict[str, Any]:
        """What an upgrade would do, step by step. Changes nothing. Raises UpgradeRefused when it cannot run now."""
        plan = self._plan(validate_app_name(app), skip_backup=skip_backup, wait_sec=wait_sec)
        return {k: v for k, v in plan.items() if not k.startswith("_")}

    def _plan(self, app: str, *, skip_backup: bool, wait_sec: float) -> dict[str, Any]:
        rec = self._records().get(app)
        self.history().load()
        node, snap, svc = self._preflight(app, rec)
        assert rec is not None
        profile, why = self._profile(app)
        if profile is None:
            raise UpgradeRefused(why)
        self._check_phone(app, profile, rec, snap, svc)
        running = str(svc.get("image") or rec.get("image") or "")
        if not running:
            raise UpgradeRefused(f"{node.id} does not say which version of '{app}' runs. Update PhoneCluster on that phone first", "phone")
        target = str(profile["adapters"]["tier3_docker"]["image"])
        stateful = bool(profile.get("move_requires_restore"))
        diff = compare_images(running, target, stateful=stateful)
        old, new = version_label(running), version_label(target)
        if old == new:
            old, new = running, target
        modern = UPGRADE_FEATURE in (snap.health.get("service_features") or [])
        backup = stateful and not skip_backup
        recorded = [p for p in rec.get("ports") or svc.get("ports") or [] if isinstance(p, dict)]
        ports = _merged_ports(profile.get("ports") or [], recorded)
        warnings: list[str] = []
        if stateful and skip_backup:
            warnings.append("No backup is made. If the new version damages the data, there is no way back to it.")
        if not modern:
            if rec.get("private_env"):
                raise UpgradeRefused(f"Only {node.id} knows the passwords '{app}' was deployed with, and its PhoneCluster is too old to "
                                     f"keep them. Update it first: `pc sync`", "phone")
            warnings.append(f"PhoneCluster on {node.id} is older. The app is down while the phone downloads, and going back "
                            "uses today's profile with the old image.")
            if "private_env" not in rec:
                warnings.append("Passwords you gave with --env when you deployed this app are not kept. Update PhoneCluster on that phone to keep them.")
        if ports != recorded:
            warnings.append("The new version uses other ports, so the addresses of this app change.")
        port = self._tcp_port(profile, ports)
        minutes = max(1, round(wait_sec / 60))
        steps = [f"Download {new} on {node.id} while {old} keeps running." if modern else f"Download {new} on {node.id}."]
        if backup:
            steps.append("Back up the app's data to the Master and check that backup. If either fails, nothing is changed.")
        steps += [
            f"Stop {old} and start {new} on the same phone, with the same settings, logins, ports and data.",
            f"Wait up to {minutes} min until it stays up" + (f" and answers on port {port}." if port else "."),
            f"If it does not come up, start {old} again.",
        ]
        return {
            "ok": True, "app": app, "node_id": node.id, "running_image": running, "target_image": target,
            "running_version": old, "target_version": new, "stateful": stateful, "backup": backup,
            "changes": running != target, "major": diff["major"], "downgrade": diff["status"] == "downgrade",
            "needs_confirmation": diff["major"] or diff["status"] in ("downgrade", "unknown"), "reason": diff["reason"],
            "steps": steps, "warnings": warnings,
            "_record": rec, "_node": node, "_modern": modern, "_profile": profile, "_ports": ports,
            "_keep_routes": ports == recorded, "_deployment_id": str(svc.get("deployment_id") or ""),
        }

    @staticmethod
    def _tcp_port(profile: dict[str, Any], ports: list[dict[str, Any]]) -> int:
        tcp = [p for p in ports if p.get("proto", "tcp") == "tcp" and p.get("internal")]
        wanted = (profile.get("healthcheck") or {}).get("tcp")
        spec = next((p for p in tcp if p["internal"] == wanted), tcp[0] if tcp else None)
        host = profile["adapters"]["tier3_docker"].get("network_mode") == "host"
        return 0 if spec is None else int(spec["internal"] if host else spec.get("expose") or spec["internal"])

    # -- upgrade ------------------------------------------------------------

    def upgrade_app(
        self, app: str, *, dry_run: bool = False, skip_backup: bool = False, allow_major: bool = False,
        health_timeout_sec: float = DEFAULT_WAIT_SEC, ingress_manager: Any | None = None, save_config_fn: Any | None = None,
        start_ingress_listener: bool = True, progress: Callable[[str], None] | None = None, _asked: set[str] | None = None,
    ) -> dict[str, Any]:
        """Bring one app to the catalog's version. Raises UpgradeRefused when nothing was changed.

        Otherwise `result` is `current`, `upgraded`, `rolled_back` (the old version runs again) or `uncertain`.
        """
        name = validate_app_name(app)
        wait = float(health_timeout_sec)
        if not MIN_WAIT_SEC <= wait <= MAX_WAIT_SEC:
            raise UpgradeRefused(f"The waiting time must be between {MIN_WAIT_SEC:g} and {MAX_WAIT_SEC:g} seconds")
        say = progress or (lambda _text: None)
        how = {"ingress_manager": ingress_manager, "save_config_fn": save_config_fn,
               "start_ingress_listener": start_ingress_listener}
        pending = (self.history().load().get(name) or {}).get("pending")
        if pending and not (dry_run and _superseded(pending, self._records().get(name))):
            if dry_run:
                return {"ok": True, "app": name, "dry_run": True, "interrupted": True, "changes": True, "warnings": [], "steps": [
                    "An earlier upgrade was interrupted. Look at what the phone runs now.",
                    "If it is the new version, wait until it works and keep it, or go back. If it is still the old one, start over."]}
            done = self._settle(name, wait, how, say)
            if done is not None:
                return done
        plan = self._plan(name, skip_backup=skip_backup, wait_sec=wait)
        if dry_run:
            return {**{k: v for k, v in plan.items() if not k.startswith("_")}, "dry_run": True}
        if not plan["changes"]:
            return {"ok": True, "app": name, "node_id": plan["node_id"], "result": "current", "image": plan["target_image"],
                    "message": f"{name} is up to date ({plan['running_version']}).", "warnings": []}
        if plan["needs_confirmation"] and not allow_major:
            raise UpgradeRefused(f"{plan['reason']} Read the app's release notes, then add --allow-major", "major")
        node, target = plan["_node"], plan["target_image"]
        if plan["_modern"]:
            say(f"Downloading {plan['target_version']}")
            self._download(node, target, asked_before=name in (_asked or ()))
        if plan["backup"]:
            say("Backing up")
        with self._locks(name, plan["backup"]) as jobs_done:
            rec = self._records().get(name)
            if rec != plan["_record"] or (self.history().load().get(name) or {}).get("pending"):
                raise UpgradeRefused(f"'{name}' was changed by something else in the meantime. Nothing was upgraded. Try again")
            snapshot = self._backup(name) if plan["backup"] else {}
            jobs_done()
            fresh = self._records().get(name) or {}  # a first backup adds the installation ID
            if {**fresh, "installation_id": ""} != {**rec, "installation_id": ""}:
                raise UpgradeRefused(f"'{name}' was changed by something else in the meantime. Nothing was upgraded. Try again")
            hold = self.controller.ups_guard.hold_reason()
            if hold:
                raise UpgradeRefused(f"Not now: {hold}. Nothing was upgraded")
            seen = self._look(node, name, plan["_profile"], plan["_modern"])
            if seen is None or seen["deployment_id"] != plan["_deployment_id"]:
                raise UpgradeRefused(f"{node.id} stopped answering or runs another deployment now. Nothing was upgraded", "phone")
            info = {
                "at": int(self._now()), "pid": os.getpid(), "node_id": node.id, "record": fresh, "stateful": plan["stateful"],
                "previous_image": plan["running_image"], "image": target, "ports": plan["_ports"], "modern": plan["_modern"],
                "previous_deployment_id": plan["_deployment_id"], "deployment_id": uuid.uuid4().hex,
                "snapshot_id": snapshot.get("snapshot_id") or "", "snapshot_path": snapshot.get("path") or "",
                "answered": bool((seen.get("port") or {}).get("answers")), "health": seen.get("health") or "",
            }
            if not plan["_keep_routes"]:
                info["routes"] = self._routes(name)
            with self.history().edit(name) as entry:
                entry["pending"] = info
            try:
                return self._replace(name, node, info, plan, wait, how, say)
            except BaseException:
                self._mark_interrupted(name)
                raise

    @contextmanager
    def _locks(self, app: str, with_backup: bool) -> Iterator[Callable[[], None]]:
        """The app's operation lock and, until the yielded function is called, the one-backup-at-a-time lock."""
        jobs = self.controller.app_backups._job_lock if with_backup else None
        held = [jobs] if jobs is not None else []
        if jobs is not None:
            jobs.acquire()

        def release() -> None:
            while held:
                held.pop().release()

        try:
            with self.controller.apps._app_operation(app, self.config_path()):
                yield release
        finally:
            release()

    def _mark_interrupted(self, app: str) -> None:
        try:
            with self.history().edit(app) as entry:
                if entry.get("pending"):
                    entry["pending"]["pid"] = 0
        except (OSError, ValueError) as exc:
            LOG.warning("Could not update the upgrade history of %s: %s", app, exc)

    def _download(self, node: Any, image: str, *, asked_before: bool = False) -> None:
        """Have the phone fetch `image` and wait for it. The running version is not touched.

        `asked_before`: a failure may be that of the early download, so try once more.
        """
        deadline, silent = self._clock() + DOWNLOAD_WAIT_SEC, 0
        while True:
            code, resp = self.controller.apps._worker_request(
                node, "POST", "/services/prefetch", payload={"images": [image], "wait_sec": 20}, timeout_sec=60.0, max_attempts=1)
            state = (resp.get("images") or {}).get(image) if code == 200 and isinstance(resp.get("images"), dict) else None
            if code == 200 and not isinstance(state, dict):
                return  # this worker does not report it: the deploy downloads the image first
            if isinstance(state, dict):
                silent = 0
                if state.get("state") == "present":
                    return
                if state.get("state") == "error":
                    if asked_before:
                        asked_before = False
                        continue
                    raise UpgradeRefused(f"{node.id} could not download {image}: {str(state.get('error') or 'unknown error').rstrip('.')}. "
                                         "The current version keeps running", "phone")
            else:
                silent += 1
                if code in (400, 401, 403, 404) or silent >= 5:
                    raise UpgradeRefused(f"{node.id} could not download {image}: {resp.get('error') or f'HTTP {code}'}. "
                                         "The current version keeps running", "phone")
                self._sleep(POLL_SEC)
            if self._clock() >= deadline:
                raise UpgradeRefused(f"{image} is still downloading on {node.id} and goes on in the background. "
                                     "The current version keeps running. Try again later", "phone")

    def _backup(self, app: str) -> dict[str, Any]:
        """A fresh backup that passed its restore check. The caller holds the job lock and the app's lock."""
        backups = self.controller.app_backups
        hint = "Nothing was upgraded. Fix the backup, or skip it with --skip-backup at your own risk"
        try:
            backups.store().load(strict=True)
            made = backups._run_backup_locked(app, reason="upgrade")
            if not made.get("ok"):
                raise ValueError(f"The backup failed: {made.get('error') or 'unknown error'}")
            checked = backups._run_verify_locked(app, reason="upgrade")
            if not checked.get("ok") or checked.get("snapshot_id") != made.get("snapshot_id"):
                raise ValueError(f"The backup did not pass its check: {checked.get('error') or 'another backup came in between'}")
        except (ValueError, OSError, RuntimeError, KeyError) as exc:
            raise UpgradeRefused(f"{str(exc).rstrip('.')}. {hint}") from exc
        return made

    def _replace(self, app: str, node: Any, info: dict[str, Any], plan: dict[str, Any], wait: float,
                 how: dict[str, Any], say: Callable[[str], None]) -> dict[str, Any]:
        """Steps 3 to 5, under the app's lock and with `pending` written."""
        rec = info["record"]
        say(f"Starting {plan['target_version']}")
        request = None if not info["modern"] else {
            "from_deployment_id": info["previous_deployment_id"], "deployment_id": info["deployment_id"],
            "keep_env": rec.get("private_env"), "known_env": sorted({**(rec.get("env") or {}), **(rec.get("secret_refs") or {})}),
        }
        res = self._deploy(app, node, rec, info["image"], info["ports"], plan["_keep_routes"], request, how)
        lost = not res.get("ok") and res.get("status_code") == 503
        seen = self._look(node, app, plan["_profile"], info["modern"], tries=10 if lost else 3)
        if seen is not None and seen["deployment_id"] == info["previous_deployment_id"]:
            error = str(res.get("error") or "the phone did not take the new version").rstrip(".")
            self._close(app, "failed", info, f"The upgrade did not start: {error}. {plan['running_version']} still runs.")
            raise UpgradeRefused(f"The upgrade did not start: {error}. {plan['running_version']} still runs")
        if not info["modern"] and seen is not None:  # older workers choose the ID themselves
            info["deployment_id"] = seen["deployment_id"]
            with self.history().edit(app) as entry:
                entry["pending"] = info
        if not res.get("ok") and (not lost or not plan["_keep_routes"]):
            return self._undo(app, node, info, plan["_profile"], str(res.get("error") or "it did not start"), wait, how, say)
        return self._confirm(app, node, info, plan["_profile"], wait, how, say, res.get("warnings") or [])

    def _deploy(self, app: str, node: Any, rec: dict[str, Any], image: str, ports: list[dict[str, Any]], keep_routes: bool,
                request: dict[str, Any] | None, how: dict[str, Any]) -> dict[str, Any]:
        exposed = rec.get("expose") is not False
        try:
            return self.controller.apps.deploy(
                app, target_node=node.id, env_overrides=rec.get("env") or {}, ports_override=ports, limits=rec.get("limits"),
                expose=exposed, config_path=self.config_path(), _relay_ingress=exposed, _room_checked=True,
                _upgrade={"image": image, "request": request, "keep_routes": keep_routes,
                          "private_env": rec.get("private_env") or []}, **how)
        except (KeyError, ValueError, OSError, RuntimeError) as exc:
            return {"ok": False, "error": str(exc.args[0]) if isinstance(exc, KeyError) and exc.args else str(exc)}

    def _confirm(self, app: str, node: Any, info: dict[str, Any], profile: dict[str, Any], wait: float,
                 how: dict[str, Any], say: Callable[[str], None], warnings: list[str]) -> dict[str, Any]:
        """Wait for the new version. Keep it when it works, otherwise go back."""
        new = version_label(info["image"])
        say(f"Checking that {new} works")
        try:
            state, why = self._wait_ready(node, app, info["deployment_id"], info, profile, wait)
        except _Changed as exc:
            self._close(app, "failed", info, str(exc))
            return {"ok": False, "app": app, "node_id": node.id, "result": "uncertain", "error": str(exc), "warnings": []}
        if state == "unknown":
            return self._leave_open(app, node, info, f"{new} is installed on {node.id}, but could not be checked: {why}. "
                                    f"Then run `pc apps upgrade {app}` to finish, or `pc apps rollback {app}` to go back")
        if state == "bad":
            return self._undo(app, node, info, profile, why, wait, how, say)
        if (self._records().get(app) or {}).get("deployment_id") != info["deployment_id"]:
            self._write_record(app, {**info["record"], "image": info["image"], "ports": info["ports"]}, info["deployment_id"])
        message = f"{app} now runs {new} on {node.id}."
        if self._tcp_port(profile, info["ports"]) and not info["answered"]:
            warnings = [*warnings, "Its port did not answer before the upgrade either, so that was not checked."]
        self._close(app, "upgraded", info, message)
        return {"ok": True, "app": app, "node_id": node.id, "result": "upgraded", "message": message, "image": info["image"],
                "previous_image": info["previous_image"], "snapshot_id": info["snapshot_id"], "warnings": warnings}

    # -- is it up? ------------------------------------------------------------

    def _look(self, node: Any, app: str, profile: dict[str, Any], modern: bool, tries: int = 1) -> dict[str, Any] | None:
        """The app as its phone sees it now, or None when the phone does not answer."""
        for attempt in range(tries):
            if attempt:
                self._sleep(POLL_SEC)
            if modern:
                code, resp = self.controller.apps._worker_request(
                    node, "POST", f"/services/{app}/action", payload={"action": "check"}, timeout_sec=20.0, max_attempts=1)
                if code == 200 and isinstance(resp.get("check"), dict):
                    return resp["check"]
                if code == 404:
                    return {"deployment_id": "", "state": "missing", "restarts": 0}
                continue
            try:
                svc = self.controller.apps._service_on_worker(node, app, 10.0)
            except ValueError:
                continue
            seen = {"deployment_id": str(svc.get("deployment_id") or ""), "state": str(svc.get("status") or ""),
                    "restarts": int(svc.get("restarts") or 0)}
            if svc.get("desired_state") in ("stopped", "thermal_paused"):
                seen["paused"] = "too hot" if svc["desired_state"] == "thermal_paused" else "stopped"
            port = self._tcp_port(profile, svc.get("ports") or [])
            if port and seen["state"] == "running":
                host = self.controller.transport.data_host(node)
                seen["port"] = {"port": port, "answers": bool(self.controller.probe_tcp_endpoint(host, port, timeout_sec=2.0).get("reachable"))}
            return seen
        return None

    @staticmethod
    def _not_ready(seen: dict[str, Any], before: dict[str, Any], elapsed: float) -> str:
        """What is missing until the app counts as up. Only what worked before the upgrade is asked of the new version."""
        if seen.get("state") != "running":
            return f"it is {seen.get('state') or 'gone'}, not running"
        port, health = seen.get("port") or {}, seen.get("health") or ""
        if before.get("answered") and port and not port.get("answers"):
            return f"port {port.get('port')} does not answer"
        if health == "unhealthy" and before.get("health") != "unhealthy":
            return "its own health check fails"
        if health == "starting" and (before.get("health") == "healthy" or elapsed < HEALTH_START_SEC):
            return "its own health check did not pass yet"
        return ""

    def _wait_ready(self, node: Any, app: str, deployment_id: str, before: dict[str, Any], profile: dict[str, Any],
                    wait: float) -> tuple[str, str]:
        """`("ok" | "bad" | "unknown", why)`. Unknown: nobody can tell, because of the phone and not of the app."""
        start = self._clock()
        steady: float | None = None
        restarts, gone = 0, 0
        while True:
            seen, now = self._look(node, app, profile, before["modern"]), self._clock()
            state, why, pause = "bad", "", POLL_SEC
            if seen is None:
                state, why, steady = "unknown", f"{node.id} does not answer. Check the phone", None
            elif seen["deployment_id"] != deployment_id:
                raise _Changed(f"'{app}' was changed on {node.id} by something else during the upgrade. Check `pc apps ps`")
            elif seen.get("paused"):
                state, why, steady = "unknown", f"it is paused on {node.id} ({seen['paused']}). Start it, or wait until that is over", None
            else:
                why = self._not_ready(seen, before, now - start)
                count = int(seen.get("restarts") or 0)
                if count >= MAX_RESTARTS:
                    return "bad", f"it keeps crashing ({count} restarts)"
                gone = gone + 1 if seen.get("state") in ("exited", "dead", "missing", "failed") else 0
                if gone >= 4:
                    return "bad", why
                if why or count != restarts:
                    steady = None
                if not why and steady is None:
                    steady = now
                restarts = count
                left = POLL_SEC if steady is None else steady + (STABLE_AFTER_RESTART_SEC if count else STABLE_SEC) - now
                if left <= 0:
                    return "ok", ""
                pause = min(POLL_SEC, left)  # look again exactly when it has been up long enough
            if now - start >= wait:
                return state, why or "it did not stay up long enough"
            self._sleep(pause)

    # -- going back -------------------------------------------------------------

    def _undo(self, app: str, node: Any, info: dict[str, Any], profile: dict[str, Any], why: str, wait: float,
              how: dict[str, Any], say: Callable[[str], None]) -> dict[str, Any]:
        new, old = version_label(info["image"]), version_label(info["previous_image"])
        say(f"{new} did not work, starting {old} again")
        why = why.rstrip(".")
        problem, notes = self._put_back(app, node, info, profile, wait, how)
        if problem:
            return self._leave_open(app, node, info, f"{new} did not work ({why}), and {old} could not be started again: "
                                    f"{problem.rstrip('.')}. See `pc apps logs {app}`, then try `pc apps rollback {app}`")
        message = f"{new} did not work: {why}. {old} runs again."
        self._close(app, "rolled_back", info, message)
        return {"ok": False, "app": app, "node_id": node.id, "result": "rolled_back", "error": message,
                "image": info["previous_image"], "failed_image": info["image"], "snapshot_id": info["snapshot_id"],
                "warnings": [*notes, *self._data_warnings(info)]}

    def _leave_open(self, app: str, node: Any, info: dict[str, Any], message: str) -> dict[str, Any]:
        """Nobody can say what runs. `pending` stays, so the next command starts from what the phone reports."""
        with self.history().edit(app) as entry:
            entry["pending"] = {**info, "pid": 0}
            entry["last"] = self._summary("uncertain", info, message)
        self._alert(app, node.id, message)
        return {"ok": False, "app": app, "node_id": node.id, "result": "uncertain", "error": message,
                "snapshot_id": info["snapshot_id"], "warnings": self._data_warnings(info)}

    def _put_back(self, app: str, node: Any, info: dict[str, Any], profile: dict[str, Any], wait: float,
                  how: dict[str, Any]) -> tuple[str, list[str]]:
        """Return to the definition from before the upgrade: `("" or what went wrong, notes)`."""
        rec, notes, deployment_id = info["record"], [], ""
        kept = False
        if info["modern"]:
            deployment_id = info["rollback_id"] = uuid.uuid4().hex
            with self.history().edit(app) as entry:
                entry["pending"] = info
            payload: dict[str, Any] = {"action": "rollback", "if_deployment_id": info["deployment_id"],
                                       "to_deployment_id": info["previous_deployment_id"], "deployment_id": deployment_id}
            secrets = self._secret_env(rec)
            if secrets:
                payload["env"] = secrets
            code, resp = self.controller.apps._worker_request(
                node, "POST", f"/services/{app}/action-if-current", payload=payload, timeout_sec=320.0, max_attempts=1)
            seen = self._look(node, app, profile, True, tries=10 if code == 503 else 3)
            if seen is None:
                return f"{node.id} does not answer", notes
            kept = seen["deployment_id"] == deployment_id
            if not kept and code != 409:
                return str(resp.get("error") or f"HTTP {code}"), notes
            if kept and code not in (200, 503):
                return str(resp.get("error") or f"HTTP {code}"), notes
        if not kept:
            notes.append(f"{node.id} no longer had the previous definition, so the old image runs with today's profile. Check the app.")
            res = self._deploy(app, node, rec, info["previous_image"], [p for p in rec.get("ports") or []], "routes" not in info, None, how)
            if not res.get("ok"):
                return str(res.get("error") or "it did not start"), notes
            deployment_id = str((res.get("service") or {}).get("deployment_id") or "")
            info["rollback_id"] = deployment_id
            with self.history().edit(app) as entry:
                entry["pending"] = info
        problem = self._finish_put_back(app, node, info, profile, deployment_id, wait, how, notes)
        return problem, notes

    def _finish_put_back(self, app: str, node: Any, info: dict[str, Any], profile: dict[str, Any], deployment_id: str,
                         wait: float, how: dict[str, Any], notes: list[str]) -> str:
        """The previous definition is on the phone again: record it, restore its routes and see that it runs."""
        self._write_record(app, info["record"], deployment_id)
        if "routes" in info:
            notes.extend(self._restore_routes(app, info["routes"], how))
        try:
            state, why = self._wait_ready(node, app, deployment_id, info, profile, wait)
        except _Changed as exc:
            return str(exc)
        return "" if state == "ok" else why

    def _secret_env(self, rec: dict[str, Any]) -> dict[str, str]:
        """Current values of the app's `secret://` settings. The phone never writes those down."""
        refs = {str(k): f"secret://{v}" for k, v in (rec.get("secret_refs") or {}).items()}
        store = getattr(self.controller, "secrets_store", None)
        if not refs or store is None:
            return {}
        try:
            return store.resolve_env_secrets(refs)[0]
        except (KeyError, ValueError, OSError) as exc:
            LOG.warning("Could not read the secrets of an app that goes back to its previous version: %s", exc)
            return {}

    def _write_record(self, app: str, base: dict[str, Any], deployment_id: str) -> None:
        with self.controller.apps._edit_apps_state(self.config_path()) as records:
            records[app] = {**base, "deployment_id": deployment_id, "revision": uuid.uuid4().hex, "updated_at": int(self._now())}

    def _routes(self, app: str) -> list[dict[str, Any]]:
        with self.controller.config_lock:
            return [asdict(r) for r in self.controller.config.ingress_routes if r.app_name == app]

    def _restore_routes(self, app: str, routes: list[dict[str, Any]], how: dict[str, Any]) -> list[str]:
        manager = how["ingress_manager"]
        if manager is None:
            return []
        notes = []
        try:
            manager.unexpose_for_app(app, save_fn=how["save_config_fn"])
        except (OSError, ValueError, RuntimeError) as exc:
            notes.append(f"Could not close the new version's address: {exc}")
        for row in routes:
            try:
                manager.expose(IngressRouteConfig(**row), start_listener=how["start_ingress_listener"],
                               save_fn=how["save_config_fn"], replace_for_app=True)
            except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
                notes.append(f"Could not open port {row.get('listen_port')} again: {exc}")
        return notes

    def _data_warnings(self, info: dict[str, Any]) -> list[str]:
        if not info.get("stateful"):
            return []
        text = f"The app keeps data. {version_label(str(info.get('previous_image') or ''))} sees the files as the new version left them."
        if not info.get("snapshot_id"):
            return [f"{text} No backup was made before that upgrade."]
        where = Path(str(info.get("snapshot_path") or ""))
        if not where.is_file():
            return [f"{text} The backup from before the upgrade ({info['snapshot_id']}) is no longer on the Master."]
        return [f"{text} If something is wrong, the data from before the upgrade is in backup {info['snapshot_id']} ({where}). "
                f"How to put it back: {GUIDE}."]

    def rollback_app(
        self, app: str, *, dry_run: bool = False, health_timeout_sec: float = DEFAULT_WAIT_SEC,
        ingress_manager: Any | None = None, save_config_fn: Any | None = None, start_ingress_listener: bool = True,
        progress: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Return an app to the version before its last upgrade, or out of an upgrade that was cut short."""
        name = validate_app_name(app)
        wait = min(MAX_WAIT_SEC, max(MIN_WAIT_SEC, float(health_timeout_sec)))
        say = progress or (lambda _text: None)
        how = {"ingress_manager": ingress_manager, "save_config_fn": save_config_fn,
               "start_ingress_listener": start_ingress_listener}
        with nullcontext() if dry_run else self.controller.apps._app_operation(name, self.config_path()):
            entry = self.history().load().get(name) or {}
            pending, rec = entry.get("pending"), self._records().get(name)
            info = pending or entry.get("rollback")
            if not info:
                raise UpgradeRefused(f"No earlier version of '{name}' is on record. Only an upgrade with `pc apps upgrade` leaves one")
            node, _snap, svc = self._preflight(name, rec)
            assert rec is not None
            now_id, old = str(svc.get("deployment_id") or ""), version_label(info["previous_image"])
            known = {info["deployment_id"]} | ({info["previous_deployment_id"], info.get("rollback_id") or info["deployment_id"]} if pending else set())
            if node.id != info["node_id"] or now_id not in known or (not pending and rec.get("deployment_id") != now_id):
                raise UpgradeRefused(f"'{name}' was deployed again or moved after that upgrade, so there is no previous version to go back to")
            profile = self._profile(name)[0] or {"adapters": {"tier3_docker": {}}}
            warnings = self._data_warnings(info)
            answer = {"app": name, "node_id": node.id, "image": info["previous_image"], "snapshot_id": info["snapshot_id"], "warnings": warnings}
            if dry_run:
                return {**answer, "ok": True, "dry_run": True, "steps": [
                    f"Stop {version_label(info['image'])} on {node.id}.",
                    f"Start {old} with the settings it had before the upgrade.", "Wait until it stays up and answers."]}
            if pending and now_id == info["previous_deployment_id"]:
                message = f"The interrupted upgrade changed nothing. {name} still runs {old}."
                self._close(name, "failed", info, message)
                return {**answer, "ok": True, "result": "current", "message": message, "warnings": []}
            info = {**info, "pid": os.getpid(), "at": int(self._now()) if pending is None else info["at"]}
            with self.history().edit(name) as saved:
                saved["pending"] = info
            say(f"Starting {old}")
            try:
                if pending and now_id == info.get("rollback_id"):  # it got that far already
                    notes: list[str] = []
                    if svc.get("status") != "running":
                        self.controller.apps._worker_request(node, "POST", f"/services/{name}/action-if-current", timeout_sec=320.0,
                                                             max_attempts=1, payload={"action": "restart", "if_deployment_id": now_id})
                    problem = self._finish_put_back(name, node, info, profile, now_id, wait, how, notes)
                else:
                    problem, notes = self._put_back(name, node, info, profile, wait, how)
            except BaseException:
                self._mark_interrupted(name)
                raise
            if problem:
                return self._leave_open(name, node, info, f"Could not start {old} again: {problem.rstrip('.')}. "
                                        f"See `pc apps logs {name}`, then try `pc apps rollback {name}` once more")
            message = f"{name} runs {old} again on {node.id}."
            self._close(name, "rolled_back", info, message)
            return {**answer, "ok": True, "result": "rolled_back", "message": message, "warnings": [*notes, *warnings]}

    def _settle(self, app: str, wait: float, how: dict[str, Any], say: Callable[[str], None]) -> dict[str, Any] | None:
        """Finish an upgrade that was cut short. None: it changed nothing, so a new one can start."""
        with self.controller.apps._app_operation(app, self.config_path()):
            info = (self.history().load().get(app) or {}).get("pending")
            if not info:
                return None  # it was still running and is done now
            rec = self._records().get(app)
            node, _snap, svc = self._preflight(app, rec)
            now_id = str(svc.get("deployment_id") or "")
            old = version_label(info["previous_image"])
            if now_id == info["previous_deployment_id"]:
                self._close(app, "failed", info, f"The upgrade was interrupted before it changed anything. {old} still runs.")
                return None
            if _superseded(info, rec) and now_id == rec["deployment_id"]:
                self._close(app, "failed", info, "The upgrade was interrupted, and the app was deployed again since.")
                return None
            profile = self._profile(app)[0]
            if profile is None or node.id != info["node_id"] or now_id not in (info["deployment_id"], info.get("rollback_id")):
                raise UpgradeRefused(f"An upgrade of '{app}' was interrupted, and {node.id} now runs a deployment the Master does not know. "
                                     f"Check `pc apps ps`, then deploy it again: `pc apps deploy {app} --node {node.id}`")
            if now_id == info.get("rollback_id"):
                raise UpgradeRefused(f"An upgrade of '{app}' was interrupted while {old} was put back. Finish that first: `pc apps rollback {app}`")
            info = {**info, "pid": os.getpid()}
            with self.history().edit(app) as entry:
                entry["pending"] = info
            try:
                if "routes" in info and (self._records().get(app) or {}).get("deployment_id") != now_id:
                    # The new version has other ports, and the Master died before it opened them.
                    return self._undo(app, node, info, profile, "the upgrade was interrupted", wait, how, say)
                return self._confirm(app, node, info, profile, wait, how, say, [])
            except BaseException:
                self._mark_interrupted(app)
                raise

    # -- results ------------------------------------------------------------------

    def _summary(self, result: str, info: dict[str, Any], message: str) -> dict[str, Any]:
        return {"result": result, "at": int(self._now()), "from_image": info["previous_image"], "to_image": info["image"],
                "snapshot_id": info["snapshot_id"], "message": message[:600]}

    def _close(self, app: str, result: str, info: dict[str, Any], message: str) -> None:
        """Nothing is under way any more. Only a finished upgrade leaves a version to go back to."""
        with self.history().edit(app) as entry:
            entry.pop("pending", None)
            entry["last"] = self._summary(result, info, message)
            if result == "upgraded":
                entry["rollback"] = {k: v for k, v in info.items() if k != "pid"}
            elif result == "rolled_back":
                entry.pop("rollback", None)

    def _alert(self, app: str, node_id: str, message: str) -> None:
        alerts = getattr(self.controller, "alerts", None)
        if alerts is None:
            return
        try:
            alerts.dispatch(f"upgrade:{app}", f"Upgrade of '{app}' needs you", message, severity="critical", node_id=node_id)
        except Exception as exc:  # noqa: BLE001 - an alert must never hide the result itself
            LOG.warning("Upgrade alert failed: %s", exc)

    # -- all of them ----------------------------------------------------------------

    def _download_ahead(self, busy_node: str, rows: list[dict[str, Any]], asked: set[str], skip_backup: bool) -> None:
        """Let other phones download for the next upgrades while one runs: one image per phone, a few phones at a time.

        Only what an upgrade would download right now, by the same checks. Best effort: each upgrade makes sure itself.
        """
        nodes = {busy_node}
        for row in rows:
            app, node_id = row["app"], row["node_id"]
            if node_id in nodes or not row["update_available"] or row["major"] or row.get("interrupted"):
                continue
            nodes.add(node_id)
            if app in asked:
                continue
            asked.add(app)
            try:
                plan = self._plan(app, skip_backup=skip_backup, wait_sec=DEFAULT_WAIT_SEC)
                if plan["_modern"] and plan["changes"] and not plan["needs_confirmation"]:
                    self.controller.apps._worker_request(plan["_node"], "POST", "/services/prefetch", timeout_sec=5.0, max_attempts=1,
                                                         payload={"images": [plan["target_image"]]})
            except Exception as exc:  # noqa: BLE001 - only a head start; the upgrade itself reports real problems
                LOG.debug("No early download for %s: %s", app, exc)

    def upgrade_all(self, *, dry_run: bool = False, skip_backup: bool = False, health_timeout_sec: float = DEFAULT_WAIT_SEC,
                    progress: Callable[[str], None] | None = None, **how: Any) -> dict[str, Any]:
        """Every outdated app, one after another. Leaves out big steps and phones that are off, and stops at the first failure."""
        done: list[dict[str, Any]] = []
        skipped: list[dict[str, str]] = []
        rows = [r for r in self.check_deployed_upgrades()
                if r.get("interrupted") or r["major"] or r["downgrade"] or r["update_available"]]
        asked: set[str] = set()

        def one(idx: int) -> tuple[dict[str, Any] | None, str]:
            """`(result, "")`, or `(None, why it is left out)`."""
            row = rows[idx]
            app = row["app"]
            if row.get("interrupted"):
                return None, f"An earlier upgrade was interrupted. Run `pc apps upgrade {app}` or `pc apps rollback {app}`"
            if row["major"] or row["downgrade"]:
                return None, f"{row['reason']} Upgrade it on its own: `pc apps upgrade {app} --allow-major`"
            tell = (lambda text: progress(f"{app}: {text}")) if progress else None
            if not dry_run:
                pool.submit(self._download_ahead, row["node_id"], rows[idx + 1:idx + 1 + DOWNLOADS_AHEAD], asked, skip_backup)
            try:
                return self.upgrade_app(app, dry_run=dry_run, skip_backup=skip_backup, health_timeout_sec=health_timeout_sec,
                                        progress=tell, _asked=asked, **how), ""
            except UpgradeRefused as exc:
                if exc.kind:
                    return None, str(exc)
                return {"ok": False, "app": app, "node_id": row["node_id"], "result": "refused", "error": str(exc), "warnings": []}, ""

        # Looking at the phones changes nothing, so a dry run asks several at once. Upgrades run one by one.
        pool = ThreadPoolExecutor(max_workers=8 if dry_run else 1)
        try:
            for row, (res, why) in zip(rows, (pool.map if dry_run else map)(one, range(len(rows)))):
                if res is None:
                    skipped.append({"app": row["app"], "reason": why})
                    continue
                done.append(res)
                if not res.get("ok"):
                    break
        finally:
            pool.shutdown(cancel_futures=True)
        return {"ok": all(r.get("ok") for r in done), "dry_run": dry_run, "apps": done, "skipped": skipped}
