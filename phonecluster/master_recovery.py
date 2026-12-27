"""Which Master is in charge of the phones, and a whole Master back from one offsite copy (`pc master restore`).

The Master's SD card dies, and a new Raspberry Pi takes its place. It gets the settings of the old one from the
encrypted copy that `backup_offsite.py` stores with the app backups. Two things then differ: its address, and that the
old card may work again one day.

- Every Master has a `master_term` in cluster.json. A restored one counts higher than the copy it came from. It tells
  each phone (`POST /master/claim`), and a phone refuses everything from a Master with a lower term.
- A phone may accept only known addresses (`network.enforce_worker_source_ip`). The running Master therefore leaves a
  hash with each phone in advance. The new Master shows what belongs to it, derived from `app_secret_key`, which is in
  the settings copy and on no phone.
- The seal, derived from the same key, proves to the old Master that a phone tells the truth about being taken over.
  It then stops its own schedules, alerts and offsite copies until `pc master takeover`.
- A phone that is off meanwhile is told by the running dashboard when it returns.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import hmac
import http.client
import json
import logging
import time
import urllib.error
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .appsecrets import derive_app_secret
from .auth import read_json_object_bounded, safe_json_dumps
from .config import NodeConfig, save_config
from .state_vault import _atomic_write_bytes
from .workertls import build_worker_opener, worker_request

LOG = logging.getLogger(__name__)

SUPERSEDED_FILENAME = "master_superseded.json"
MAX_TERM = 2**53 - 1
_RETRY_SEC = 600.0
_NOT_ALLOWED = "source IP not in Master allowlist"  # what a phone says to an address it does not know
_OPENER = build_worker_opener()


class Mastership:
    """Tells the phones that this Master is in charge, and notices when another one is."""

    def __init__(self, controller: Any) -> None:
        self.controller = controller
        self._taken: int | None = None  # the term of the Master that replaced this one, as last read or seen
        self._retry: dict[str, float] = {}

    def _config_path(self) -> Path:
        return self.controller.app_backups.config_path()

    def _secret(self, label: str) -> str:
        with self.controller.config_lock:
            key = self.controller.config.app_secret_key
        return derive_app_secret(key, label)

    def _seal(self, term: int) -> str:
        return self._secret(f"master-term:{term}")

    def _proof(self, node: NodeConfig) -> str:
        return self._secret(f"master-recovery:{node.id}")

    def _known(self, node: NodeConfig) -> str:
        return hashlib.sha256(self._proof(node).encode("ascii")).hexdigest()

    # -- replaced by another Master ------------------------------------------

    def superseded(self) -> bool:
        """Whether a phone has proven that another Master is in charge now."""
        taken = self._taken
        if taken is None:
            taken = 0
            path = self._config_path().parent / SUPERSEDED_FILENAME
            try:
                if not path.is_symlink():
                    taken = int(json.loads(path.read_text(encoding="utf-8"))["term"])
            except FileNotFoundError:
                pass
            except (OSError, ValueError, KeyError, TypeError) as exc:
                LOG.warning("Cannot read %s: %s", path, exc)
            self._taken = taken  # only now: the phones are asked side by side
        return taken > self.controller.config.master_term

    def refused(self, code: int, raw: str) -> str:
        """Reads the answer of a phone that belongs to another Master. Returns the text for people, or ''."""
        if code != 409 or "superseded_by_term" not in raw:
            return ""
        try:
            body = json.loads(raw)
            term, seal = body["superseded_by_term"], str(body.get("seal"))
            if type(term) is not int or not 0 < term <= MAX_TERM:
                return ""
            text = str(body.get("error") or "another Master has taken over this phone")[:240]
            if not self.superseded() and hmac.compare_digest(seal.encode("utf-8", "replace"), self._seal(term).encode()):
                if term > self.controller.config.master_term:
                    self._taken = term
                    _atomic_write_bytes(self._config_path().parent / SUPERSEDED_FILENAME,
                                        (json.dumps({"term": term}) + "\n").encode("ascii"), mode=0o600)
                    LOG.warning("Another Master is in charge of the phones now. This one keeps still")
            return text
        except (OSError, ValueError, KeyError, TypeError) as exc:
            LOG.debug("Answer about another Master not usable: %s", exc)
            return ""

    # -- being in charge -----------------------------------------------------

    def _post(self, node: NodeConfig, payload: dict[str, Any], timeout: float) -> tuple[int, dict[str, Any]]:
        """Returns the status, 0 if the phone cannot be reached, and the answer."""
        body = safe_json_dumps(payload).encode("utf-8")
        last = "unreachable"
        tried: set[tuple[str, int]] = set()
        for plane in ("", "wifi", "usb"):
            host, port = self.controller.transport.control_endpoint(node)[:2] if not plane else node.plane_endpoint(plane)
            if not host or (host, port) in tried:
                continue
            tried.add((host, port))
            try:
                req = worker_request(node, host, port, "/master/claim", data=body, method="POST",
                                     headers=self.controller._headers_for(node, "POST", "/master/claim", body))
                with _OPENER.open(req, timeout=timeout) as resp:
                    return int(resp.status), read_json_object_bounded(resp, 65536, deadline_sec=timeout)
            except urllib.error.HTTPError as exc:
                with exc:
                    try:
                        answer = json.loads(exc.read(8192).decode("utf-8", errors="replace"))
                    except (OSError, ValueError, http.client.HTTPException):
                        answer = {}
                return int(exc.code), answer if isinstance(answer, dict) else {}
            except (OSError, ValueError, http.client.HTTPException) as exc:
                last = str(getattr(exc, "reason", "") or exc)
        return 0, {"error": last}

    def claim(self, node: NodeConfig, *, ssh_pubkey: str = "", timeout: float = 5.0) -> dict[str, Any]:
        """Tell one phone that this Master is in charge.

        `state` is "ok", "off", "old" (its PhoneCluster does not know this yet), "taken" or "refused".
        """
        with self.controller.config_lock:
            term = self.controller.config.master_term
        payload: dict[str, Any] = {"node_id": node.id, "term": term, "recovery_hash": self._known(node),
                                   "seal": self._seal(term)}
        if ssh_pubkey:
            payload["ssh_pubkey"] = ssh_pubkey
        code, answer = self._post(node, payload, timeout)
        if code == 403:  # it does not know this address. The proof goes nowhere else
            code, answer = self._post(node, {**payload, "proof": self._proof(node)}, timeout)
        error = str(answer.get("error") or "")[:240]
        taken = answer.get("superseded_by_term")
        state = ("ok" if code == 200 and answer.get("ok") is True else "off" if code == 0 else "old" if code == 404
                 else "taken" if code == 409 and type(taken) is int else "refused")
        return {"node_id": node.id, "state": state, "term": taken if state == "taken" else term,
                "ssh_key": bool(answer.get("ssh_key")), "error": "" if state == "ok" else error or f"HTTP {code}"}

    def _ensure_secret(self) -> None:
        self.controller.apps.ensure_app_secret_key(lambda: save_config(self.controller.config, self._config_path()))

    def observe(self, snapshots: list[Any]) -> bool:
        """After each poll of the running Master. Tells phones that do not know it yet. Returns whether this Master has
        been replaced and must keep still."""
        if self.superseded():
            return True
        now = time.monotonic()
        with self.controller.config_lock:
            term = self.controller.config.master_term
        for snap in snapshots:
            node = snap.node
            told = snap.health.get("master_claim") if snap.online and isinstance(snap.health, dict) else None
            if isinstance(told, list):
                if self.controller.config.app_secret_key and told == [term, self._known(node)[:16]]:
                    continue
            elif snap.online or _NOT_ALLOWED not in str(snap.error):
                continue  # an older worker, or off
            if now < self._retry.get(node.id, 0.0):
                continue
            self._retry[node.id] = now + _RETRY_SEC
            try:
                self._ensure_secret()
                # Only a phone that knew the old Master needs the key of this one.
                new_to_it = term > 0 and not (isinstance(told, list) and told[:1] == [term])
                row = self.claim(node, ssh_pubkey=_own_ssh_pubkey() if new_to_it and node.role == "worker" else "")
            except (OSError, ValueError) as exc:
                LOG.warning("Could not tell '%s' which Master is in charge: %s", node.id, exc)
                continue
            if row["state"] == "ok":
                self._retry.pop(node.id, None)
                if new_to_it:
                    LOG.info("'%s' now belongs to this Master", node.id)
            else:
                LOG.warning("'%s' did not accept this Master: %s", node.id, row["error"])
        return self.superseded()

    def take_over(self, *, ssh_pubkey: str = "", raise_term: bool = True,
                  now_fn: Callable[[], float] = time.time) -> list[dict[str, Any]]:
        """Put this Master in charge of every phone that is on. The others are told when they return."""
        self._ensure_secret()
        cfg = self.controller.config
        self.superseded()  # reads what is known
        term = cfg.master_term
        if raise_term:
            # A new Raspberry Pi may not know the time yet, so what the phones say counts as well.
            term = max(int(now_fn()), cfg.master_term + 1, (self._taken or 0) + 1)
        rows: list[dict[str, Any]] = []
        for _ in range(3):
            if term != cfg.master_term:
                with self.controller.config_lock:
                    cfg.master_term = min(term, MAX_TERM)
                    save_config(cfg, self._config_path())
            nodes = list(cfg.nodes)
            with concurrent.futures.ThreadPoolExecutor(min(16, max(1, len(nodes)))) as pool:
                rows = list(pool.map(lambda n: self.claim(n, ssh_pubkey=ssh_pubkey if n.role == "worker" else ""), nodes))
            higher = max((r["term"] for r in rows if r["state"] == "taken"), default=0)
            if not higher:
                break
            term = higher + 1
        return rows


def align_apps(controller: Any, config_path: Path) -> list[str]:
    """The copy may be older than the last move of an app. What the phones say counts, else the app that runs would be
    taken for a leftover and stopped. Returns what was corrected, and what is stopped."""
    from .failover import FailoverManager

    stopped: list[str] = []

    def running(node: NodeConfig) -> dict[str, str] | None:
        """The apps on one phone with their deployment IDs. None if it does not say."""
        code, answer = controller.apps._worker_request(node, "GET", "/services", timeout_sec=5.0)
        rows = answer.get("services") if code == 200 else None
        for r in rows if isinstance(rows, list) else ():
            if isinstance(r, dict) and r.get("status") == "stopped":  # perhaps by the old Master in a power cut
                stopped.append(f"{r.get('name')} is stopped. Start it, unless that is on purpose: "
                               f"pc apps start {r.get('name')} --node {node.id}")
        return {str(r.get("name")): str(r.get("deployment_id") or "") for r in rows if isinstance(r, dict)} \
            if isinstance(rows, list) else None

    nodes = list(controller.config.nodes)
    with concurrent.futures.ThreadPoolExecutor(min(16, max(1, len(nodes)))) as pool:
        found = dict(zip([n.id for n in nodes], pool.map(running, nodes)))
    moved: list[tuple[str, str, str]] = []
    with controller.apps._edit_apps_state(config_path) as apps:
        for name, rec in apps.items():
            old = str(rec.get("node_id") or "")
            where = [(nid, rows[name]) for nid, rows in found.items() if rows is not None and name in rows]
            if not old or rec.get("pending_move") or any(nid == old for nid, _dep in where) or len(where) != 1:
                continue
            new, deployment = where[0]
            rec.update(node_id=new, revision=uuid.uuid4().hex, updated_at=int(time.time()))
            rec.pop("deployment_id", None)
            if deployment:
                rec["deployment_id"] = deployment
            moved.append((name, old, new))
    if moved:
        with FailoverManager(controller, config_path=config_path).store().edit() as st:
            for name, _old, new in moved:
                st["stale_copies"][name] = [c for c in st["stale_copies"].get(name, []) if c.get("node_id") != new]
    return [f"{name} runs on {new}, not on {old} as in the copy. Corrected" for name, old, new in moved] + sorted(stopped)


def _own_ssh_pubkey() -> str:
    from .pairing import _read_master_ssh_pubkey

    return _read_master_ssh_pubkey()


__all__ = ["Mastership", "SUPERSEDED_FILENAME"]
