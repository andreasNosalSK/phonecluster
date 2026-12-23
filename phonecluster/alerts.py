"""Zero-Dependency Alerting Engine & Dead-Man's Switch (`phonecluster/alerts.py`).

Python 3.9+ stdlib only (`urllib.request`, `json`, `threading`, `queue`, `hmac`, `hashlib`).
Supports:
- ntfy (self-hosted `ntfy-alerts` or external ntfy server + optional Bearer token)
- Telegram Bot API
- Discord Webhook
- Generic JSON Webhook (with optional `X-PhoneCluster-Signature: sha256=...` HMAC)
- Dead-Man's Switch periodic external heartbeat ping

Security & Anti-Spam Guardrails:
- Strict HTTP/HTTPS URL validation blocking cloud metadata (`169.254.169.254`, `fe80::`),
  unspecified/multicast, and loopback SSRF (unless explicitly targeting a registered
  PhoneCluster `ntfy-alerts` service).
- Secret redaction in `GET /api/alerts` and CLI `status`.
- Per-event-key cooldown deduplication + severity filtering (`info | warning | critical`).
- Bounded async background dispatch thread so slow/offline webhooks never block health
  checks, auto-updates, or the Web Dashboard.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import queue
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .auth import build_webhook_opener, is_webhook_target_unsafe, safe_json_dumps
from .config import AlertsConfig, ClusterConfig, VALID_ALERT_SEVERITIES
from .state_vault import _atomic_write_bytes, ensure_secure_dir

LOG = logging.getLogger("phonecluster.alerts")

SEVERITY_RANK: dict[str, int] = {"info": 0, "warning": 1, "critical": 2}
MAX_ALERT_HISTORY = 100
MAX_ALERT_QUEUE = 128

_ALERT_OPENER = build_webhook_opener()


def _registered_ntfy_loopback_ports(config: ClusterConfig | None) -> set[int]:
    """Return local/ingress ports explicitly registered for PhoneCluster's `ntfy-alerts` app."""
    ports: set[int] = set()
    if config is None:
        return ports
    for rt in config.ingress_routes or []:
        if str(rt.app_name or "").strip().lower() == "ntfy-alerts" and rt.enabled:
            ports.add(int(rt.listen_port))
    for name, url in (config.custom_services or {}).items():
        if "ntfy" in str(name or "").lower():
            try:
                p = urllib.parse.urlsplit(str(url))
                if p.port:
                    ports.add(int(p.port))
            except ValueError:
                pass
    return ports


def _host_is_loopback(host: str) -> bool:
    clean = str(host or "").strip().strip("[]").lower().rstrip(".")
    if not clean:
        return False
    if clean == "localhost" or clean.endswith(".localhost"):
        return True
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return bool(addr.is_loopback)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(clean, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for _f, _t, _p, _c, sa in infos:
        try:
            addr = ipaddress.ip_address(str(sa[0]).split("%", 1)[0])
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            if addr.is_loopback:
                return True
        except ValueError:
            continue
    return False


def validate_alert_url(
    url: str,
    *,
    channel: str = "webhook",
    config: ClusterConfig | None = None,
) -> str:
    """Validate an alert channel URL strictly against SSRF (blocks metadata and unauthorized loopback)."""
    clean = str(url or "").strip()
    if not clean:
        return ""
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in clean):
        raise ValueError(f"Alert {channel} URL contains invalid whitespace or control characters")
    try:
        parsed = urllib.parse.urlsplit(clean)
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Malformed alert {channel} URL: {exc}") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Alert {channel} URL must start with http:// or https:// and include a host")
    if is_webhook_target_unsafe(clean):
        raise ValueError(f"Alert {channel} URL target is blocked by SSRF guard (link-local/metadata/multicast)")

    eff_port = raw_port if raw_port is not None else (443 if parsed.scheme.lower() == "https" else 80)
    if _host_is_loopback(parsed.hostname):
        allowed_ntfy_ports = _registered_ntfy_loopback_ports(config)
        if channel == "ntfy" and eff_port in allowed_ntfy_ports:
            return clean
        raise ValueError(
            f"Alert {channel} URL cannot target loopback ({parsed.hostname}) — blocked by SSRF guard "
            "(only registered PhoneCluster ntfy-alerts endpoints may use loopback)"
        )
    return clean


def _redact_secret(val: str) -> str:
    s = str(val or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "***"
    return f"{s[:3]}***{s[-3:]}"


def _redact_url_secret(url: str) -> str:
    s = str(url or "").strip()
    if not s:
        return ""
    try:
        p = urllib.parse.urlsplit(s)
        host = p.hostname or ""
        port_s = f":{p.port}" if p.port else ""
        # Keep scheme + host + first path segment, mask trailing webhook tokens/IDs
        segs = [seg for seg in (p.path or "").split("/") if seg]
        if len(segs) >= 2:
            masked_path = f"/{segs[0]}/***"
        elif len(segs) == 1:
            masked_path = f"/{segs[0][:6]}***" if len(segs[0]) > 10 else f"/{segs[0]}"
        else:
            masked_path = ""
        return f"{p.scheme}://{host}{port_s}{masked_path}"
    except ValueError:
        return "***"


_TELEGRAM_TOKEN_RE = re.compile(r"^[0-9]{5,16}:[A-Za-z0-9_-]{8,128}$")
_TELEGRAM_URL_SECRET_RE = re.compile(r"bot[0-9]{5,16}:[A-Za-z0-9_-]+")


def redact_alerts_config(cfg: AlertsConfig) -> dict[str, Any]:
    """Return a UI/CLI-safe view of `AlertsConfig` with tokens and webhook secrets redacted."""
    return {
        "enabled": bool(cfg.enabled),
        "min_severity": cfg.min_severity,
        "cooldown_sec": int(cfg.cooldown_sec),
        "ntfy_url_set": bool(cfg.ntfy_url),
        "ntfy_url": _redact_url_secret(cfg.ntfy_url),
        "ntfy_token_set": bool(cfg.ntfy_token),
        "ntfy_token_configured": bool(cfg.ntfy_token),
        "ntfy_token_redacted": _redact_secret(cfg.ntfy_token),
        "telegram_bot_token_set": bool(cfg.telegram_bot_token),
        "telegram_configured": bool(cfg.telegram_bot_token and cfg.telegram_chat_id),
        "telegram_bot_token_redacted": _redact_secret(cfg.telegram_bot_token),
        "telegram_chat_id": cfg.telegram_chat_id,
        "discord_webhook_set": bool(cfg.discord_webhook_url),
        "discord_configured": bool(cfg.discord_webhook_url),
        "discord_webhook_url": _redact_url_secret(cfg.discord_webhook_url),
        "discord_webhook_redacted": _redact_url_secret(cfg.discord_webhook_url),
        "webhook_url_set": bool(cfg.webhook_url),
        "webhook_configured": bool(cfg.webhook_url),
        "webhook_url": _redact_url_secret(cfg.webhook_url),
        "webhook_hmac_secret_set": bool(cfg.webhook_hmac_secret),
        "webhook_hmac_configured": bool(cfg.webhook_hmac_secret),
        "deadman_ping_url_set": bool(cfg.deadman_ping_url),
        "deadman_configured": bool(cfg.deadman_ping_url),
        "deadman_ping_url": _redact_url_secret(cfg.deadman_ping_url),
        "deadman_ping_redacted": _redact_url_secret(cfg.deadman_ping_url),
        "deadman_interval_sec": int(cfg.deadman_interval_sec),
    }


def _http_post_bytes(
    url: str,
    body: bytes,
    *,
    headers: dict[str, str],
    method: str = "POST",
    timeout: float = 8.0,
    opener: urllib.request.OpenerDirector | None = None,
    allow_loopback: bool = False,
) -> tuple[bool, str]:
    req = urllib.request.Request(url, data=body if method == "POST" else None, headers=headers, method=method)
    setattr(req, "_pc_webhook_policy", (True, bool(allow_loopback)))
    op = opener or _ALERT_OPENER
    try:
        with op.open(req, timeout=timeout) as resp:
            code = int(getattr(resp, "status", 200))
            return 200 <= code < 300, f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        try:
            return False, f"HTTP {exc.code}"
        finally:
            try:
                exc.close()
            except OSError:
                pass
    except (urllib.error.URLError, OSError, ValueError) as exc:
        clean_err = _TELEGRAM_URL_SECRET_RE.sub("bot***", str(exc))
        return False, clean_err[:180]


class AlertManager:
    """Async bounded alert dispatcher with cooldown deduplication, history & dead-man's switch."""

    def __init__(
        self,
        controller: Any,
        *,
        state_dir: Path | None = None,
        opener: urllib.request.OpenerDirector | None = None,
        now_fn: Callable[[], float] | None = None,
        auto_start: bool = False,
    ) -> None:
        self.controller = controller
        self.state_dir = (
            Path(state_dir).resolve()
            if state_dir is not None
            else (Path.home() / ".phonecluster").resolve()
        )
        self._opener = opener or _ALERT_OPENER
        self._now_fn = now_fn or time.time

        self._lock = threading.RLock()
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=MAX_ALERT_QUEUE)
        self._stop_event = threading.Event()
        self._worker_thread: threading.Thread | None = None
        self._deadman_thread: threading.Thread | None = None
        self._last_sent_by_key: dict[str, float] = {}
        self._history: list[dict[str, Any]] = self._load_history()
        self._last_deadman_ts: int = 0
        self._last_deadman_ok: bool | None = None
        self._last_deadman_detail: str = ""
        if auto_start:
            self.start()

    def _history_path(self) -> Path:
        return self.state_dir / "alerts_history.json"

    def _load_history(self) -> list[dict[str, Any]]:
        p = self._history_path()
        if not p.is_file() or p.is_symlink():
            return []
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                return [item for item in raw if isinstance(item, dict)][-MAX_ALERT_HISTORY:]
        except (OSError, ValueError):
            pass
        return []

    def _persist_history_locked(self) -> None:
        snap = list(self._history[-MAX_ALERT_HISTORY:])
        try:
            ensure_secure_dir(self.state_dir)
            _atomic_write_bytes(
                self._history_path(),
                (json.dumps(snap, indent=2) + "\n").encode("utf-8"),
                mode=0o600,
            )
        except OSError as exc:
            LOG.debug("Could not persist alerts_history.json: %s", exc)

    def _cfg(self) -> tuple[ClusterConfig, AlertsConfig]:
        with self.controller.config_lock:
            cfg = self.controller.config
            return cfg, cfg.alerts

    def start(self) -> None:
        """Start the bounded async alert worker and optional dead-man's switch heartbeat thread."""
        with self._lock:
            self._stop_event.clear()
            if self._worker_thread is None or not self._worker_thread.is_alive():
                t = threading.Thread(target=self._worker_loop, name="alert-dispatcher", daemon=True)
                t.start()
                self._worker_thread = t
            if self._deadman_thread is None or not self._deadman_thread.is_alive():
                dt = threading.Thread(target=self._deadman_loop, name="alert-deadman", daemon=True)
                dt.start()
                self._deadman_thread = dt

    def stop(self) -> None:
        self._stop_event.set()
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass
        with self._lock:
            wt = self._worker_thread
            dt = self._deadman_thread
            self._worker_thread = None
            self._deadman_thread = None
        for t in (wt, dt):
            if t is not None and t.is_alive() and t is not threading.current_thread():
                t.join(timeout=2.0)

    def _worker_loop(self) -> None:
        def current() -> bool:
            with self._lock:
                return self._worker_thread is threading.current_thread()

        while not self._stop_event.is_set() and current():
            item = self._queue.get()
            if item is None:  # only wakes the thread to look at the conditions above
                continue
            try:
                self._deliver_item(item)
            except Exception as exc:  # pragma: no cover - thread resilience
                LOG.warning("Alert delivery worker error: %s", exc)

    def _deadman_loop(self) -> None:
        while not self._stop_event.is_set():
            _cluster_cfg, acfg = self._cfg()
            iv = max(30, int(acfg.deadman_interval_sec or 300))
            if acfg.enabled and acfg.deadman_ping_url:
                now = float(self._now_fn())
                if (now - float(self._last_deadman_ts)) >= iv:
                    try:
                        self.ping_deadman_once()
                    except Exception as exc:  # pragma: no cover
                        LOG.debug("Dead-man's switch ping failed: %s", exc)
            self._stop_event.wait(min(15.0, float(iv)))

    def ping_deadman_once(self) -> dict[str, Any]:
        """Send one dead-man's switch heartbeat GET/POST to `alerts.deadman_ping_url`."""
        cluster_cfg, acfg = self._cfg()
        if not acfg.deadman_ping_url:
            return {"ok": False, "skipped": True, "detail": "deadman_ping_url not configured"}
        try:
            url = validate_alert_url(acfg.deadman_ping_url, channel="deadman", config=cluster_cfg)
        except ValueError as exc:
            with self._lock:
                self._last_deadman_ok = False
                self._last_deadman_detail = str(exc)
            return {"ok": False, "detail": str(exc)}
        ok, detail = _http_post_bytes(
            url,
            b"",
            headers={"User-Agent": f"PhoneCluster/{cluster_cfg.cluster_name}"},
            method="GET",
            timeout=6.0,
            opener=self._opener,
        )
        now_i = int(self._now_fn())
        with self._lock:
            self._last_deadman_ts = now_i
            self._last_deadman_ok = ok
            self._last_deadman_detail = detail
        return {"ok": ok, "ts": now_i, "detail": detail}

    def _deliver_item(self, item: dict[str, Any]) -> dict[str, Any]:
        cluster_cfg, acfg = self._cfg()
        results: dict[str, dict[str, Any]] = {}
        title = str(item.get("title") or "PhoneCluster Alert")
        message = str(item.get("message") or "")
        severity = str(item.get("severity") or "warning").lower()
        event_key = str(item.get("event_key") or "generic")
        node_id = str(item.get("node_id") or "")
        ts = int(item.get("ts") or self._now_fn())
        cluster_name = cluster_cfg.cluster_name

        # 1. ntfy
        if acfg.ntfy_url:
            try:
                url = validate_alert_url(acfg.ntfy_url, channel="ntfy", config=cluster_cfg)
                ntfy_parsed = urllib.parse.urlsplit(url)
                ntfy_allow_lo = _host_is_loopback(ntfy_parsed.hostname or "")
                prio = {"info": "3", "warning": "4", "critical": "5"}.get(severity, "3")
                hdrs = {
                    "Content-Type": "text/plain; charset=utf-8",
                    "Title": f"[{cluster_name}] {title}"[:120],
                    "Priority": prio,
                    "Tags": f"phonecluster,{severity}" + (f",{node_id}" if node_id else ""),
                }
                if acfg.ntfy_token:
                    hdrs["Authorization"] = f"Bearer {acfg.ntfy_token}"
                ok, det = _http_post_bytes(
                    url,
                    message.encode("utf-8"),
                    headers=hdrs,
                    opener=self._opener,
                    allow_loopback=ntfy_allow_lo,
                )
                results["ntfy"] = {"ok": ok, "detail": det}
            except ValueError as exc:
                results["ntfy"] = {"ok": False, "detail": str(exc)}

        # 2. Telegram
        if acfg.telegram_bot_token and acfg.telegram_chat_id:
            if not _TELEGRAM_TOKEN_RE.fullmatch(acfg.telegram_bot_token):
                results["telegram"] = {"ok": False, "detail": "Invalid Telegram bot token format"}
            else:
                tg_url = f"https://api.telegram.org/bot{acfg.telegram_bot_token}/sendMessage"
                tg_body = safe_json_dumps(
                    {
                        "chat_id": acfg.telegram_chat_id,
                        "text": f"[{severity.upper()}] {cluster_name} — {title}\n{message}",
                        "disable_web_page_preview": True,
                    }
                ).encode("utf-8")
                ok, det = _http_post_bytes(
                    tg_url,
                    tg_body,
                    headers={"Content-Type": "application/json"},
                    opener=self._opener,
                    allow_loopback=False,
                )
                results["telegram"] = {"ok": ok, "detail": det}

        # 3. Discord
        if acfg.discord_webhook_url:
            try:
                d_url = validate_alert_url(acfg.discord_webhook_url, channel="discord", config=cluster_cfg)
                d_body = safe_json_dumps(
                    {
                        "content": f"**[{severity.upper()}] {cluster_name} — {title}**\n{message}"[:1950],
                    }
                ).encode("utf-8")
                ok, det = _http_post_bytes(
                    d_url,
                    d_body,
                    headers={"Content-Type": "application/json", "User-Agent": "PhoneCluster/1.0"},
                    opener=self._opener,
                )
                results["discord"] = {"ok": ok, "detail": det}
            except ValueError as exc:
                results["discord"] = {"ok": False, "detail": str(exc)}

        # 4. Generic Webhook (with optional HMAC-SHA256 signature)
        if acfg.webhook_url:
            try:
                w_url = validate_alert_url(acfg.webhook_url, channel="webhook", config=cluster_cfg)
                w_payload = {
                    "cluster_name": cluster_name,
                    "event_key": event_key,
                    "severity": severity,
                    "title": title,
                    "message": message,
                    "node_id": node_id,
                    "metadata": item.get("metadata") or {},
                    "timestamp": ts,
                }
                w_body = safe_json_dumps(w_payload).encode("utf-8")
                hdrs = {"Content-Type": "application/json", "User-Agent": "PhoneCluster/1.0"}
                if acfg.webhook_hmac_secret:
                    sig = hmac.new(acfg.webhook_hmac_secret.encode("utf-8"), w_body, hashlib.sha256).hexdigest()
                    hdrs["X-PhoneCluster-Signature"] = f"sha256={sig}"
                ok, det = _http_post_bytes(w_url, w_body, headers=hdrs, opener=self._opener)
                results["webhook"] = {"ok": ok, "detail": det}
            except ValueError as exc:
                results["webhook"] = {"ok": False, "detail": str(exc)}

        record = {
            "ts": ts,
            "event_key": event_key,
            "severity": severity,
            "title": title,
            "message": message[:400],
            "node_id": node_id,
            "channels": results,
            "delivered": bool(results and any(v.get("ok") for v in results.values())),
        }
        with self._lock:
            self._history.append(record)
            self._history = self._history[-MAX_ALERT_HISTORY:]
            self._persist_history_locked()
        return record

    def dispatch(
        self,
        event_key: str,
        title: str,
        message: str,
        *,
        severity: str = "warning",
        node_id: str = "",
        metadata: dict[str, Any] | None = None,
        bypass_cooldown: bool = False,
        bypass_enabled: bool = False,
        wait: bool = False,
    ) -> dict[str, Any]:
        """Filter, deduplicate, and dispatch an alert asynchronously (or synchronously when `wait=True`)."""
        sev = str(severity or "warning").strip().lower()
        if sev not in VALID_ALERT_SEVERITIES:
            sev = "warning"
        _cluster_cfg, acfg = self._cfg()
        if not acfg.enabled and not bypass_enabled:
            return {"dispatched": False, "reason": "alerts_disabled"}
        if not bypass_cooldown and SEVERITY_RANK[sev] < SEVERITY_RANK.get(acfg.min_severity, 1):
            return {"dispatched": False, "reason": "below_min_severity", "severity": sev, "min_severity": acfg.min_severity}

        now = float(self._now_fn())
        clean_key = str(event_key or "generic").strip()[:120]
        with self._lock:
            if not bypass_cooldown and acfg.cooldown_sec > 0:
                last_t = self._last_sent_by_key.get(clean_key)
                if last_t is not None and (now - last_t) < float(acfg.cooldown_sec):
                    return {
                        "dispatched": False,
                        "reason": "cooldown_active",
                        "event_key": clean_key,
                        "retry_after_sec": int(float(acfg.cooldown_sec) - (now - last_t)),
                    }
            self._last_sent_by_key[clean_key] = now

        item = {
            "ts": int(now),
            "event_key": clean_key,
            "severity": sev,
            "title": str(title or "PhoneCluster Alert")[:160],
            "message": str(message or "")[:1200],
            "node_id": str(node_id or "")[:64],
            "metadata": dict(metadata or {}),
        }

        if wait:
            rec = self._deliver_item(item)
            return {"dispatched": True, "async": False, "record": rec}

        # Ensure bounded background worker thread is running
        with self._lock:
            if self._worker_thread is None or not self._worker_thread.is_alive():
                self._stop_event.clear()
                t = threading.Thread(target=self._worker_loop, name="alert-dispatcher", daemon=True)
                t.start()
                self._worker_thread = t
        try:
            self._queue.put_nowait(item)
            return {"dispatched": True, "async": True, "event_key": clean_key}
        except queue.Full:
            return {"dispatched": False, "reason": "queue_full", "event_key": clean_key}

    def send_test_alert(self, *, message: str = "") -> dict[str, Any]:
        """Synchronously send a test alert across all configured channels (bypasses cooldown & enabled gate)."""
        body_msg = message.strip() or "Test notification from PhoneCluster 24/7 Operations Pack."
        return self.dispatch(
            "manual:test",
            "PhoneCluster Test Alert",
            body_msg,
            severity="info",
            bypass_cooldown=True,
            bypass_enabled=True,
            wait=True,
        )

    def history(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(reversed(self._history[-max(1, int(limit)) :]))

    def status(self, *, history_limit: int = 25) -> dict[str, Any]:
        _cluster_cfg, acfg = self._cfg()
        with self._lock:
            hist = list(reversed(self._history[-max(1, int(history_limit)) :]))
            dm_info = {
                "configured": bool(acfg.deadman_ping_url),
                "last_ping_ts": self._last_deadman_ts,
                "last_ping_ok": self._last_deadman_ok,
                "last_ping_detail": self._last_deadman_detail,
            }
            worker_alive = bool(self._worker_thread is not None and self._worker_thread.is_alive())
        return {
            "config": redact_alerts_config(acfg),
            "worker_running": worker_alive,
            "deadman": dm_info,
            "history": hist,
            "history_count": len(self._history),
        }
