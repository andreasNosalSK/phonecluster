"""One-tap "Notify my phone": cluster alerts on your lock screen through the free ntfy app.

The Master picks a private, unguessable ntfy topic (anyone who knows a topic's name can read it, so
it is 24 random characters), saves it as the alerts ntfy channel and turns alerting on. The owner
scans a QR code of the topic's address with the phone's camera, which opens it in the ntfy app or
on ntfy's website to subscribe. Phones going offline, failing backups, failovers, battery and update
problems then reach the phone even with the dashboard closed.

Messages go through the chosen ntfy server (ntfy.sh by default, or your own).
"""

from __future__ import annotations

import secrets
import string
import urllib.parse
from typing import Any

DEFAULT_SERVER = "https://ntfy.sh"
_TOPIC_ALPHABET = string.ascii_lowercase + string.digits
_TOPIC_PREFIX = "pc-"


def new_topic() -> str:
    """'pc-' plus 24 random characters (about 124 bits): not guessable, so not readable by strangers."""
    return _TOPIC_PREFIX + "".join(secrets.choice(_TOPIC_ALPHABET) for _ in range(24))


def normalize_server(server: Any) -> str:
    text = str(server or "").strip().rstrip("/") or DEFAULT_SERVER
    parts = urllib.parse.urlsplit(text)
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or parts.query or parts.fragment \
            or parts.username or parts.password:
        raise ValueError("The ntfy server must be an https:// address with no path, e.g. https://ntfy.sh")
    return f"https://{parts.netloc}"


def split_topic_url(url: str) -> tuple[str, str] | None:
    """(server, topic) when `url` is a one-topic ntfy address such as https://ntfy.sh/pc-abc."""
    parts = urllib.parse.urlsplit(str(url or "").strip())
    topic = parts.path.strip("/")
    if parts.scheme not in ("http", "https") or not parts.hostname or not topic or "/" in topic:
        return None
    return f"{parts.scheme}://{parts.netloc}", topic


def status(config: Any) -> dict[str, Any]:
    """What the dashboard card shows. Includes the topic address: it is shown only to logged-in owners."""
    a = config.alerts
    split = split_topic_url(a.ntfy_url) if a.ntfy_url else None
    url = a.ntfy_url if split else ""
    return {
        "configured": bool(a.enabled and url),
        "alerts_enabled": bool(a.enabled),
        "server": split[0] if split else "",
        "topic_url": url,
        "ours": bool(split and split[1].startswith(_TOPIC_PREFIX)),
        "has_token": bool(a.ntfy_token),
        "other_channels": [name for name, on in (
            ("Telegram", a.telegram_bot_token and a.telegram_chat_id), ("Discord", a.discord_webhook_url),
            ("webhook", a.webhook_url)) if on],
        "min_severity": a.min_severity,
    }


def plan(config: Any, *, server: Any = None, new: bool = False) -> str:
    """The ntfy topic address to use: keep the current one on the same server unless `new` is asked for."""
    srv = normalize_server(server)
    current = split_topic_url(config.alerts.ntfy_url) if config.alerts.ntfy_url else None
    if current and not new and current[0] == srv:
        return config.alerts.ntfy_url
    return f"{srv}/{new_topic()}"


def apply(config: Any, topic_url: str) -> Any:
    """A copy of the alerts settings with ntfy pointed at `topic_url` and alerting on (other channels kept)."""
    from .config import AlertsConfig

    merged = config.alerts.to_dict()
    merged.update({"enabled": True, "ntfy_url": topic_url})
    old = split_topic_url(config.alerts.ntfy_url or "")
    new = split_topic_url(topic_url)
    if old and new and old[0] != new[0]:
        merged["ntfy_token"] = ""  # a token for the old server must not be sent to a new one
    return AlertsConfig.from_dict(merged)


def test_delivered(result: dict[str, Any]) -> tuple[bool, str]:
    """(delivered, detail) for the ntfy channel of `AlertManager.send_test_alert()`."""
    ch = ((result.get("record") or {}).get("channels") or {}).get("ntfy") or {}
    if not result.get("dispatched"):
        return False, str(result.get("reason") or "not sent")
    return bool(ch.get("ok")), str(ch.get("detail") or ("not configured" if not ch else ""))
