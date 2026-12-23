"""`{{service:<app>}}` placeholders: how one app of a template finds another.

A container cannot use `127.0.0.1` to reach another app, and `.cluster` names only resolve on networks
whose DNS server knows them. So a template writes, for example, `mqtt://{{service:mosquitto}}`, and the
Master fills in the address when it deploys the app:

  {{service:mosquitto}}        host:port of the app's first port
  {{service:mosquitto:host}}   only the host
  {{service:mosquitto:port}}   only the port
  {{service:postgres-db:5432}} host:port of the port the app listens on inside its container
  {{master:host}}              the Master itself, for what it shares (a Zigbee stick on `pc serial-bridge`)

The saved deployment keeps the placeholder, not the address, so a move or a failover fills it in again.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping

SERVICE_REF_RE = re.compile(r"\{\{service:([a-z0-9][a-z0-9._-]{0,63})(?::(host|port|[0-9]{1,5}))?\}\}")
MASTER_REF = "{{master:host}}"
_LOOSE_REF_RE = re.compile(r"\{\{\s*(?:service|master)\b[^}]*\}?\}?")

# (app name, container port or None for its first port) -> (host, port)
Resolver = Callable[[str, "int | None"], "tuple[str, int]"]


def service_refs(env: Mapping[str, str]) -> set[str]:
    """Names of the apps `env` points at. Raises ValueError for a misspelled placeholder."""
    found: set[str] = set()
    for key, value in env.items():
        text = str(value)
        found.update(m.group(1) for m in SERVICE_REF_RE.finditer(text))
        rest = _LOOSE_REF_RE.search(SERVICE_REF_RE.sub("", text).replace(MASTER_REF, ""))
        if rest:
            raise ValueError(f"{key} has an invalid placeholder {rest.group(0)!r} (use {{{{service:<app>}}}})")
    return found


def resolve_service_refs(env: Mapping[str, str], resolver: Resolver, master: Callable[[], str]) -> dict[str, str]:
    """Return a copy of `env` with every placeholder replaced by an address from `resolver` (or the Master's)."""
    if not service_refs(env) and not any(MASTER_REF in str(v) for v in env.values()):
        return dict(env)

    def fill(match: re.Match[str]) -> str:
        app, part = match.group(1), match.group(2)
        host, port = resolver(app, int(part) if part and part.isdigit() else None)
        if part == "host":
            return host
        if part == "port":
            return str(port)
        return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

    out = {k: SERVICE_REF_RE.sub(fill, str(v)) for k, v in env.items()}
    if any(MASTER_REF in v for v in out.values()):
        host = master()
        if not host:
            raise ValueError("Could not find the Master's address on the home network. Set it with: pc init-config --master-host")
        out = {k: v.replace(MASTER_REF, f"[{host}]" if ":" in host else host) for k, v in out.items()}
    return out
