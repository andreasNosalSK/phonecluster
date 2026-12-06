"""Source-address allowlists (`allow_from`) for published app ports and Master ingress routes.

Zero external dependencies (Python 3.9+ stdlib only).

An `allow_from` list names the IPv4/IPv6 addresses or CIDR networks that may open a TCP
connection to a port or send it UDP datagrams. It exists for services that have no login of
their own (the Wyoming speech services, Kiwix). Validation fails closed: anything that is not an
unambiguous address or network (host names, zone indexes, host bits set, `/0`, wrong types) is
rejected with an error instead of being skipped. An absent or empty list means "no restriction".

Where the list is enforced, and its limits, are documented in docs/SECURITY.md
("Source allowlists for ports without a login").
"""

from __future__ import annotations

import ipaddress
from typing import Any, Iterable, Sequence, Union

MAX_ALLOW_FROM_ENTRIES = 64

_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


def _parse_entry(raw: Any, field_name: str) -> _Network:
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} entries must be strings holding an IP address or CIDR network (got {raw!r})")
    entry = raw.strip()
    if entry.startswith("[") and entry.endswith("]"):
        entry = entry[1:-1].strip()
    if not entry:
        raise ValueError(f"{field_name} contains an empty entry")
    if "%" in entry:
        raise ValueError(f"{field_name} entry {raw!r} has an IPv6 zone index; write the address without '%<interface>'")
    try:
        net = ipaddress.ip_network(entry, strict=True)
    except ValueError:
        try:
            loose = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise ValueError(
                f"{field_name} entry {raw!r} is not an IP address or CIDR network (host names are not accepted)"
            ) from None
        raise ValueError(f"{field_name} entry {raw!r} has host bits set; did you mean {loose}?") from None
    # Peers arrive as IPv4-mapped IPv6 on dual-stack sockets and are folded to IPv4 before matching,
    # so fold mapped entries the same way.
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped is not None:
        net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}")
    if net.prefixlen == 0:
        raise ValueError(
            f"{field_name} entry {raw!r} matches every address; leave {field_name} out instead of allowing everyone"
        )
    return net


def _entry_text(net: _Network) -> str:
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def validate_allow_from(raw: Any, *, field_name: str = "allow_from") -> list[str]:
    """Return the normalized allowlist; `None` or an empty list means "no restriction" (`[]`).

    Single hosts are returned as plain addresses (`192.168.1.20`), networks in CIDR form
    (`192.168.1.0/24`). Duplicates are dropped, order is kept. Raises `ValueError` for anything
    that is not a list of at most 64 IP addresses / CIDR networks.
    """
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ValueError(f"{field_name} must be a list of IP addresses or CIDR networks (got {type(raw).__name__})")
    if len(raw) > MAX_ALLOW_FROM_ENTRIES:
        raise ValueError(f"{field_name} accepts at most {MAX_ALLOW_FROM_ENTRIES} entries (got {len(raw)})")
    out: list[str] = []
    for item in raw:
        text = _entry_text(_parse_entry(item, field_name))
        if text not in out:
            out.append(text)
    return out


def parse_allow_from_args(values: Sequence[str] | None, *, field_name: str = "--allow-from") -> list[str] | None:
    """Turn repeated and/or comma-separated CLI values into a validated list (`None` when not given)."""
    if not values:
        return None
    items: list[str] = []
    for value in values:
        items.extend(part.strip() for part in str(value).split(","))
    return validate_allow_from(items, field_name=field_name)


def merge_allow_from(*lists: Iterable[str] | None) -> list[str]:
    """Union of already-validated lists, order kept, duplicates dropped."""
    out: list[str] = []
    for entries in lists:
        for entry in entries or ():
            if entry not in out:
                out.append(entry)
    return out


def format_allow_from(entries: Iterable[str] | None) -> str:
    """Short human-readable form for tables (`any` when unrestricted)."""
    items = [str(e) for e in (entries or ())]
    return ", ".join(items) if items else "any"


class SourceAllowlist:
    """Compiled, immutable allowlist; `allows()` is safe to call from many threads.

    It is never empty: callers keep `None` for "no restriction", so an empty matcher can never be
    mistaken for either "deny all" or "allow all".
    """

    __slots__ = ("entries", "_v4", "_v6")

    def __init__(self, entries: Iterable[str], *, field_name: str = "allow_from") -> None:
        clean = validate_allow_from(list(entries), field_name=field_name)
        if not clean:
            raise ValueError(f"{field_name} needs at least one IP address or CIDR network")
        nets = [_parse_entry(e, field_name) for e in clean]
        self.entries: tuple[str, ...] = tuple(clean)
        self._v4 = tuple(n for n in nets if n.version == 4)
        self._v6 = tuple(n for n in nets if n.version == 6)

    def allows(self, peer: Any) -> bool:
        """True if `peer` (an address string, or a socket address tuple) is inside the allowlist."""
        if isinstance(peer, tuple):
            peer = peer[0] if peer else ""
        text = str(peer or "").strip()
        if text.startswith("[") and text.endswith("]"):
            text = text[1:-1]
        text = text.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return False
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        nets = self._v4 if addr.version == 4 else self._v6
        return any(addr in net for net in nets)

    def __repr__(self) -> str:
        return f"SourceAllowlist({list(self.entries)!r})"
