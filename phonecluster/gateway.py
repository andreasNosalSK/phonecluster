"""Optional Master Network Guard (Watchguard HTTP/HTTPS Allowlist Proxy & Audit Monitor).

OFF by default (`gateway.enabled = False`). Designed for clusters with older unrooted
Android worker phones whose direct internet (WAN) access is blocked on the home router:

- Only the updated Master phone (or a Raspberry Pi / Pi Zero 2 W Master) has WAN access.
- Workers stay LAN-only; when a job legitimately needs an approved external package or API,
  traffic passes through Master's authenticated HTTP/HTTPS proxy.
- Every worker gets its own derived proxy password (separate from `/exec` and admin tokens),
  preventing strangers on Wi-Fi from abusing the proxy and identifying the exact phone in logs.
- Enforces default-deny domain allowlisting (or `monitor` / `block_all` modes), port limits,
  and an SSRF private/loopback IP guard so compromised workers cannot pivot through Master.
"""

from __future__ import annotations

import base64
import collections
import errno
import functools
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import selectors
import socket
import socketserver
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .auth import AuthRateLimiter
from .config import (
    ClusterConfig,
    GatewayConfig,
    NodeConfig,
    format_host_for_url,
    format_host_port,
    is_loopback_or_unspecified_host,
    normalize_host,
)
from .discovery import detect_local_ip

LOG = logging.getLogger("phonecluster.gateway")

MAX_HEADER_BYTES = 16 * 1024
MAX_HTTP_BODY_BYTES = 32 * 1024 * 1024
MAX_HTTP_CHUNKS = 65536
MAX_TRAILER_BYTES = 16 * 1024
MAX_TRAILER_LINES = 64
RELAY_CHUNK_BYTES = 64 * 1024
_COALESCE_BYTES = 8 * 1024  # smaller writes are joined with their neighbours
_SPLICE_AFTER_BYTES = 1024 * 1024  # a tunnel direction with more data than this uses a kernel pipe
# poll() watches the two sockets of a tunnel as fast as epoll, without a file descriptor of its own.
RelaySelector: type[selectors.BaseSelector] = getattr(selectors, "PollSelector", selectors.DefaultSelector)
_HTTP_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ASCII_UINT_RE = re.compile(r"^[0-9]{1,10}$")
_ASCII_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_ASCII_HEX_RE = re.compile(rb"^[0-9A-Fa-f]{1,8}$")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
BAD_HEADER_CHAR_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")  # control characters except tab
_PROTECTED_END_TO_END_HEADERS = frozenset({"host", "content-length", "transfer-encoding"})


def _sanitize_log_text(value: str, max_len: int = 200) -> str:
    """Strip ASCII control chars (including ESC/ANSI sequences, CR, LF, NUL) before audit logging."""
    return _CTRL_CHAR_RE.sub("?", str(value or ""))[:max_len]


_RESP_HEX_RE = re.compile(rb"^[0-9A-Fa-f]{1,32}$")
_MAX_RESP_CHUNK_BYTES = 128 * 1024 * 1024


def _is_safe_ascii_host(value: str) -> bool:
    """Return True iff `value` is non-empty printable ASCII (defeats ISO-8859-1 / IDNA blocklist bypasses)."""
    return bool(value) and value.isascii() and not any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in value)


def _parse_host_header(host_val: str) -> tuple[str, int | None] | None:
    """Strictly parse an HTTP `Host:` header into `(normalized_host, explicit_port_or_None)`."""
    raw = host_val.strip()
    if not _is_safe_ascii_host(raw) or any(c.isspace() or c in "@/\\?#;'\"" for c in raw):
        return None
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return None
        host_part = raw[1:end].strip()
        rest = raw[end + 1 :]
        if not host_part or "[" in host_part or "]" in host_part or "%" in host_part:
            return None
        try:
            ipaddress.IPv6Address(host_part)
        except ValueError:
            return None
        if not rest:
            port_val: int | None = None
        elif rest.startswith(":") and _ASCII_PORT_RE.fullmatch(rest[1:]):
            port_val = int(rest[1:])
            if not (1 <= port_val <= 65535):
                return None
        else:
            return None
        norm = normalize_host(host_part).lower().rstrip(".")
        return (norm, port_val) if norm else None
    if raw.count(":") > 1:
        # Unbracketed IPv6 in Host header is invalid per RFC 9110 §7.2
        return None
    if ":" in raw:
        host_part, p_str = raw.rsplit(":", 1)
        if not host_part or not _ASCII_PORT_RE.fullmatch(p_str):
            return None
        port_val = int(p_str)
        if not (1 <= port_val <= 65535):
            return None
        norm = normalize_host(host_part).lower().rstrip(".")
        return (norm, port_val) if norm else None
    norm = normalize_host(raw).lower().rstrip(".")
    return (norm, None) if norm else None

GATEWAY_PRESETS: dict[str, dict[str, Any]] = {
    "github": {
        "label": "GitHub & Updates",
        "domains": [
            "github.com",
            "*.github.com",
            "raw.githubusercontent.com",
            "objects.githubusercontent.com",
            "codeload.github.com",
        ],
    },
    "debian_apt": {
        "label": "Debian APT Repositories (Air-Gapped Tier 2)",
        "domains": [
            "deb.debian.org",
            "security.debian.org",
            "ftp.debian.org",
        ],
    },
    "termux_debian": {
        "label": "Termux & Debian Packages",
        "domains": [
            "packages-cf.termux.dev",
            "packages.termux.dev",
            "deb.debian.org",
            "security.debian.org",
            "ftp.debian.org",
            "registry.npmjs.org",
            "packages.ros.org",
            "ports.ubuntu.com",
        ],
    },
    "pypi": {
        "label": "Python / PyPI",
        "domains": ["pypi.org", "files.pythonhosted.org"],
    },
    "huggingface": {
        "label": "HuggingFace AI Models",
        "domains": ["huggingface.co", "*.huggingface.co", "cdn-lfs.huggingface.co", "*.hf.co"],
    },
    "docker": {
        "label": "Docker Hub & GHCR",
        "domains": [
            "registry-1.docker.io",
            "auth.docker.io",
            "production.cloudflare.docker.com",
            "index.docker.io",
            "hub.docker.com",
            "ghcr.io",
            "pkg-containers.githubusercontent.com",
            "lscr.io",
            "quay.io",
            "cdn.quay.io",
        ],
    },
    "snap": {
        "label": "Ubuntu Touch / Snap Store",
        "domains": [
            "api.snapcraft.io",
            "*.snapcraftcontent.com",
            "dashboard.snapcraft.io",
            "login.ubuntu.com",
        ],
    },
    "homeassistant": {
        "label": "Home Assistant / HACS",
        "domains": ["version.home-assistant.io", "wheels.home-assistant.io"],
    },
    "minecraft_paper": {
        "label": "PaperMC & Minecraft",
        "domains": [
            "api.papermc.io",
            "fill.papermc.io",
            "fill-data.papermc.io",
            "piston-meta.mojang.com",
            "piston-data.mojang.com",
            "launcher.mojang.com",
            "libraries.minecraft.net",
            "sessionserver.mojang.com",
            "authserver.mojang.com",
        ],
    },
    "apps_misc": {
        "label": "Apps & Game Servers (code-server / TShock / Luanti)",
        "domains": [
            "code-server.dev",
            "open-vsx.org",
            "*.open-vsx.org",
            "content.luanti.org",
            "api.github.com",
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ],
    },
    "ghcr_codeberg": {
        "label": "GHCR & Codeberg Containers",
        "domains": [
            "ghcr.io",
            "pkg-containers.githubusercontent.com",
            "codeberg.org",
        ],
    },
    "pypi_science": {
        "label": "PyPI, SciPy & HuggingFace",
        "domains": [
            "pypi.org",
            "files.pythonhosted.org",
            "huggingface.co",
            "cdn-lfs.huggingface.co",
            "*.hf.co",
        ],
    },
}


def derive_proxy_password(node_token: str, node_id: str) -> str:
    """Derive a dedicated per-node proxy secret so `/exec` and admin tokens are never exposed."""
    digest = hmac.new(
        node_token.encode("utf-8"),
        f"phonecluster-gateway-v1:{node_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[:32]


def _is_local_no_proxy_host(host_val: str) -> bool:
    """Allow only IP literals, single-label names, or local-only suffixes in NO_PROXY (blocks '*' and public domains)."""
    h = normalize_host(host_val).lower().rstrip(".")
    if not h or "*" in h or h.startswith(".") or not _is_safe_ascii_host(h):
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if "." not in h:
        return True
    return h.endswith((".cluster", ".local", ".lan", ".internal", ".home.arpa"))


_PRESET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,31}$")


def validate_gateway_preset_name(preset_name: str) -> str:
    """Strictly validate a Network Guard allowlist preset key."""
    clean = str(preset_name or "").strip().lower()
    if not clean or not _PRESET_NAME_RE.fullmatch(clean) or clean not in GATEWAY_PRESETS:
        valid = ", ".join(sorted(GATEWAY_PRESETS))
        raise ValueError(f"Unknown gateway preset {preset_name!r} (valid presets: {valid})")
    return clean


def apply_gateway_preset(config: ClusterConfig, preset_name: str) -> dict[str, Any]:
    """Merge a named preset's domains into `config.gateway.allowed_domains` (deduplicated)."""
    key = validate_gateway_preset_name(preset_name)
    preset = GATEWAY_PRESETS[key]
    existing = list(config.gateway.allowed_domains)
    seen = {d.strip().lower() for d in existing if d.strip()}
    added: list[str] = []
    for dom in preset["domains"]:
        norm_dom = str(dom).strip().lower()
        if norm_dom and norm_dom not in seen:
            existing.append(norm_dom)
            seen.add(norm_dom)
            added.append(norm_dom)
    config.gateway.allowed_domains = existing
    return {
        "preset": key,
        "label": str(preset["label"]),
        "added_domains": added,
        "domains": list(preset["domains"]),
        "total_domains": len(existing),
    }


def _rndis_master_host_for_node(node: NodeConfig) -> str:
    """For an RNDIS USB-hub worker (`10.x.y.2` in a `/30`), return Master's `.1` gateway IP."""
    tags = set(node.tags or [])
    has_usb_meta = bool(
        "usb-mode:rndis" in tags
        or "usb-hub" in tags
        or node.usb_host
        or node.usb_iface
        or node.usb_serial
    )
    if node.adb is not None:
        return ""
    norm = normalize_host(node.effective_usb_host() or node.host)
    try:
        addr = ipaddress.IPv4Address(norm)
    except ValueError:
        return ""
    if not addr.is_private:
        return ""
    # Match explicit USB/RNDIS nodes OR dedicated `/30` `.2` USB-subnet addresses (e.g. 10.77.x.2)
    is_usb_host_offset = (int(addr) & 0x3) == 2
    if not has_usb_meta and not (norm.startswith("10.77.") and is_usb_host_offset):
        return ""
    if not is_usb_host_offset:
        return ""
    net = ipaddress.IPv4Network(f"{addr}/30", strict=False)
    gw_ip = net.network_address + 1
    if gw_ip != addr:
        return str(gw_ip)
    return ""


def get_worker_proxy_credentials(
    config: ClusterConfig,
    node: NodeConfig,
    *,
    master_host: str | None = None,
    port_override: int | None = None,
) -> dict[str, Any]:
    """Derive a worker's dedicated Network Guard credentials, USB/LAN proxy URL, and APT drop-in."""
    if node.role == "master":
        raise ValueError(f"Node '{node.id}' is the Master host and does not use worker proxy credentials.")
    m_host = normalize_host(master_host) if master_host else ""
    if (node.adb is not None or "usb-hub" in (node.tags or [])) and is_loopback_or_unspecified_host(node.host):
        m_host = "127.0.0.1"
    else:
        rndis_gw = _rndis_master_host_for_node(node)
        if rndis_gw:
            m_host = rndis_gw
    if not m_host and config.nodes:
        master_node = next((n for n in config.nodes if n.role == "master"), config.nodes[0])
        m_host = normalize_host(master_node.host)
    if is_loopback_or_unspecified_host(m_host) and not is_loopback_or_unspecified_host(node.host):
        lan_ip = normalize_host(detect_local_ip())
        if lan_ip and not is_loopback_or_unspecified_host(lan_ip):
            m_host = lan_ip
    port = int(port_override) if port_override is not None else int(config.gateway.port or 8888)
    if not m_host or port <= 0:
        raise ValueError(f"Cannot resolve Network Guard proxy endpoint for '{node.id}' (host={m_host!r}, port={port})")
    secret = derive_proxy_password(config.token_for_node(node), node.id)
    user_enc = urllib.parse.quote(node.id, safe="")
    proxy_url = f"http://{user_enc}:{secret}@{format_host_port(m_host, port)}"
    apt_conf = (
        f'Acquire::http::Proxy "{proxy_url}/";\n'
        f'Acquire::https::Proxy "{proxy_url}/";\n'
    )
    return {
        "node_id": node.id,
        "username": node.id,
        "password": secret,
        "proxy_host": m_host,
        "proxy_port": port,
        "proxy_url": proxy_url,
        "apt_conf_path": "/etc/apt/apt.conf.d/99-phonecluster-proxy",
        "apt_conf_content": apt_conf,
        "gateway_enabled": bool(config.gateway.enabled),
        "gateway_mode": str(config.gateway.mode),
    }


def build_worker_proxy_env(
    config: ClusterConfig,
    node: NodeConfig,
    master_host: str | None = None,
    port_override: int | None = None,
) -> dict[str, str]:
    """Build `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`PIP_PROXY`/`NO_PROXY` env vars for a worker when Gateway is enabled.

    Returns `{}` when Gateway is disabled, `inject_proxy_env` is False, or `node` is the Master.
    `NO_PROXY` always excludes localhost, `.cluster`, and every LAN cluster node IP so
    Cross-Tier Service Mesh calls remain direct on LAN.
    """
    gw = config.gateway
    if not gw.enabled or not gw.inject_proxy_env or node.role == "master":
        return {}

    m_host = normalize_host(master_host) if master_host else ""
    if (node.adb is not None or "usb-hub" in node.tags) and is_loopback_or_unspecified_host(node.host):
        # ADB USB-hub workers reach Master's gateway over `adb reverse` on 127.0.0.1 even with Wi-Fi OFF
        m_host = "127.0.0.1"
    else:
        rndis_gw = _rndis_master_host_for_node(node)
        if rndis_gw:
            # RNDIS /30 USB-hub workers are air-gapped from Wi-Fi and must reach Master via their /30 .1 IP
            m_host = rndis_gw
    if not m_host and config.nodes:
        master_node = next((n for n in config.nodes if n.role == "master"), config.nodes[0])
        m_host = normalize_host(master_node.host)
    if is_loopback_or_unspecified_host(m_host) and not is_loopback_or_unspecified_host(node.host):
        lan_ip = normalize_host(detect_local_ip())
        if lan_ip and not is_loopback_or_unspecified_host(lan_ip):
            m_host = lan_ip
    if not m_host:
        return {}

    if port_override is not None:
        port = int(port_override)
    else:
        port = int(gw.port)
    if port <= 0:
        return {}

    secret = derive_proxy_password(config.token_for_node(node), node.id)
    user_enc = urllib.parse.quote(node.id, safe="")
    proxy_url = f"http://{user_enc}:{secret}@{format_host_port(m_host, port)}"

    no_proxy_items: list[str] = ["localhost", "127.0.0.1", "::1", ".cluster"]

    def _add_no_proxy(host_val: str, *, require_local: bool = False) -> None:
        h = normalize_host(host_val)
        if not h or "*" in h or h.startswith(".") or not _is_safe_ascii_host(h):
            return
        if require_local and not _is_local_no_proxy_host(h):
            return
        if h not in no_proxy_items:
            no_proxy_items.append(h)

    _add_no_proxy(m_host)
    for n in config.nodes:
        for nh in n.all_hosts():
            _add_no_proxy(nh)
    for curl in config.custom_services.values():
        try:
            parsed = urllib.parse.urlparse(curl)
            if parsed.hostname:
                _add_no_proxy(parsed.hostname, require_local=True)
        except ValueError:
            continue
    if config.network.adguard_url:
        try:
            parsed_ag = urllib.parse.urlparse(config.network.adguard_url)
            if parsed_ag.hostname:
                _add_no_proxy(parsed_ag.hostname, require_local=True)
        except ValueError:
            pass
    no_proxy = ",".join(no_proxy_items)

    return {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "ALL_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "all_proxy": proxy_url,
        "PIP_PROXY": proxy_url,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
        "PHONECLUSTER_GATEWAY_ENABLED": "1",
    }


def domain_matches(host: str, pattern: str) -> bool:
    """Match normalized hostname against an exact domain or `*.example.com` wildcard."""
    h = host.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if not h or not p:
        return False
    if p.startswith("*."):
        suffix = p[1:]  # ".example.com"
        return h.endswith(suffix) and len(h) > len(suffix)
    return h == p


@functools.lru_cache(maxsize=16)
def _rule_index(patterns: tuple[str, ...]) -> dict[str, int]:
    """Position of each normalized pattern. The whole list is the cache key, so a changed list is a new one."""
    index: dict[str, int] = {}
    for i, pattern in enumerate(patterns):
        index.setdefault(pattern.strip().lower().rstrip("."), i)
    index.pop("", None)
    return index


def first_matching_rule(host: str, patterns: Iterable[str]) -> str | None:
    """The first of `patterns` that `domain_matches(host, ...)`, without trying them one by one."""
    rules = tuple(patterns)
    if not rules:
        return None
    index = _rule_index(rules)
    h = host.strip().lower().rstrip(".")
    # What could match: the name itself, and "*." in front of each of its parent domains.
    names = [h, *("*" + h[i:] for i in range(1, len(h)) if h[i] == ".")]
    found = [index[n] for n in names if n in index]
    return rules[min(found)] if found else None


def evaluate_policy(host: str, port: int, gw: GatewayConfig) -> tuple[bool, str]:
    """Evaluate Network Guard port/domain/mode policy for `(host, port)`."""
    if not _is_safe_ascii_host(str(host or "").strip()):
        return False, "invalid non-ASCII or control characters in destination host"
    clean_host = normalize_host(host).lower().rstrip(".")
    if not clean_host or not _is_safe_ascii_host(clean_host):
        return False, "empty destination host"
    if port not in gw.allowed_ports:
        return False, f"port {port} blocked (allowed: {','.join(str(p) for p in gw.allowed_ports)})"

    pat = first_matching_rule(clean_host, gw.blocked_domains)
    if pat is not None:
        return False, f"blocked domain rule '{pat}'"

    if gw.mode == "block_all":
        return False, "strict air-gap mode (block_all)"

    if gw.mode == "allowlist":
        pat = first_matching_rule(clean_host, gw.allowed_domains)
        if pat is not None:
            return True, f"allowlist match '{pat}'"
        return False, "domain not in allowlist"

    # monitor mode
    return True, "allowed (monitor mode)"


_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_SIIT_TRANSLATED_NET = ipaddress.IPv6Network("::ffff:0:0:0/96")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_IETF_PROTO_NET = ipaddress.IPv4Network("192.0.0.0/24")


def _is_disallowed_addr(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IPv4/IPv6 address (or embedded IPv4 via NAT64/SIIT/6to4/Teredo/mapped) is non-public."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_disallowed_addr(addr.ipv4_mapped)
        if addr.sixtofour is not None:
            return True  # Block deprecated 6to4 tunneling (RFC 7526) to prevent SSRF bypass
        if addr.teredo is not None:
            return True  # Block Teredo tunneling to prevent SSRF bypass
        if addr in _NAT64_LOCAL_NET:
            return True  # RFC 8215 local-use NAT64 prefix is private/non-global (may embed IPv4 in upper bits)
        if addr in _NAT64_WELL_KNOWN_NET or addr in _SIIT_TRANSLATED_NET:
            embedded_v4 = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            return _is_disallowed_addr(embedded_v4)
    elif isinstance(addr, ipaddress.IPv4Address):
        if addr in _CGNAT_NET or addr in _IETF_PROTO_NET:
            return True
    return bool(
        (not addr.is_global)
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or getattr(addr, "is_site_local", False)
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


def _rules_of(gw: GatewayConfig) -> tuple[Any, ...]:
    """Everything that decides whether a destination is allowed, to notice a change."""
    return (gw.mode, gw.block_private_ips, tuple(gw.allowed_ports), tuple(gw.allowed_domains), tuple(gw.blocked_domains))


def _is_disallowed_ip(ip_str: str) -> bool:
    """Block all non-public/internal IPs including LAN, loopback, link-local, site-local, Tailscale/CGNAT, NAT64, 6to4, Teredo, and scoped IPv6."""
    raw = str(ip_str or "").strip()
    if not raw or "%" in raw:
        return True
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return True
    return _is_disallowed_addr(addr)


def _is_own_network(ip_str: str) -> bool:
    """True for the Master's own public addresses and the public IPv6 network of the home around it.

    With IPv6 the router, the NAS and the Master have addresses that look like any other on the internet.
    A connected UDP socket sends nothing; it only shows from which address the Master would send.
    """
    try:
        addr = ipaddress.ip_address(ip_str)
        with socket.socket(socket.AF_INET6 if addr.version == 6 else socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((str(addr), 9))
            source = ipaddress.ip_address(str(probe.getsockname()[0]).split("%", 1)[0])
    except (OSError, ValueError):
        return False
    return source == addr or (addr.version == source.version == 6 and int(addr) >> 64 == int(source) >> 64)


def resolve_and_validate_target(
    host: str, port: int, block_private_ips: bool = True, *, lookup: Callable[[str, int], list[Any]] | None = None
) -> tuple[list[tuple[int, tuple[Any, ...]]] | None, str]:
    """Resolve `host:port` once, enforce SSRF guard on ALL IPs, and return validated endpoints.

    `lookup` replaces the plain system lookup; its answers are checked in the same way.
    """
    clean_host = host.strip().strip("[]")
    if not _is_safe_ascii_host(clean_host):
        return None, "invalid non-ASCII destination host"
    try:
        infos = lookup(clean_host, port) if lookup else socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:  # UnicodeError: an empty label or one of more than 63 characters
        return None, f"DNS resolution failed: {exc}"
    if not infos:
        return None, "DNS returned no addresses"

    candidates: list[tuple[int, tuple[Any, ...]]] = []
    seen: set[tuple[int, tuple[Any, ...]]] = set()
    for fam, _stype, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if block_private_ips and (_is_disallowed_ip(ip_str) or _is_own_network(ip_str)):
            return None, f"private/LAN IP {ip_str} blocked by SSRF guard"
        pair = (fam, sockaddr)
        if pair not in seen:
            seen.add(pair)
            candidates.append(pair)

    return candidates, "ok"


class NameCache:
    """Remembers name lookups for a few seconds.

    Every proxied request is a connection of its own, so a phone that installs 100 packages would ask
    the router for the same name 100 times. Failed lookups are not kept. Only addresses are remembered,
    never a decision: allowlist, blocklist and private-address checks run for every request.
    """

    def __init__(self, ttl_sec: float = 20.0, max_entries: int = 256) -> None:
        self._ttl = ttl_sec
        self._max = max_entries
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, int], tuple[float, list[Any]]] = {}

    def lookup(self, host: str, port: int) -> list[Any]:
        key = (host.lower(), port)
        with self._lock:
            hit = self._entries.get(key)
        if hit is not None and time.monotonic() < hit[0]:
            return hit[1]
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        with self._lock:
            self._entries.pop(key, None)
            if len(self._entries) >= self._max:
                del self._entries[next(iter(self._entries))]  # the oldest
            self._entries[key] = (time.monotonic() + self._ttl, infos)
        return infos

    def forget(self, host: str, port: int) -> None:
        with self._lock:
            self._entries.pop((host.lower(), port), None)


class GatewayAuditLog:
    """Thread-safe bounded audit ring buffer for Master Network Guard traffic."""

    def __init__(self, maxlen: int = 200) -> None:
        self._lock = threading.Lock()
        self._events: collections.deque[dict[str, Any]] = collections.deque(maxlen=maxlen)
        self._per_node: dict[str, dict[str, int]] = {}
        self.total_allowed = 0
        self.total_blocked = 0
        self.auth_failures = 0
        self.bytes_total = 0

    def record(
        self,
        *,
        node_id: str,
        client_ip: str,
        method: str,
        host: str,
        port: int,
        action: str,
        reason: str,
        bytes_in: int = 0,
        bytes_out: int = 0,
    ) -> None:
        clean_nid = _sanitize_log_text(node_id, 64)
        entry = {
            "ts": int(time.time()),
            "node_id": clean_nid,
            "client_ip": _sanitize_log_text(client_ip, 64),
            "method": _sanitize_log_text(method, 24),
            "host": _sanitize_log_text(host, 160),
            "port": int(port),
            "action": _sanitize_log_text(action, 32),
            "reason": _sanitize_log_text(reason, 240),
            "bytes_in": int(bytes_in),
            "bytes_out": int(bytes_out),
        }
        with self._lock:
            self._events.appendleft(entry)
            if action == "allow":
                self.total_allowed += 1
            elif action == "auth_denied":
                self.auth_failures += 1
                self.total_blocked += 1
            else:
                self.total_blocked += 1
            self.bytes_total += int(bytes_in) + int(bytes_out)
            # Track lifetime per-node totals (bounded key cardinality) so stats survive >200 ring-buffer events
            stat_key = clean_nid if (clean_nid in self._per_node or len(self._per_node) < 256) else "other"
            bucket = self._per_node.setdefault(stat_key, {"allowed": 0, "blocked": 0, "bytes_in": 0, "bytes_out": 0})
            if action == "allow":
                bucket["allowed"] += 1
            else:
                bucket["blocked"] += 1
            bucket["bytes_in"] += int(bytes_in)
            bucket["bytes_out"] += int(bytes_out)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._per_node.clear()
            self.total_allowed = 0
            self.total_blocked = 0
            self.auth_failures = 0
            self.bytes_total = 0

    def snapshot(self, limit: int = 60) -> dict[str, Any]:
        with self._lock:
            events = list(self._events)[:limit]
            per_node = {nid: dict(stats) for nid, stats in self._per_node.items()}
            return {
                "total_allowed": self.total_allowed,
                "total_blocked": self.total_blocked,
                "auth_failures": self.auth_failures,
                "bytes_total": self.bytes_total,
                "per_node": per_node,
                "events": events,
            }


class CoalescingWriter:
    """Joins small writes (heads, chunk sizes, chunk ends) into one send.

    Call `flush()` before anything that can block on the other side, so no byte waits for later ones.
    """

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._buf = bytearray()

    def sendall(self, data: bytes | bytearray | memoryview) -> None:
        if len(self._buf) + len(data) > RELAY_CHUNK_BYTES:
            self.flush()
        if not self._buf and len(data) >= _COALESCE_BYTES:
            self._sock.sendall(data)
        else:
            self._buf += data

    def flush(self) -> None:
        if self._buf:
            data, self._buf = self._buf, bytearray()
            self._sock.sendall(data)


def _no_delay(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


def _read_http_head(conn: socket.socket, timeout_sec: float = 10.0) -> bytes | None:
    """Read an HTTP request head up to `\\r\\n\\r\\n` with strict header-byte limit and total deadline."""
    deadline = time.monotonic() + max(0.5, timeout_sec)
    buf = bytearray()
    while True:
        sep = buf.find(b"\r\n\r\n")
        if sep != -1:
            if sep + 4 > MAX_HEADER_BYTES:
                return None
            return bytes(buf)
        if len(buf) > MAX_HEADER_BYTES:
            return None
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        conn.settimeout(rem)
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)


def _send_proxy_error(conn: socket.socket, code: int, title: str, detail: str, extra_headers: str = "") -> None:
    body = f"PhoneCluster Network Guard ({code} {title}): {detail}\n".encode("utf-8")
    head = (
        f"HTTP/1.1 {code} {title}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"{extra_headers}\r\n"
    ).encode("utf-8")
    try:
        conn.settimeout(5.0)
        conn.sendall(head + body)
    except OSError:
        pass


def _parse_basic_proxy_auth(headers: dict[str, str]) -> tuple[str, str] | None:
    raw = headers.get("proxy-authorization", "").strip()
    if not raw.lower().startswith("basic "):
        return None
    b64 = raw[6:].strip()
    try:
        decoded = base64.b64decode(b64).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    if ":" not in decoded:
        return None
    user, pw = decoded.split(":", 1)
    return user.strip(), pw.strip()


def _relay_bidirectional(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    idle_timeout: float,
    stop_event: threading.Event,
    abort_check: Any | None = None,
) -> tuple[int, int]:
    """Non-blocking full-duplex TCP relay using `selectors` (deadlock-free, no 1024-FD cap).

    It waits without polling. To end it from another thread, set `stop_event` or make `abort_check`
    true, then shut both sockets down. After a first megabyte the data goes through a kernel pipe
    (see `ingress._open_splice_pipe`) instead of being copied into Python.
    """
    max_buf = 64 * 1024
    client_sock.setblocking(False)
    upstream_sock.setblocking(False)
    last_activity = time.monotonic()

    peer = {client_sock: upstream_sock, upstream_sock: client_sock}
    out_buf = {client_sock: bytearray(), upstream_sock: bytearray()}
    sent_to = {client_sock: 0, upstream_sock: 0}
    pipes: dict[socket.socket, tuple[int, int]] = {}
    piped = {client_sock: 0, upstream_sock: 0}  # bytes waiting in the pipe towards each socket
    can_splice = True
    ingress: Any = None  # the module, loaded with the first pipe: `pc gateway --serve` runs without it until then
    eof_from = {client_sock: False, upstream_sock: False}
    shut_wr_sent = {client_sock: False, upstream_sock: False}

    def _waiting(dst: socket.socket) -> int:
        return piped[dst] or len(out_buf[dst])

    def _end_output(dst: socket.socket) -> None:
        """Pass the end of the other side's data on, once everything before it is sent."""
        if eof_from[peer[dst]] and not _waiting(dst) and not shut_wr_sent[dst]:
            shut_wr_sent[dst] = True
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _stop_splicing(dst: socket.socket) -> None:
        """Splice does not work here: go on with normal copies, keeping what is in the pipe."""
        nonlocal can_splice
        can_splice = False
        while piped[dst]:
            data = os.read(pipes[dst][0], piped[dst])
            piped[dst] -= len(data)
            out_buf[dst].extend(data)

    def _flush(dst: socket.socket) -> bool:
        """Send what `dst` accepts right now. Returns True when the connection must end."""
        try:
            if piped[dst]:
                sent = os.splice(pipes[dst][0], dst.fileno(), piped[dst], flags=os.SPLICE_F_MOVE | os.SPLICE_F_NONBLOCK)
                piped[dst] -= sent
            else:
                sent = dst.send(out_buf[dst])
                del out_buf[dst][:sent]
        except (BlockingIOError, InterruptedError):
            return False
        except OSError as exc:
            if piped[dst] and exc.errno in ingress._SPLICE_UNSUPPORTED:
                _stop_splicing(dst)
                return False
            return True
        sent_to[dst] += sent
        _end_output(dst)
        return False

    def _read(src: socket.socket) -> bool:
        """Move what `src` has towards its peer, whose output is empty or below the limit."""
        nonlocal can_splice, ingress
        dst = peer[src]
        try:
            if can_splice and dst in pipes and not out_buf[dst]:
                got = piped[dst] = os.splice(
                    src.fileno(), pipes[dst][1], ingress._SPLICE_PIPE_BYTES,
                    flags=os.SPLICE_F_MOVE | os.SPLICE_F_NONBLOCK)
                if got:
                    return _flush(dst)
            else:
                data = src.recv(RELAY_CHUNK_BYTES)
                got = len(data)
                if got:
                    was_empty = not out_buf[dst]
                    out_buf[dst].extend(data)
                    if can_splice and dst not in pipes and sent_to[dst] >= _SPLICE_AFTER_BYTES:
                        from . import ingress
                        pipe = ingress._open_splice_pipe()
                        if pipe is None:
                            can_splice = False
                        else:
                            pipes[dst] = pipe
                    return was_empty and _flush(dst)
        except (BlockingIOError, InterruptedError):
            return False
        except OSError as exc:
            if can_splice and dst in pipes and exc.errno in ingress._SPLICE_UNSUPPORTED:
                can_splice = False  # nothing was taken from `src` yet
                return False
            return True
        eof_from[src] = True
        _end_output(dst)
        return False

    sel = RelaySelector()
    try:
        while not stop_event.is_set():
            for s in (client_sock, upstream_sock):
                mask = 0
                # Bytes in a pipe must leave first, or later data would overtake them.
                if not eof_from[s] and not piped[peer[s]] and len(out_buf[peer[s]]) < max_buf:
                    mask |= selectors.EVENT_READ
                if _waiting(s):
                    mask |= selectors.EVENT_WRITE
                try:
                    existing = sel.get_key(s)
                except KeyError:
                    existing = None
                if mask == 0:
                    if existing is not None:
                        sel.unregister(s)
                elif existing is None:
                    sel.register(s, mask)
                elif existing.events != mask:
                    sel.modify(s, mask)

            if not sel.get_map():
                break  # both sides ended and everything is delivered

            remaining = idle_timeout - (time.monotonic() - last_activity)
            if remaining <= 0:
                break
            try:
                events = sel.select(timeout=remaining)
            except (OSError, ValueError):
                break
            # Checked after every wait, before any byte moves.
            if abort_check is not None and abort_check():
                break
            if not events:
                continue

            last_activity = time.monotonic()
            abort = False
            for key, mask in events:
                sock: socket.socket = key.fileobj  # type: ignore[assignment]
                if mask & selectors.EVENT_WRITE and _waiting(sock) and _flush(sock):
                    abort = True
                    break
                if mask & selectors.EVENT_READ and not eof_from[sock] and not piped[peer[sock]] and _read(sock):
                    abort = True
                    break
            if abort:
                break
    finally:
        sel.close()
        for pipe in pipes.values():
            ingress._close_splice_pipe(pipe)
    return sent_to[client_sock], sent_to[upstream_sock]


def _relay_http_response(
    conn: socket.socket,
    upstream: socket.socket,
    method_u: str,
    req_version: str,
    idle_timeout: float,
    stop_event: threading.Event,
    abort_check: Any | None = None,
) -> tuple[int, bool]:
    """Parse upstream HTTP response head(s), sanitize hop-by-hop headers, force `Connection: close`, and stream framed body."""
    conn.settimeout(idle_timeout)
    upstream.settimeout(idle_timeout)
    out = CoalescingWriter(conn)
    try:
        return _relay_http_response_to(out, upstream, method_u, req_version, stop_event, abort_check)
    finally:
        out.flush()  # also after an error: everything before it was valid


def _relay_http_response_to(
    conn: CoalescingWriter,
    upstream: socket.socket,
    method_u: str,
    req_version: str,
    stop_event: threading.Event,
    abort_check: Any | None,
) -> tuple[int, bool]:
    bytes_in = 0
    response_started = False
    buf = bytearray()

    def _check_abort() -> None:
        if stop_event.is_set():
            raise OSError("gateway shutting down")
        if abort_check is not None and abort_check():
            raise OSError("node quarantined during response relay")

    def _recv_more(limit: int = RELAY_CHUNK_BYTES) -> bytes:
        conn.flush()
        _check_abort()
        return upstream.recv(limit)

    def _fill_until(needle: bytes, max_buf: int = 65536) -> bool:
        while buf.find(needle, 0, max_buf + len(needle)) == -1:
            if len(buf) > max_buf:
                return False
            chunk = _recv_more()
            if not chunk:
                return False
            buf.extend(chunk)
        return True

    # Read response head(s), forwarding any sanitized 1xx interim responses before the final response head
    interim_count = 0
    while True:
        if not _fill_until(b"\r\n\r\n", max_buf=65536):
            # Always raise on EOF before headers so `_handle_once` returns 502 Bad Gateway
            raise OSError("unexpected EOF before upstream HTTP response headers")
        sep = buf.find(b"\r\n\r\n")
        head_bytes = bytes(buf[:sep])
        del buf[: sep + 4]

        lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        status_line = lines[0]
        if "\r" in status_line or "\n" in status_line or BAD_HEADER_CHAR_RE.search(status_line):
            raise OSError("invalid control character in upstream HTTP status line")
        sparts = status_line.split(" ", 2)
        if len(sparts) < 2 or not sparts[0].upper().startswith("HTTP/") or len(sparts[1]) != 3 or not sparts[1].isascii() or not sparts[1].isdigit():
            raise OSError("malformed upstream HTTP status line")
        status_code = int(sparts[1])

        resp_pairs: list[tuple[str, str]] = []
        for hline in lines[1:]:
            if not hline:
                continue
            if "\r" in hline or "\n" in hline or ":" not in hline:
                raise OSError("malformed upstream HTTP response header")
            rk, rv = hline.split(":", 1)
            if not rk or not _HTTP_TOKEN_RE.fullmatch(rk):
                raise OSError("invalid upstream HTTP response header name")
            if BAD_HEADER_CHAR_RE.search(rv):
                raise OSError("invalid control character in upstream HTTP response header")
            resp_pairs.append((rk, rv.strip()))

        if 100 <= status_code < 200 and status_code != 101:
            interim_count += 1
            if interim_count > 8:
                raise OSError("too many interim 1xx upstream responses")
            if req_version == "HTTP/1.1":
                clean_interim_hdrs = [f"{k}: {v}" for k, v in resp_pairs if not k.lower().startswith("proxy-")]
                interim_txt = status_line + ("\r\n" + "\r\n".join(clean_interim_hdrs) if clean_interim_hdrs else "") + "\r\n\r\n"
                interim = interim_txt.encode("iso-8859-1", errors="replace")
                conn.sendall(interim)
                bytes_in += len(interim)
                response_started = True
            continue

        conn_tokens = {
            tok.strip().lower()
            for k, v in resp_pairs
            if k.lower() == "connection"
            for tok in v.split(",")
            if tok.strip()
        }
        hop_headers = (
            {"connection", "keep-alive", "te", "trailers", "upgrade"}
            | conn_tokens
        ) - {"content-length", "transfer-encoding"}

        has_transfer_encoding = False
        te_tokens: list[str] = []
        content_len: int | None = None
        for k, v in resp_pairs:
            kl = k.lower()
            if kl == "transfer-encoding":
                has_transfer_encoding = True
                for tok in v.split(","):
                    t = tok.strip().lower()
                    if t:
                        te_tokens.append(t)
            elif kl == "content-length":
                raw_parts = v.split(",")
                if not raw_parts or any(not _ASCII_UINT_RE.fullmatch(p.strip()) for p in raw_parts):
                    raise OSError("invalid upstream Content-Length")
                for p in raw_parts:
                    val = int(p.strip())
                    if content_len is not None and content_len != val:
                        raise OSError("conflicting upstream Content-Length")
                    content_len = val

        # RFC 9112 §6.3: chunked framing applies iff final Transfer-Encoding coding is "chunked";
        # whenever ANY Transfer-Encoding is present, Content-Length MUST be dropped and ignored.
        is_chunked = bool(te_tokens) and te_tokens[-1] == "chunked"
        if has_transfer_encoding:
            content_len = None

        out_hdrs = [
            f"{k}: {v}"
            for k, v in resp_pairs
            if not k.lower().startswith("proxy-")
            and k.lower() not in hop_headers
            and not (has_transfer_encoding and k.lower() == "content-length")
        ]
        out_hdrs.append("Connection: close")
        clean_head = (status_line + "\r\n" + "\r\n".join(out_hdrs) + "\r\n\r\n").encode(
            "iso-8859-1", errors="replace"
        )
        conn.sendall(clean_head)
        bytes_in += len(clean_head)
        response_started = True
        break

    # RFC 9112 §6.3: HEAD, 204, 304, and 1xx responses have zero body bytes
    if method_u == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
        return bytes_in, response_started

    if is_chunked:
        saw_final_resp_chunk = False
        while not stop_event.is_set():
            _check_abort()
            if not _fill_until(b"\r\n", max_buf=16384):
                raise OSError("truncated upstream chunked response size line")
            line_end = buf.find(b"\r\n")
            size_line = bytes(buf[: line_end + 2])
            del buf[: line_end + 2]
            size_tok = size_line[:-2].split(b";", 1)[0].rstrip(b" \t")
            if not _RESP_HEX_RE.fullmatch(size_tok):
                raise OSError("malformed upstream chunk size")
            chunk_sz = int(size_tok, 16)
            if chunk_sz < 0 or chunk_sz > _MAX_RESP_CHUNK_BYTES:
                raise OSError("upstream chunk size exceeds safety limit")
            # Emit canonical hex chunk size ONLY after validation (strips unvalidated extensions)
            canon_line = f"{chunk_sz:x}\r\n".encode("ascii")
            conn.sendall(canon_line)
            bytes_in += len(canon_line)
            if chunk_sz == 0:
                tr_lines = 0
                tr_bytes = 0
                while not stop_event.is_set():
                    _check_abort()
                    if not _fill_until(b"\r\n", max_buf=16384):
                        raise OSError("truncated upstream chunked trailers")
                    tr_end = buf.find(b"\r\n")
                    tr_line = bytes(buf[: tr_end + 2])
                    del buf[: tr_end + 2]
                    tr_lines += 1
                    tr_bytes += len(tr_line)
                    if tr_lines > MAX_TRAILER_LINES or tr_bytes > MAX_TRAILER_BYTES:
                        raise OSError("upstream chunked trailers exceed limit")
                    if tr_line == b"\r\n":
                        conn.sendall(tr_line)
                        bytes_in += len(tr_line)
                        saw_final_resp_chunk = True
                        break
                    tr_text = tr_line[:-2].decode("iso-8859-1", errors="replace")
                    if "\r" in tr_text or "\n" in tr_text or ":" not in tr_text:
                        raise OSError("malformed upstream chunked trailer")
                    tr_k, tr_v = tr_text.split(":", 1)
                    if not tr_k or not _HTTP_TOKEN_RE.fullmatch(tr_k):
                        raise OSError("invalid upstream chunked trailer name")
                    if BAD_HEADER_CHAR_RE.search(tr_v):
                        raise OSError("invalid control char in upstream chunked trailer")
                    tr_kl = tr_k.lower()
                    if tr_kl.startswith("proxy-") or tr_kl in {"content-length", "transfer-encoding", "connection", "keep-alive"}:
                        continue
                    conn.sendall(tr_line)
                    bytes_in += len(tr_line)
                break
            need = chunk_sz
            while need > 0 and not stop_event.is_set():
                _check_abort()
                if buf:
                    take = min(len(buf), need)
                    with memoryview(buf) as view, view[:take] as piece:
                        conn.sendall(piece)
                    del buf[:take]
                else:
                    more = _recv_more(min(RELAY_CHUNK_BYTES, need))
                    if not more:
                        raise OSError("unexpected EOF in upstream chunked body")
                    take = len(more)
                    conn.sendall(more)
                bytes_in += take
                need -= take
            # Verify exact 2-byte CRLF after chunk payload
            while len(buf) < 2 and not stop_event.is_set():
                _check_abort()
                more = _recv_more(2 - len(buf))
                if not more:
                    raise OSError("unexpected EOF before upstream chunk CRLF")
                buf.extend(more)
            if stop_event.is_set():
                raise OSError("gateway shutting down")
            if bytes(buf[:2]) != b"\r\n":
                raise OSError("malformed upstream chunk terminator")
            del buf[:2]
            conn.sendall(b"\r\n")
            bytes_in += 2
        if not saw_final_resp_chunk:
            raise OSError("incomplete upstream chunked response")
        return bytes_in, response_started

    if content_len is not None:
        remaining = content_len
        if buf and remaining > 0:
            take = min(len(buf), remaining)
            piece = bytes(buf[:take])
            del buf[:take]
            conn.sendall(piece)
            bytes_in += take
            remaining -= take
        while remaining > 0 and not stop_event.is_set():
            more = _recv_more(min(RELAY_CHUNK_BYTES, remaining))
            if not more:
                break
            conn.sendall(more)
            bytes_in += len(more)
            remaining -= len(more)
        return bytes_in, response_started

    # Close-delimited response (HTTP/1.0 or no Content-Length/Transfer-Encoding): stream until EOF
    if buf:
        piece = bytes(buf)
        buf.clear()
        conn.sendall(piece)
        bytes_in += len(piece)
    while not stop_event.is_set():
        more = _recv_more(RELAY_CHUNK_BYTES)
        if not more:
            break
        conn.sendall(more)
        bytes_in += len(more)
    return bytes_in, response_started


def _relay_chunked_request_body(
    conn: socket.socket,
    upstream: socket.socket,
    initial: bytes,
    idle_timeout: float,
    stop_event: threading.Event,
    abort_check: Any | None = None,
    sent_counter: list[int] | None = None,
) -> int:
    """Stream an HTTP/1.1 `Transfer-Encoding: chunked` request body safely to upstream."""
    buf = bytearray(initial)
    total_body = 0
    chunk_count = 0
    bytes_forwarded = 0
    saw_final_chunk = False
    conn.settimeout(idle_timeout)
    upstream.settimeout(idle_timeout)
    out = CoalescingWriter(upstream)

    def _add_sent(n: int) -> None:
        nonlocal bytes_forwarded
        bytes_forwarded += n
        if sent_counter is not None:
            sent_counter[0] += n

    def _check_abort() -> None:
        if abort_check is not None and abort_check():
            raise OSError("node quarantined during request relay")

    def _recv(limit: int = RELAY_CHUNK_BYTES) -> bytes:
        out.flush()
        return conn.recv(limit)

    def _fill_until(needle: bytes, max_line: int = 8192) -> bool:
        while buf.find(needle, 0, max_line + len(needle)) == -1:
            _check_abort()
            if len(buf) > max_line or stop_event.is_set():
                return False
            more = _recv()
            if not more:
                return False
            buf.extend(more)
        return True

    while not stop_event.is_set():
        _check_abort()
        chunk_count += 1
        if chunk_count > MAX_HTTP_CHUNKS:
            raise ValueError("chunk count exceeds limit")
        if not _fill_until(b"\r\n"):
            raise OSError("truncated chunked request body")
        line_end = buf.find(b"\r\n")
        size_line = bytes(buf[: line_end + 2])
        del buf[: line_end + 2]

        size_token = size_line[:-2].split(b";", 1)[0].rstrip(b" \t")
        if not _ASCII_HEX_RE.fullmatch(size_token):
            raise ValueError("malformed chunk size")
        chunk_size = int(size_token, 16)
        if chunk_size < 0 or total_body + chunk_size > MAX_HTTP_BODY_BYTES:
            raise ValueError("payload exceeds limit")

        # Forward canonical hex chunk size without unvalidated extensions (RFC 9112 §7.1.1 smuggling defense)
        canon_size_line = f"{chunk_size:x}\r\n".encode("ascii")
        out.sendall(canon_size_line)
        _add_sent(len(canon_size_line))

        if chunk_size == 0:
            # Forward validated trailers until terminating CRLF (with strict line, byte & header checks)
            trailer_lines = 0
            trailer_bytes = 0
            while not stop_event.is_set():
                if not _fill_until(b"\r\n"):
                    raise OSError("truncated chunked trailers")
                tr_end = buf.find(b"\r\n")
                tr_line = bytes(buf[: tr_end + 2])
                del buf[: tr_end + 2]
                trailer_lines += 1
                trailer_bytes += len(tr_line)
                if trailer_lines > MAX_TRAILER_LINES or trailer_bytes > MAX_TRAILER_BYTES:
                    raise ValueError("chunked trailers exceed limit")
                if tr_line == b"\r\n":
                    out.sendall(tr_line)
                    _add_sent(len(tr_line))
                    saw_final_chunk = True
                    break
                tr_text = tr_line[:-2].decode("iso-8859-1", errors="replace")
                if "\r" in tr_text or "\n" in tr_text or ":" not in tr_text:
                    raise ValueError("malformed chunked trailer line")
                tr_k, tr_v = tr_text.split(":", 1)
                if not tr_k or not _HTTP_TOKEN_RE.fullmatch(tr_k):
                    raise ValueError("invalid chunked trailer name")
                if BAD_HEADER_CHAR_RE.search(tr_v):
                    raise ValueError("invalid control character in chunked trailer")
                # Never forward forbidden framing or proxy-credential headers inside chunked trailers
                tr_kl = tr_k.lower()
                if tr_kl.startswith("proxy-") or tr_kl in (
                    _PROTECTED_END_TO_END_HEADERS | {"connection", "authorization", "cookie", "te"}
                ):
                    continue
                out.sendall(tr_line)
                _add_sent(len(tr_line))
            break

        need = chunk_size
        total_body += chunk_size
        while need > 0 and not stop_event.is_set():
            _check_abort()
            if buf:
                take = min(len(buf), need)
                with memoryview(buf) as view, view[:take] as piece:
                    out.sendall(piece)
                del buf[:take]
            else:
                more = _recv(min(RELAY_CHUNK_BYTES, need))
                if not more:
                    raise OSError("unexpected EOF in chunked body")
                take = len(more)
                out.sendall(more)
            _add_sent(take)
            need -= take

        # Strictly verify the 2-byte CRLF terminator after chunk payload (blocks chunk framing desync)
        while len(buf) < 2 and not stop_event.is_set():
            _check_abort()
            more = _recv(2 - len(buf))
            if not more:
                raise OSError("unexpected EOF before chunk CRLF")
            buf.extend(more)
        if stop_event.is_set():
            raise OSError("gateway shutting down")
        if bytes(buf[:2]) != b"\r\n":
            raise ValueError("malformed chunk terminator (expected CRLF)")
        del buf[:2]
        out.sendall(b"\r\n")
        _add_sent(2)

    if not saw_final_chunk:
        raise OSError("incomplete chunked request body")
    out.flush()
    return bytes_forwarded


class NetworkGuardServer(socketserver.ThreadingTCPServer):
    """Lightweight authenticated HTTP/HTTPS allowlist proxy running on Master."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        addr: tuple[str, int],
        config: ClusterConfig,
        audit_log: GatewayAuditLog,
    ) -> None:
        self.cluster_config = config
        self.audit_log = audit_log
        self.stop_event = threading.Event()
        max_conn = max(4, config.gateway.max_connections)
        self.conn_sem = threading.BoundedSemaphore(max_conn)
        self.max_connections_per_node = max(4, max_conn // 2)
        # Before the login only the address is known: one device must not take every slot with idle connections.
        self._max_per_client = self.max_connections_per_node + 4
        self._per_client: dict[str, int] = {}
        self._thread_sem = threading.BoundedSemaphore(max(16, max_conn + 8))
        self.rate_limiter = AuthRateLimiter(max_failures=15, window_sec=60.0, block_sec=60.0)
        self._node_req_lock = threading.Lock()
        self._node_req_times: dict[str, collections.deque[float]] = {}
        self._active_conns_lock = threading.Lock()
        self._active_node_sockets: dict[str, set[socket.socket]] = {}
        self._active_ip_sockets: dict[str, set[socket.socket]] = {}
        self._active_node_conns: dict[str, int] = {}
        # Of every open connection, by its upstream socket: the phone's socket, (node, name, port, address)
        # and the rules it was last checked against.
        self._active_targets: dict[socket.socket, tuple[socket.socket, tuple[str, str, int, str], tuple[Any, ...]]] = {}
        self.names = NameCache()
        bind_host = normalize_host(str(addr[0])) or "0.0.0.0"
        if ":" in bind_host:
            self.address_family = socket.AF_INET6
        super().__init__((bind_host, addr[1]), _NetworkGuardHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        ip_key = self._canonical_ip_key(str(client_address[0]))
        with self._active_conns_lock:
            mine = self._per_client.get(ip_key, 0)
            full = mine >= self._max_per_client and not is_loopback_or_unspecified_host(ip_key)
            if not full and self._thread_sem.acquire(blocking=False):
                self._per_client[ip_key] = mine + 1
            else:
                full = True
        if full:
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release_client(client_address)
            raise

    def _release_client(self, client_address: Any) -> None:
        ip_key = self._canonical_ip_key(str(client_address[0]))
        with self._active_conns_lock:
            left = self._per_client.get(ip_key, 0) - 1
            if left > 0:
                self._per_client[ip_key] = left
            else:
                self._per_client.pop(ip_key, None)
        self._thread_sem.release()

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_client(client_address)

    @staticmethod
    def _canonical_ip_key(ip_str: str) -> str:
        norm = normalize_host(ip_str)
        if not norm:
            return ""
        try:
            addr = ipaddress.ip_address(norm)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            return str(addr)
        except ValueError:
            return norm

    def register_node_sockets(self, node_id: str, *socks: socket.socket, client_ip: str = "") -> None:
        ip_key = self._canonical_ip_key(client_ip) if client_ip else ""
        with self._active_conns_lock:
            bucket = self._active_node_sockets.setdefault(node_id, set())
            for s in socks:
                bucket.add(s)
            if ip_key and not is_loopback_or_unspecified_host(ip_key):
                ip_bucket = self._active_ip_sockets.setdefault(ip_key, set())
                for s in socks:
                    ip_bucket.add(s)

    def unregister_node_sockets(self, node_id: str, *socks: socket.socket, client_ip: str = "") -> None:
        ip_key = self._canonical_ip_key(client_ip) if client_ip else ""
        with self._active_conns_lock:
            bucket = self._active_node_sockets.get(node_id)
            if bucket:
                for s in socks:
                    bucket.discard(s)
                if not bucket:
                    self._active_node_sockets.pop(node_id, None)
            if ip_key:
                ip_bucket = self._active_ip_sockets.get(ip_key)
                if ip_bucket:
                    for s in socks:
                        ip_bucket.discard(s)
                    if not ip_bucket:
                        self._active_ip_sockets.pop(ip_key, None)

    def track_target(
        self, conn: socket.socket, upstream: socket.socket, target: tuple[str, str, int, str], rules: tuple[Any, ...]
    ) -> None:
        with self._active_conns_lock:
            self._active_targets[upstream] = (conn, target, rules)

    def untrack_target(self, upstream: socket.socket) -> None:
        with self._active_conns_lock:
            self._active_targets.pop(upstream, None)

    def _recheck_targets(self, gw: GatewayConfig) -> None:
        """Cut what the current rules no longer allow: a tunnel can stay open for days."""
        rules = _rules_of(gw)
        with self._active_conns_lock:
            stale = [(up, conn, t) for up, (conn, t, checked) in self._active_targets.items() if checked != rules]
        for upstream, conn, target in stale:
            node_id, host, port, ip = target
            allowed, reason = evaluate_policy(host, port, gw)
            if allowed and gw.block_private_ips and (_is_disallowed_ip(ip) or _is_own_network(ip)):
                allowed, reason = False, f"private/LAN IP {ip} blocked by SSRF guard"
            if allowed and first_matching_rule(ip, gw.blocked_domains) is not None:
                allowed, reason = False, f"resolved IP {ip} matched a blocked rule"
            with self._active_conns_lock:
                if upstream not in self._active_targets:
                    continue  # ended meanwhile
                self._active_targets[upstream] = (conn, target, rules)
                for sock in () if allowed else (conn, upstream):
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            if not allowed:
                self.audit_log.record(node_id=node_id, client_ip="", method="CLOSE", host=host, port=port,
                                      action="block", reason=f"open connection closed, rules changed: {reason}")

    def get_request(self) -> Any:
        try:
            return super().get_request()
        except OSError as exc:
            if exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM):
                self.stop_event.wait(0.1)  # the caller still waits, so the server would try again at once
            raise

    def service_actions(self) -> None:
        """Cut open tunnels of quarantined or removed workers, and those to a destination that is no longer
        allowed (called at least every `poll_interval`).

        The dashboard also calls `disconnect_node` at once; this covers changes made by the `pc` command.
        """
        with self._active_conns_lock:
            active = set(self._active_node_sockets)
        if not active:
            return
        cfg = self.cluster_config
        for node_id in active.difference(n.id for n in cfg.nodes).union(cfg.gateway.quarantined_nodes):
            self.disconnect_node(node_id)
        self._recheck_targets(cfg.gateway)

    def disconnect_node(self, node_id: str) -> int:
        """Immediately sever all active proxy/CONNECT tunnels belonging to `node_id` or its non-loopback IP."""
        target_ips: set[str] = set()
        for node in list(self.cluster_config.nodes):
            if node.id == node_id and node.role != "master":
                for host in node.all_hosts():
                    ip_k = self._canonical_ip_key(host)
                    if ip_k and not is_loopback_or_unspecified_host(ip_k):
                        target_ips.add(ip_k)
        with self._active_conns_lock:
            socks: set[socket.socket] = set(self._active_node_sockets.pop(node_id, set()))
            for ip_k in target_ips:
                socks.update(self._active_ip_sockets.pop(ip_k, set()))
        closed = 0
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
                closed += 1
            except OSError:
                pass
        return closed

    def check_node_rate_limit(self, node_id: str) -> tuple[bool, int]:
        """Enforce per-worker sliding-window requests/minute quota (`0` = unlimited)."""
        limit = int(self.cluster_config.gateway.max_requests_per_min_per_node)
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - 60.0
        with self._node_req_lock:
            dq = self._node_req_times.setdefault(node_id, collections.deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= limit:
                return False, len(dq)
            dq.append(now)
            return True, len(dq)

    def try_acquire_node_conn(self, node_id: str) -> bool:
        """Enforce a per-worker concurrent tunnel cap so one compromised phone cannot starve the cluster."""
        with self._active_conns_lock:
            cur = self._active_node_conns.get(node_id, 0)
            if cur >= self.max_connections_per_node:
                return False
            self._active_node_conns[node_id] = cur + 1
            return True

    def release_node_conn(self, node_id: str) -> None:
        with self._active_conns_lock:
            cur = self._active_node_conns.get(node_id, 0)
            if cur <= 1:
                self._active_node_conns.pop(node_id, None)
            else:
                self._active_node_conns[node_id] = cur - 1

    def is_quarantined_source_ip(self, client_ip: str) -> str | None:
        """If non-loopback `client_ip` matches a quarantined worker's IP, return that node's ID."""
        q_ids = set(self.cluster_config.gateway.quarantined_nodes)
        if not q_ids:  # checked while relaying, so the usual case must be cheap
            return None
        norm_c = normalize_host(client_ip)
        if not norm_c or is_loopback_or_unspecified_host(norm_c):
            return None
        try:
            c_addr = ipaddress.ip_address(norm_c)
            if isinstance(c_addr, ipaddress.IPv6Address) and c_addr.ipv4_mapped is not None:
                c_addr = c_addr.ipv4_mapped
        except ValueError:
            return None
        for node in list(self.cluster_config.nodes):
            if node.id not in q_ids or node.role == "master":
                continue
            for nh in node.all_hosts():  # a phone with cable and Wi-Fi has two addresses
                if is_loopback_or_unspecified_host(nh):
                    continue
                try:
                    n_addr = ipaddress.ip_address(nh)
                    if isinstance(n_addr, ipaddress.IPv6Address) and n_addr.ipv4_mapped is not None:
                        n_addr = n_addr.ipv4_mapped
                    if n_addr == c_addr:
                        return node.id
                except ValueError:
                    continue
        return None

    def authenticate_worker(self, headers: dict[str, str], client_ip: str) -> tuple[str | None, str]:
        creds = _parse_basic_proxy_auth(headers)
        is_lb = is_loopback_or_unspecified_host(client_ip)
        nodes_snapshot = list(self.cluster_config.nodes)
        node: NodeConfig | None = None
        password = ""
        if creds is not None:
            raw_user, password = creds
            canon_user = urllib.parse.unquote(raw_user) if "%" in raw_user else raw_user
            node = next((n for n in nodes_snapshot if n.id == raw_user or n.id == canon_user), None)
        # On loopback (ADB USB-hub reverse tunnels), bucket per canonical known node.id so one phone
        # cannot lock out siblings, while routing unknown/URL-encoded probes into one shared bucket.
        if is_lb:
            rl_key = f"{client_ip}#{node.id}" if node is not None else f"{client_ip}#__unknown__"
        else:
            rl_key = client_ip
        blocked, retry = self.rate_limiter.is_blocked(rl_key)
        if blocked:
            return None, f"rate limited ({retry}s)"
        if creds is None:
            self.rate_limiter.record_failure(rl_key)
            return None, "missing Proxy-Authorization"
        if node is None:
            self.rate_limiter.record_failure(rl_key)
            return None, "invalid proxy credentials"
        expected = derive_proxy_password(self.cluster_config.token_for_node(node), node.id)
        if not hmac.compare_digest(password, expected):
            self.rate_limiter.record_failure(rl_key)
            return None, "invalid proxy credentials"
        self.rate_limiter.record_success(rl_key)
        return node.id, "ok"

    def shutdown(self) -> None:
        self.stop_event.set()
        with self._active_conns_lock:
            all_socks = [s for bucket in self._active_node_sockets.values() for s in bucket]
            self._active_node_sockets.clear()
            self._active_ip_sockets.clear()
        for s in all_socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        super().shutdown()


class _NetworkGuardHandler(socketserver.BaseRequestHandler):
    server: NetworkGuardServer

    def handle(self) -> None:
        conn: socket.socket = self.request
        client_ip = normalize_host(str(self.client_address[0]))
        if not self.server.conn_sem.acquire(blocking=False):
            _send_proxy_error(conn, 503, "Service Unavailable", "gateway connection limit reached")
            return
        try:
            self._handle_once(conn, client_ip)
        except OSError:
            pass
        finally:
            self.server.conn_sem.release()

    def _handle_once(self, conn: socket.socket, client_ip: str) -> None:
        raw = _read_http_head(conn, timeout_sec=10.0)
        if not raw:
            return
        sep_idx = raw.find(b"\r\n\r\n")
        head_bytes = raw[:sep_idx]
        leftover = raw[sep_idx + 4 :]

        lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        req_parts = lines[0].split(" ")
        if len(req_parts) != 3 or not all(req_parts):
            _send_proxy_error(conn, 400, "Bad Request", "malformed HTTP proxy request")
            return
        method, target, version = req_parts
        if any(c in "\r\n\t\x00" for c in (method + target + version)) or version not in {"HTTP/1.0", "HTTP/1.1"}:
            _send_proxy_error(conn, 400, "Bad Request", "unsupported or malformed HTTP version")
            return
        method_u = method.upper()
        if not _HTTP_TOKEN_RE.fullmatch(method_u):
            _send_proxy_error(conn, 400, "Bad Request", "invalid HTTP method")
            return
        header_pairs: list[tuple[str, str]] = []
        headers_lower: dict[str, str] = {}
        for hline in lines[1:]:
            if not hline:
                continue
            if "\r" in hline or "\n" in hline or ":" not in hline:
                _send_proxy_error(conn, 400, "Bad Request", "malformed HTTP header line")
                return
            raw_k, raw_v = hline.split(":", 1)
            # RFC 9112 §5.1: reject whitespace before colon or non-token header names (smuggling defense)
            if not raw_k or not _HTTP_TOKEN_RE.fullmatch(raw_k):
                _send_proxy_error(conn, 400, "Bad Request", "invalid HTTP header name")
                return
            v_clean = raw_v.strip()
            if BAD_HEADER_CHAR_RE.search(v_clean):
                _send_proxy_error(conn, 400, "Bad Request", "invalid control character in HTTP header value")
                return
            header_pairs.append((raw_k, v_clean))
            headers_lower[raw_k.lower()] = v_clean

        # 0. Block connections originating directly from a quarantined worker's IP even if it borrows another worker's creds
        q_src = self.server.is_quarantined_source_ip(client_ip)
        if q_src is not None:
            self.server.audit_log.record(
                node_id=q_src,
                client_ip=client_ip,
                method=method_u,
                host=target[:120],
                port=0,
                action="quarantined",
                reason="source IP belongs to a quarantined worker node",
            )
            _send_proxy_error(conn, 403, "Forbidden", f"node '{q_src}' is quarantined by Master")
            return

        # 1. Authenticate worker phone (blocks unauthorized LAN strangers!)
        node_id, auth_reason = self.server.authenticate_worker(headers_lower, client_ip)
        if node_id is None:
            self.server.audit_log.record(
                node_id="unknown",
                client_ip=client_ip,
                method=method_u,
                host=target[:120],
                port=0,
                action="auth_denied",
                reason=auth_reason,
            )
            _send_proxy_error(
                conn,
                407,
                "Proxy Authentication Required",
                auth_reason,
                extra_headers='Proxy-Authenticate: Basic realm="PhoneCluster-Network-Guard"\r\n',
            )
            return

        gw = self.server.cluster_config.gateway

        # 1b. Per-worker Quarantine check (instant 1-click isolation from Master UI!)
        if node_id in gw.quarantined_nodes:
            self.server.audit_log.record(
                node_id=node_id,
                client_ip=client_ip,
                method=method_u,
                host=target[:120],
                port=0,
                action="quarantined",
                reason="node quarantined by Master",
            )
            _send_proxy_error(conn, 403, "Forbidden", f"node '{node_id}' is quarantined by Master")
            return

        # 1c. Per-worker Request Rate Quota (prevents runaway/compromised phone flooding Master)
        under_quota, rpm_cur = self.server.check_node_rate_limit(node_id)
        if not under_quota:
            self.server.audit_log.record(
                node_id=node_id,
                client_ip=client_ip,
                method=method_u,
                host=target[:120],
                port=0,
                action="rate_limited",
                reason=f"rate quota exceeded ({rpm_cur}/{gw.max_requests_per_min_per_node} req/min)",
            )
            _send_proxy_error(
                conn,
                429,
                "Too Many Requests",
                f"per-worker quota exceeded ({gw.max_requests_per_min_per_node} req/min)",
            )
            return

        # 2. Extract destination host & port
        if method_u == "CONNECT":
            if not _is_safe_ascii_host(target):
                _send_proxy_error(conn, 400, "Bad Request", "invalid CONNECT target")
                return
            if target.startswith("["):
                close_idx = target.find("]")
                if close_idx == -1:
                    _send_proxy_error(conn, 400, "Bad Request", "malformed bracketed IPv6 CONNECT target")
                    return
                dest_host = target[1:close_idx]
                rest = target[close_idx + 1 :]
                if not rest:
                    dest_port = 443
                elif rest.startswith(":") and _ASCII_PORT_RE.fullmatch(rest[1:]):
                    dest_port = int(rest[1:])
                else:
                    _send_proxy_error(conn, 400, "Bad Request", "invalid CONNECT port")
                    return
            elif target.count(":") > 1:
                _send_proxy_error(conn, 400, "Bad Request", "IPv6 CONNECT target must be bracketed")
                return
            elif ":" in target:
                h_part, p_str = target.rsplit(":", 1)
                if not _ASCII_PORT_RE.fullmatch(p_str):
                    _send_proxy_error(conn, 400, "Bad Request", "invalid CONNECT port")
                    return
                dest_host = h_part
                dest_port = int(p_str)
            else:
                dest_host = target
                dest_port = 443
            if not dest_host or "[" in dest_host or "]" in dest_host or not (1 <= dest_port <= 65535):
                _send_proxy_error(conn, 400, "Bad Request", "invalid CONNECT host or port")
                return
            forward_path = ""
        else:
            if "\\" in target:
                _send_proxy_error(conn, 400, "Bad Request", "invalid backslash in proxy URL")
                return
            try:
                parsed = urllib.parse.urlsplit(target)
                dest_port = 80 if parsed.port is None else parsed.port
            except ValueError:
                _send_proxy_error(conn, 400, "Bad Request", "malformed proxy target URL")
                return
            if parsed.scheme.lower() not in {"http"} or not parsed.hostname:
                _send_proxy_error(conn, 400, "Bad Request", "only HTTP URLs or HTTPS CONNECT supported")
                return
            if parsed.username is not None or parsed.password is not None:
                _send_proxy_error(conn, 400, "Bad Request", "userinfo in proxy target URL is not allowed")
                return
            dest_host = parsed.hostname
            if not _is_safe_ascii_host(dest_host):
                _send_proxy_error(conn, 400, "Bad Request", "invalid non-ASCII characters in target host")
                return
            if not (1 <= dest_port <= 65535):
                _send_proxy_error(conn, 400, "Bad Request", "invalid URL port")
                return
            forward_path = parsed.path or "/"
            if parsed.query:
                forward_path = f"{forward_path}?{parsed.query}"
            if not forward_path.startswith("/") or _CTRL_CHAR_RE.search(forward_path):
                _send_proxy_error(conn, 400, "Bad Request", "invalid request path")
                return

        # 2b. Validate Host consistency (host + explicit port) & HTTP request framing BEFORE touching DNS/upstream
        host_values = [v for k, v in header_pairs if k.lower() == "host"]
        if len(host_values) > 1:
            _send_proxy_error(conn, 400, "Bad Request", "duplicate Host headers rejected")
            return
        if host_values:
            parsed_hdr = _parse_host_header(host_values[0])
            norm_dest = normalize_host(dest_host).lower().rstrip(".")
            if (
                parsed_hdr is None
                or parsed_hdr[0] != norm_dest
                or (parsed_hdr[1] is not None and parsed_hdr[1] != dest_port)
            ):
                bad_hdr = parsed_hdr[0] if parsed_hdr is not None else "?"
                self.server.audit_log.record(
                    node_id=node_id,
                    client_ip=client_ip,
                    method=method_u,
                    host=dest_host,
                    port=dest_port,
                    action="block",
                    reason=f"Host header mismatch ({bad_hdr} != {norm_dest}:{dest_port})",
                )
                _send_proxy_error(conn, 400, "Bad Request", "Host header does not match target URL/port")
                return

        is_chunked = False
        content_len = 0
        if method_u != "CONNECT":
            cl_values = [v.strip() for k, v in header_pairs if k.lower() == "content-length"]
            te_values = [v.strip() for k, v in header_pairs if k.lower() == "transfer-encoding"]
            if te_values and cl_values:
                _send_proxy_error(conn, 400, "Bad Request", "conflicting Transfer-Encoding and Content-Length")
                return
            if len(te_values) > 1:
                _send_proxy_error(conn, 400, "Bad Request", "multiple Transfer-Encoding headers not supported")
                return
            if te_values:
                if version == "HTTP/1.0":
                    _send_proxy_error(conn, 400, "Bad Request", "Transfer-Encoding is not allowed in HTTP/1.0")
                    return
                if te_values[0].lower() != "chunked":
                    _send_proxy_error(conn, 501, "Not Implemented", "only Transfer-Encoding: chunked is supported")
                    return
                is_chunked = True
            if cl_values:
                if len(cl_values) > 1:
                    _send_proxy_error(conn, 400, "Bad Request", "duplicate Content-Length headers rejected")
                    return
                if not _ASCII_UINT_RE.fullmatch(cl_values[0]):
                    _send_proxy_error(conn, 400, "Bad Request", "invalid Content-Length header")
                    return
                content_len = int(cl_values[0])
            if content_len > MAX_HTTP_BODY_BYTES:
                _send_proxy_error(conn, 413, "Payload Too Large", "request body exceeds limit")
                return

        # 3. Evaluate allowlist / blocklist / mode / port policy
        rules = _rules_of(gw)
        allowed, policy_reason = evaluate_policy(dest_host, dest_port, gw)
        if not allowed:
            self.server.audit_log.record(
                node_id=node_id,
                client_ip=client_ip,
                method=method_u,
                host=dest_host,
                port=dest_port,
                action="block",
                reason=policy_reason,
            )
            _send_proxy_error(conn, 403, "Forbidden", policy_reason)
            return

        # 4. Resolve DNS & enforce SSRF private/loopback IP guard
        resolved, dns_reason = resolve_and_validate_target(
            dest_host, dest_port, block_private_ips=gw.block_private_ips, lookup=self.server.names.lookup
        )
        if resolved is None:
            self.server.audit_log.record(
                node_id=node_id,
                client_ip=client_ip,
                method=method_u,
                host=dest_host,
                port=dest_port,
                action="block",
                reason=dns_reason,
            )
            code = 403 if "SSRF" in dns_reason else 502
            _send_proxy_error(conn, code, "Forbidden" if code == 403 else "Bad Gateway", dns_reason)
            return

        candidates = resolved
        # 4b. Also enforce `blocked_domains` against resolved IPs (defeats octal/hex/decimal/mapped/NAT64 IP & DNS indirection)
        if gw.blocked_domains:
            for _fam, sa in candidates:
                resolved_ip = normalize_host(str(sa[0]))
                ip_cands = [resolved_ip]
                try:
                    r_addr = ipaddress.ip_address(resolved_ip)
                    if isinstance(r_addr, ipaddress.IPv6Address):
                        if r_addr.ipv4_mapped is not None:
                            ip_cands.append(str(r_addr.ipv4_mapped))
                        if r_addr in _NAT64_WELL_KNOWN_NET or r_addr in _NAT64_LOCAL_NET or r_addr in _SIIT_TRANSLATED_NET:
                            ip_cands.append(str(ipaddress.IPv4Address(int(r_addr) & 0xFFFFFFFF)))
                except ValueError:
                    pass
                for cand_ip in ip_cands:
                    pat = first_matching_rule(cand_ip, gw.blocked_domains)
                    if pat is not None:
                        blk_reason = f"resolved IP {cand_ip} matched blocked rule '{pat}'"
                        self.server.audit_log.record(
                            node_id=node_id,
                            client_ip=client_ip,
                            method=method_u,
                            host=dest_host,
                            port=dest_port,
                            action="block",
                            reason=blk_reason,
                        )
                        _send_proxy_error(conn, 403, "Forbidden", blk_reason)
                        return

        if not self.server.try_acquire_node_conn(node_id):
            self.server.audit_log.record(
                node_id=node_id,
                client_ip=client_ip,
                method=method_u,
                host=dest_host,
                port=dest_port,
                action="rate_limited",
                reason=f"per-worker concurrent tunnel limit reached ({self.server.max_connections_per_node})",
            )
            _send_proxy_error(
                conn,
                429,
                "Too Many Requests",
                f"per-worker concurrent connection limit reached ({self.server.max_connections_per_node})",
            )
            return

        def _is_quarantined_now() -> bool:
            return (
                node_id in self.server.cluster_config.gateway.quarantined_nodes
                or self.server.is_quarantined_source_ip(client_ip) is not None
            )

        upstream: socket.socket | None = None
        bytes_in = 0
        bytes_out = 0
        response_started = False
        try:
            last_conn_err: OSError | None = None
            connect_budget = min(15.0, max(2.0, float(gw.idle_timeout_sec)))
            connect_deadline = time.monotonic() + connect_budget
            for family, sockaddr in candidates:
                if self.server.stop_event.is_set():
                    raise OSError("gateway shutting down")
                if _is_quarantined_now():
                    raise OSError("node quarantined during connect")
                rem_conn = connect_deadline - time.monotonic()
                if rem_conn <= 0:
                    last_conn_err = TimeoutError("upstream connect budget exceeded")
                    break
                sock_try: socket.socket | None = None
                try:
                    sock_try = socket.socket(family, socket.SOCK_STREAM)
                    sock_try.settimeout(min(5.0, max(0.25, rem_conn)))
                    sock_try.connect(sockaddr)
                    upstream = sock_try
                    break
                except OSError as exc:
                    last_conn_err = exc
                    if sock_try is not None:
                        try:
                            sock_try.close()
                        except OSError:
                            pass
            if upstream is None:
                self.server.names.forget(dest_host, dest_port)  # the service may have moved
                raise last_conn_err or OSError("unable to connect to upstream")

            target_ip = normalize_host(str(sockaddr[0]))
            self.server.track_target(conn, upstream, (node_id, dest_host, dest_port, target_ip), rules)
            self.server.register_node_sockets(node_id, conn, upstream, client_ip=client_ip)
            if _is_quarantined_now():
                self.server.audit_log.record(
                    node_id=node_id,
                    client_ip=client_ip,
                    method=method_u,
                    host=dest_host,
                    port=dest_port,
                    action="quarantined",
                    reason="node quarantined by Master",
                )
                _send_proxy_error(conn, 403, "Forbidden", f"node '{node_id}' is quarantined by Master")
                return
            conn.settimeout(gw.idle_timeout_sec)
            upstream.settimeout(gw.idle_timeout_sec)
            _no_delay(conn)
            _no_delay(upstream)
            if method_u == "CONNECT":
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                response_started = True
                if leftover:
                    upstream.sendall(leftover)
                    bytes_out += len(leftover)
                r_in, r_out = _relay_bidirectional(
                    conn,
                    upstream,
                    idle_timeout=gw.idle_timeout_sec,
                    stop_event=self.server.stop_event,
                    abort_check=_is_quarantined_now,
                )
                bytes_in += r_in
                bytes_out += r_out
            else:
                # Strip Proxy-* / hop-by-hop headers so worker credentials NEVER leak upstream,
                # while NEVER letting malicious `Connection: Content-Length/Host/Transfer-Encoding` strip framing!
                conn_tokens = {
                    tok.strip().lower()
                    for k, v in header_pairs
                    if k.lower() == "connection"
                    for tok in v.split(",")
                    if tok.strip()
                }
                hop_headers = (
                    {
                        "connection",
                        "keep-alive",
                        "te",
                        "trailers",
                        "upgrade",
                        "expect",
                    }
                    | conn_tokens
                ) - _PROTECTED_END_TO_END_HEADERS
                out_headers = [
                    f"{k}: {v}"
                    for k, v in header_pairs
                    if not k.lower().startswith("proxy-") and k.lower() not in hop_headers
                ]
                if "host" not in headers_lower:
                    host_hdr = (
                        format_host_for_url(dest_host)
                        if dest_port == 80
                        else format_host_port(dest_host, dest_port)
                    )
                    out_headers.append(f"Host: {host_hdr}")
                out_headers.append("Connection: close")
                req_head = (
                    f"{method_u} {forward_path} {version}\r\n"
                    + "\r\n".join(out_headers)
                    + "\r\n\r\n"
                ).encode("iso-8859-1", errors="replace")

                upstream.sendall(req_head)
                bytes_out += len(req_head)

                if version == "HTTP/1.1" and "100-continue" in headers_lower.get("expect", "").lower():
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

                if is_chunked:
                    chunk_sent = [0]
                    try:
                        _relay_chunked_request_body(
                            conn,
                            upstream,
                            leftover,
                            idle_timeout=gw.idle_timeout_sec,
                            stop_event=self.server.stop_event,
                            abort_check=_is_quarantined_now,
                            sent_counter=chunk_sent,
                        )
                        bytes_out += chunk_sent[0]
                    except ValueError as exc:
                        bytes_out += chunk_sent[0]
                        self.server.audit_log.record(
                            node_id=node_id,
                            client_ip=client_ip,
                            method=method_u,
                            host=dest_host,
                            port=dest_port,
                            action="block",
                            reason=f"chunked request error: {exc}",
                            bytes_in=bytes_in,
                            bytes_out=bytes_out,
                        )
                        code = 413 if "limit" in str(exc) else 400
                        _send_proxy_error(conn, code, "Bad Request" if code == 400 else "Payload Too Large", str(exc))
                        return
                elif content_len > 0:
                    initial_body = leftover[:content_len]
                    if initial_body:
                        upstream.sendall(initial_body)
                        bytes_out += len(initial_body)
                    remaining = max(0, content_len - len(initial_body))
                    conn.settimeout(gw.idle_timeout_sec)
                    while remaining > 0 and not self.server.stop_event.is_set():
                        if _is_quarantined_now():
                            raise OSError("node quarantined during upload")
                        chunk = conn.recv(min(RELAY_CHUNK_BYTES, remaining))
                        if not chunk:
                            raise OSError("truncated request body")
                        upstream.sendall(chunk)
                        bytes_out += len(chunk)
                        remaining -= len(chunk)

                # Relay upstream HTTP response cleanly (sanitizes hop-by-hop headers, forces Connection: close, respects HEAD/204/304/CL/chunked)
                r_in, response_started = _relay_http_response(
                    conn,
                    upstream,
                    method_u=method_u,
                    req_version=version,
                    idle_timeout=gw.idle_timeout_sec,
                    stop_event=self.server.stop_event,
                    abort_check=_is_quarantined_now,
                )
                bytes_in += r_in

            self.server.audit_log.record(
                node_id=node_id,
                client_ip=client_ip,
                method=method_u,
                host=dest_host,
                port=dest_port,
                action="allow",
                reason=policy_reason,
                bytes_in=bytes_in,
                bytes_out=bytes_out,
            )
        except OSError as exc:
            self.server.audit_log.record(
                node_id=node_id,
                client_ip=client_ip,
                method=method_u,
                host=dest_host,
                port=dest_port,
                action="allow" if response_started else "block",
                reason=f"relay closed: {exc}" if response_started else f"upstream connect/relay error: {exc}",
                bytes_in=bytes_in,
                bytes_out=bytes_out,
            )
            if not response_started:
                _send_proxy_error(conn, 502, "Bad Gateway", str(exc))
        finally:
            self.server.release_node_conn(node_id)
            if upstream is not None:
                self.server.unregister_node_sockets(node_id, conn, upstream, client_ip=client_ip)
                self.server.untrack_target(upstream)
                try:
                    upstream.close()
                except OSError:
                    pass


class GatewayManager:
    """Lifecycle controller allowing Network Guard to be toggled ON/OFF live at runtime."""

    def __init__(self, config: ClusterConfig) -> None:
        self.config = config
        self.audit_log = GatewayAuditLog()
        self._lock = threading.Lock()
        self._lifecycle_lock = threading.RLock()
        self._server: NetworkGuardServer | None = None
        self._thread: threading.Thread | None = None
        self._bound_host: str = ""
        self._bound_max_conn: int = 0
        self._last_error: str = ""

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._server is not None

    @property
    def bound_port(self) -> int:
        with self._lock:
            if self._server is not None:
                return int(self._server.server_address[1])
            return int(self.config.gateway.port)

    def start(self) -> tuple[bool, str]:
        with self._lifecycle_lock:
            with self._lock:
                if self._server is not None:
                    return True, f"already running on port {self._server.server_address[1]}"
            gw = self.config.gateway
            try:
                srv = NetworkGuardServer((gw.bind_host, gw.port), self.config, self.audit_log)
            except OSError as exc:
                with self._lock:
                    self._last_error = str(exc)
                return False, f"could not bind {gw.bind_host}:{gw.port}: {exc}"
            th = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="network-guard-gateway",
                daemon=True,
            )
            th.start()
            with self._lock:
                self._server = srv
                self._thread = th
                self._bound_host = gw.bind_host
                self._bound_max_conn = gw.max_connections
                self._last_error = ""
            actual_port = srv.server_address[1]
            LOG.info(
                "Master Network Guard listening on %s:%d (mode=%s, allowlist=%d domains)",
                gw.bind_host,
                actual_port,
                gw.mode,
                len(gw.allowed_domains),
            )
            return True, f"started on {gw.bind_host}:{actual_port}"

    def disconnect_node(self, node_id: str) -> int:
        """Sever any active proxy/CONNECT tunnels for a newly quarantined or removed worker."""
        with self._lock:
            srv = self._server
        if srv is not None:
            return srv.disconnect_node(node_id)
        return 0

    def stop(self) -> None:
        with self._lifecycle_lock:
            with self._lock:
                srv = self._server
                self._server = None
                self._thread = None
            if srv is not None:
                try:
                    srv.shutdown()
                finally:
                    srv.server_close()
                LOG.info("Master Network Guard stopped.")

    def sync_with_config(self) -> tuple[bool, str]:
        """Start, stop, or rebind the Network Guard to match `self.config.gateway`."""
        with self._lifecycle_lock:
            gw = self.config.gateway
            if not gw.enabled:
                self.stop()
                return True, "disabled"
            with self._lock:
                if self._server is not None:
                    # A reloaded config is a new object: the running proxy must follow its rules too.
                    self._server.cluster_config = self.config
                needs_rebind = (
                    self._server is not None
                    and (
                        (self._server.server_address[1] != gw.port and gw.port != 0)
                        or self._bound_host != gw.bind_host
                        or self._bound_max_conn != gw.max_connections
                    )
                )
            if needs_rebind:
                self.stop()
            if not self.is_running:
                return self.start()
            return True, f"running on port {self.bound_port}"

    def status(self, include_events: int = 60) -> dict[str, Any]:
        gw = self.config.gateway
        audit = self.audit_log.snapshot(limit=include_events)
        with self._lock:
            last_err = self._last_error
        return {
            "enabled": gw.enabled,
            "running": self.is_running,
            "bind_host": gw.bind_host,
            "port": self.bound_port,
            "mode": gw.mode,
            "allowed_domains": list(gw.allowed_domains),
            "blocked_domains": list(gw.blocked_domains),
            "allowed_ports": list(gw.allowed_ports),
            "block_private_ips": gw.block_private_ips,
            "inject_proxy_env": gw.inject_proxy_env,
            "quarantined_nodes": list(gw.quarantined_nodes),
            "max_requests_per_min_per_node": gw.max_requests_per_min_per_node,
            "last_error": last_err,
            "presets": GATEWAY_PRESETS,
            "stats": {
                "total_allowed": audit["total_allowed"],
                "total_blocked": audit["total_blocked"],
                "auth_failures": audit["auth_failures"],
                "bytes_total": audit["bytes_total"],
                "per_node": audit["per_node"],
            },
            "events": audit["events"],
        }
