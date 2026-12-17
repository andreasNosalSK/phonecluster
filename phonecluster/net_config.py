"""Read-Only Router & VPN Isolation Config Generator (`pc net-config mikrotik | wireguard`).

Generates copy-pasteable MikroTik RouterOS `/ip firewall filter` rules and WireGuard
`wg0.conf` server + client templates directly from live `config/cluster.json` and
configured Ingress routes (`ingress_routes`). Zero pip dependencies.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .config import ClusterConfig, is_loopback_or_unspecified_host, normalize_host

_SAFE_ENDPOINT_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,253}(?::[0-9]{1,5})?$")


def _active_ingress_ports(config: ClusterConfig) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rt in config.ingress_routes or []:
        if not rt.enabled:
            continue
        out.append(
            {
                "proto": rt.proto,
                "port": int(rt.listen_port),
                "app_name": rt.app_name or f"{rt.target_node}:{rt.target_port}",
                "target_node": rt.target_node,
                "target_port": int(rt.target_port),
            }
        )
    out.sort(key=lambda r: (r["port"], r["proto"]))
    return out


def _detect_master_ip(config: ClusterConfig, override: str = "") -> str:
    if override.strip():
        addr = ipaddress.ip_address(normalize_host(override.strip()))
        return str(addr)
    for n in config.nodes:
        if n.role == "master":
            for cand in (n.wifi_host, n.host):
                norm = normalize_host(cand)
                if norm and not is_loopback_or_unspecified_host(norm):
                    try:
                        return str(ipaddress.ip_address(norm))
                    except ValueError:
                        pass
    return "10.50.0.10"


def generate_mikrotik_config(
    config: ClusterConfig,
    *,
    vlan_subnet: str = "10.50.0.0/24",
    master_ip: str = "",
    allow_ingress: bool = True,
    vlan_interface: str = "vlan50-cluster",
    wan_interface_list: str = "WAN",
    main_lan_subnet: str = "192.168.88.0/24",
) -> dict[str, Any]:
    """Generate MikroTik RouterOS `/ip firewall filter` rules isolating the Cluster VLAN."""
    net = ipaddress.IPv4Network(vlan_subnet.strip(), strict=False)
    lan_net = ipaddress.IPv4Network(main_lan_subnet.strip(), strict=False)
    m_ip = _detect_master_ip(config, master_ip)
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", vlan_interface):
        raise ValueError(f"Invalid vlan_interface: {vlan_interface!r}")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", wan_interface_list):
        raise ValueError(f"Invalid wan_interface_list: {wan_interface_list!r}")

    ingress = _active_ingress_ports(config) if allow_ingress else []
    tcp_ports = sorted({r["port"] for r in ingress if r["proto"] == "tcp"})
    udp_ports = sorted({r["port"] for r in ingress if r["proto"] == "udp"})
    dash_port = int(config.dashboard_port or 8080)
    gw_port = int(config.gateway.port or 8888) if config.gateway.enabled else 0

    lines: list[str] = [
        f"# PhoneCluster MikroTik RouterOS Isolation Rules ({config.cluster_name})",
        f"# Cluster VLAN: {net} ({vlan_interface}) | Master IP: {m_ip} | Main LAN: {lan_net}",
        "# Paste into RouterOS terminal (review interface names before applying).",
        "",
        "/ip firewall filter",
        "",
        "# 1. INPUT chain: Protect RouterOS admin (WinBox/SSH/WebFig) from Cluster VLAN phones",
        f'add chain=input action=accept connection-state=established,related comment="PhoneCluster: allow established input"',
        f'add chain=input action=accept src-address={net} protocol=udp dst-port=67,68,53,123 comment="PhoneCluster: allow DHCP/DNS/NTP to router"',
        f'add chain=input action=drop src-address={net} comment="PhoneCluster: block Cluster VLAN access to RouterOS admin"',
        "",
        "# 2. FORWARD chain: Allow established/related + Master <-> Cluster VLAN traffic",
        f'add chain=forward action=accept connection-state=established,related comment="PhoneCluster: allow established forward"',
        f'add chain=forward action=accept src-address={m_ip} dst-address={net} comment="PhoneCluster: Master -> Cluster workers"',
        f'add chain=forward action=accept src-address={net} dst-address={m_ip} protocol=tcp dst-port={gw_port or 8888} comment="PhoneCluster: Workers -> Master Network Guard proxy"'
        if gw_port
        else f'# (Optional) Enable Tab 5 Network Guard proxy to open Worker -> Master proxy port',
    ]

    if allow_ingress:
        lines.append("")
        lines.append("# 3. Allow Main LAN -> Master Dashboard & Active Ingress App Ports")
        lines.append(
            f'add chain=forward action=accept src-address={lan_net} dst-address={m_ip} protocol=tcp dst-port={dash_port} '
            f'comment="PhoneCluster: Main LAN -> Master Dashboard ({dash_port})"'
        )
        if tcp_ports:
            p_csv = ",".join(str(p) for p in tcp_ports)
            lines.append(
                f'add chain=forward action=accept src-address={lan_net} dst-address={m_ip} protocol=tcp dst-port={p_csv} '
                f'comment="PhoneCluster: Main LAN -> Active TCP Ingress apps"'
            )
        if udp_ports:
            p_csv = ",".join(str(p) for p in udp_ports)
            lines.append(
                f'add chain=forward action=accept src-address={lan_net} dst-address={m_ip} protocol=udp dst-port={p_csv} '
                f'comment="PhoneCluster: Main LAN -> Active UDP Ingress apps"'
            )

    lines.extend(
        [
            "",
            "# 4. Strictly isolate Cluster VLAN from WAN and from Main LAN (air-gapped workers)",
            f'add chain=forward action=drop src-address={net} out-interface-list={wan_interface_list} comment="PhoneCluster: block Cluster VLAN -> WAN"',
            f'add chain=forward action=drop src-address={net} dst-address={lan_net} comment="PhoneCluster: block Cluster VLAN -> Main LAN"',
            "",
            "# 5. IPv6 isolation (block Cluster VLAN IPv6 forwarding to WAN / Main LAN unless explicitly configured)",
            "/ipv6 firewall filter",
            f'add chain=forward action=drop in-interface={vlan_interface} out-interface-list={wan_interface_list} comment="PhoneCluster: block Cluster VLAN IPv6 -> WAN"',
            f'add chain=forward action=drop in-interface={vlan_interface} comment="PhoneCluster: block Cluster VLAN lateral IPv6 forwarding"',
            "",
            "# ---------------------------------------------------------------------------",
            "# MANDATORY OPERATIONAL REMINDERS (DO NOT SKIP):",
            "# 1. Prevent Android Wi-Fi from disconnecting on a no-WAN VLAN:",
            "#      adb shell settings put global captive_portal_mode 0",
            "# 2. If Tab 5 Worker Source-IP Allowlist (`enforce_worker_source_ip`) is ON,",
            "#    allowlist BOTH the Master's USB gateway IP (e.g. 10.77.x.1) AND LAN IP",
            f"#    ({m_ip}) in Tab 5 -> Hardening -> allowed_master_ips!",
            "# ---------------------------------------------------------------------------",
            "",
        ]
    )

    reminders = [
        "adb shell settings put global captive_portal_mode 0",
        f"Allowlist BOTH Master USB gateway IP and Master LAN IP ({m_ip}) in Tab 5 allowed_master_ips",
    ]
    return {
        "kind": "mikrotik",
        "vlan_subnet": str(net),
        "master_ip": m_ip,
        "ingress_ports": ingress,
        "reminders": reminders,
        "config_text": "\n".join(lines),
    }


def wireguard_firewall(config: ClusterConfig, *, table: str = "phonecluster_wg") -> dict[str, Any]:
    """wg-quick PostUp/PostDown lines that let VPN clients reach only the dashboard and active ingress ports."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", table):
        raise ValueError(f"Invalid nft table name: {table!r}")
    dash_port = int(config.dashboard_port or 8080)
    ingress = _active_ingress_ports(config)
    tcp_allowed = sorted({dash_port, *(r["port"] for r in ingress if r["proto"] == "tcp")})
    udp_allowed = sorted({r["port"] for r in ingress if r["proto"] == "udp"})
    nft_rules = [f"tcp dport {{ {', '.join(str(p) for p in tcp_allowed)} }} accept"]
    if udp_allowed:
        nft_rules.append(f"udp dport {{ {', '.join(str(p) for p in udp_allowed)} }} accept")
    post_up = (
        f'PostUp = nft add table inet {table}; nft flush table inet {table}; '
        f'nft "add chain inet {table} input {{ type filter hook input priority 0; policy accept; }}"; '
        f'nft "add rule inet {table} input iifname != \\"%i\\" return"; '
        f'nft "add rule inet {table} input ct state established,related accept"; '
        + "; ".join(f'nft "add rule inet {table} input {r}"' for r in nft_rules)
        + f'; nft "add rule inet {table} input drop"; '
        f'nft "add chain inet {table} forward {{ type filter hook forward priority 0; policy accept; }}"; '
        f'nft "add rule inet {table} forward iifname \\"%i\\" drop"'
    )
    return {
        "dashboard_port": dash_port,
        "ingress": ingress,
        "tcp": tcp_allowed,
        "udp": udp_allowed,
        "post_up": post_up,
        "post_down": f"PostDown = nft delete table inet {table} 2>/dev/null || true",
    }


def generate_wireguard_config(
    config: ClusterConfig,
    *,
    endpoint: str = "vpn.example.com:51820",
    subnet: str = "10.66.0.0/24",
    listen_port: int = 51820,
) -> dict[str, Any]:
    """Generate WireGuard `wg0.conf` server + client templates exposing only Master Dashboard & active Ingress ports."""
    net = ipaddress.IPv4Network(subnet.strip(), strict=False)
    hosts = list(net.hosts())
    if len(hosts) < 3:
        raise ValueError(f"WireGuard subnet '{subnet}' must have at least 3 usable host addresses")
    server_wg_ip = str(hosts[0])
    client_wg_ip = str(hosts[1])
    ep = str(endpoint or "vpn.example.com:51820").strip()
    if not _SAFE_ENDPOINT_RE.fullmatch(ep):
        raise ValueError(f"Invalid WireGuard endpoint: {endpoint!r}")
    lp = int(listen_port)
    if not (1 <= lp <= 65535):
        raise ValueError(f"Invalid WireGuard listen_port: {listen_port!r}")

    rules = wireguard_firewall(config)
    dash_port, ingress = rules["dashboard_port"], rules["ingress"]
    tcp_allowed, udp_allowed = rules["tcp"], rules["udp"]

    server_conf = "\n".join(
        [
            f"# /etc/wireguard/wg0.conf — PhoneCluster Master Server ({config.cluster_name})",
            "# Exposes ONLY Master Dashboard + active Ingress ports remotely — ZERO public ports on worker phones!",
            "# Generate keys on Master: `wg genkey | tee server.key | wg pubkey > server.pub` (chmod 600 server.key)",
            "",
            "[Interface]",
            f"Address = {server_wg_ip}/{net.prefixlen}",
            f"ListenPort = {lp}",
            "PrivateKey = <MASTER_SERVER_PRIVATE_KEY>",
            "# Restrict WireGuard clients strictly to Master Dashboard + active Ingress ports (no direct worker routing):",
            rules["post_up"],
            rules["post_down"],
            "",
            "[Peer]",
            "# Admin laptop / phone client",
            "PublicKey = <CLIENT_PUBLIC_KEY>",
            "PresharedKey = <OPTIONAL_PRESHARED_KEY>",
            f"AllowedIPs = {client_wg_ip}/32",
            "",
        ]
    )

    client_conf = "\n".join(
        [
            f"# phonecluster-client.conf — Remote Admin WireGuard Client ({config.cluster_name})",
            f"# Reach Dashboard at: http://{server_wg_ip}:{dash_port}",
            *(
                [f"# Reach {r['app_name']} ({r['proto'].upper()}): {server_wg_ip}:{r['port']}" for r in ingress]
                if ingress
                else ["# No active Ingress apps yet; run `pc expose ...` to expose cluster apps."]
            ),
            "",
            "[Interface]",
            f"Address = {client_wg_ip}/{net.prefixlen}",
            "PrivateKey = <CLIENT_PRIVATE_KEY>",
            "",
            "[Peer]",
            "PublicKey = <MASTER_SERVER_PUBLIC_KEY>",
            "PresharedKey = <OPTIONAL_PRESHARED_KEY>",
            f"Endpoint = {ep}",
            f"AllowedIPs = {server_wg_ip}/32",
            "PersistentKeepalive = 25",
            "",
        ]
    )

    combined = f"{server_conf}\n# ===========================================================================\n\n{client_conf}"
    return {
        "kind": "wireguard",
        "subnet": str(net),
        "server_ip": server_wg_ip,
        "client_ip": client_wg_ip,
        "endpoint": ep,
        "allowed_tcp_ports": tcp_allowed,
        "allowed_udp_ports": udp_allowed,
        "server_conf": server_conf,
        "client_conf": client_conf,
        "config_text": combined,
    }
