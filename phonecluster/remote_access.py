"""Safe remote access to the cluster from outside the home network (`pc remote`).

Two ways in, neither opens the dashboard or any app to the internet:

* **WireGuard** on the Master. `pc remote setup wireguard --endpoint home.example.org` makes the
  server keys; `pc remote add laptop` makes a key pair for one device and shows its config as a QR
  code for the WireGuard app. A VPN client reaches only the Master's dashboard and the ports
  exposed with `pc expose` (enforced by nft rules on the tunnel), never the phones directly.
  Only one UDP port is forwarded on the router.
* **Tailscale**. `pc remote setup tailscale` publishes the dashboard inside your tailnet with
  `tailscale serve` (HTTPS, tailnet-only). Funnel, which would make it public, is never used
  and is reported loudly if someone turned it on.

Remote access needs dashboard login (`pc dashboard-login on`): anyone who reaches the dashboard
through the tunnel then still needs the Master token.

Files:
  ~/.phonecluster/remote_access.json   devices and server keys (0600; written by the user's `pc`)
  /etc/wireguard/pcwg0.conf            rendered from it by the root sync service
  /run/phonecluster-remote/status.json live handshakes (tmpfs, so no SD-card wear)

Keys are Curve25519 (X25519, RFC 7748), computed here so no extra tools are needed to make them.
A device's private key is shown once (config text + QR) and never stored.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

INTERFACE = "pcwg0"
NFT_TABLE = "phonecluster_remote"
DEFAULT_SUBNET = "10.77.0.0/24"
DEFAULT_LISTEN_PORT = 51820
WG_CONF_PATH = Path("/etc/wireguard") / f"{INTERFACE}.conf"
STATUS_PATH = Path("/run/phonecluster-remote/status.json")
SYNC_UNIT_PATH = Path("/etc/systemd/system/phonecluster-remote-sync.service")
ONLINE_WINDOW_SEC = 180  # WireGuard re-handshakes every 2 minutes while traffic flows
MAX_DEVICES = 64

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_ENDPOINT_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")


# --------------------------------------------------------------------------- X25519 (RFC 7748)

_P = 2**255 - 19
_A24 = 121665


def x25519(scalar: bytes, u: bytes) -> bytes:
    """Curve25519 scalar multiplication (RFC 7748 section 5)."""
    if len(scalar) != 32 or len(u) != 32:
        raise ValueError("X25519 inputs must be 32 bytes")
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * ((da - cb) ** 2) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


_BASE_POINT = (9).to_bytes(32, "little")


def generate_private_key() -> str:
    raw = bytearray(secrets.token_bytes(32))
    raw[0] &= 248
    raw[31] = (raw[31] & 127) | 64
    return base64.b64encode(bytes(raw)).decode()


def public_key(private_b64: str) -> str:
    return base64.b64encode(x25519(_decode_key(private_b64), _BASE_POINT)).decode()


def generate_preshared_key() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def _decode_key(value: Any) -> bytes:
    text = str(value or "")
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("Invalid WireGuard key (not base64)") from exc
    if len(raw) != 32 or base64.b64encode(raw).decode() != text:
        raise ValueError("Invalid WireGuard key (must be 32 bytes, base64)")
    return raw


def validate_key(value: Any) -> str:
    _decode_key(value)
    return str(value)


# --------------------------------------------------------------------------- validation


def validate_device_name(name: Any) -> str:
    text = str(name or "").strip().lower()
    if not _NAME_RE.fullmatch(text):
        raise ValueError(f"Invalid device name {name!r}: use 1-32 letters, digits, '-' or '_' (e.g. laptop, my-phone)")
    return text


def parse_endpoint(endpoint: Any, listen_port: int) -> str:
    """`host` or `host:port` (or `[v6]:port`) the devices dial; returns it with the port filled in."""
    text = str(endpoint or "").strip()
    if not text:
        raise ValueError("--endpoint is required: your home's public address, e.g. myhome.duckdns.org")
    host, port = text, listen_port
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"Invalid endpoint {endpoint!r}")
        host, rest = text[1:end], text[end + 1:]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                raise ValueError(f"Invalid endpoint {endpoint!r}")
            port = int(rest[1:])
        ipaddress.IPv6Address(host)
        host_out = f"[{host}]"
    else:
        if text.count(":") == 1:
            host, p = text.split(":")
            if not p.isdigit():
                raise ValueError(f"Invalid endpoint {endpoint!r}")
            port = int(p)
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            if not _ENDPOINT_HOST_RE.fullmatch(host):
                raise ValueError(f"Invalid endpoint host {host!r}") from None
        host_out = host
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid endpoint port {port}")
    return f"{host_out}:{port}"


def endpoint_is_private(endpoint: str) -> bool:
    host = endpoint.rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host.endswith((".local", ".lan", ".home", ".home.arpa", ".internal"))
    return ip.is_private or ip.is_loopback or ip.is_link_local


def validate_subnet(subnet: Any) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.IPv4Network(str(subnet or "").strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid VPN subnet {subnet!r}") from exc
    if not net.is_private or not (16 <= net.prefixlen <= 28):
        raise ValueError(f"VPN subnet {subnet!r} must be a private IPv4 range between /16 and /28, e.g. {DEFAULT_SUBNET}")
    return net


# --------------------------------------------------------------------------- state


def default_state_file() -> Path:
    return Path.home() / ".phonecluster" / "remote_access.json"


def user_state_file() -> Path:
    """The user's state file, also under sudo (where HOME may be /root)."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and os.geteuid() == 0:
        import pwd

        try:
            return Path(pwd.getpwnam(sudo_user).pw_dir) / ".phonecluster" / "remote_access.json"
        except KeyError:
            pass
    return default_state_file()


def wireguard_listen_port(state_file: Path | None = None) -> int:
    """UDP port the Master's tunnel listens on, or 0 when WireGuard remote access is off."""
    try:
        state = load_state(state_file or user_state_file())
    except (ValueError, OSError):
        return 0
    if state.get("mode") != "wireguard" or not state.get("wireguard"):
        return 0
    return int(state["wireguard"]["listen_port"])


def empty_state() -> dict[str, Any]:
    return {"mode": "", "wireguard": {}, "devices": []}


def check_state(state: dict[str, Any]) -> dict[str, Any]:
    """Validate everything the root sync service renders, so a bad file can never inject config."""
    if not isinstance(state, dict):
        raise ValueError("remote access state must be a JSON object")
    mode = str(state.get("mode") or "")
    if mode not in ("", "wireguard", "tailscale"):
        raise ValueError(f"Unknown remote access mode {mode!r}")
    wg = state.get("wireguard") or {}
    devices = state.get("devices") or []
    if not isinstance(wg, dict) or not isinstance(devices, list):
        raise ValueError("remote access state is malformed")
    if wg:
        net = validate_subnet(wg.get("subnet"))
        port = int(wg.get("listen_port") or 0)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid WireGuard listen port {port}")
        parse_endpoint(wg.get("endpoint"), port)
        validate_key(wg.get("server_private_key"))
        if public_key(wg["server_private_key"]) != wg.get("server_public_key"):
            raise ValueError("server_public_key does not match server_private_key")
        server_ip = next(net.hosts())
        seen_names: set[str] = set()
        seen_ips: set[str] = set()
        seen_keys: set[str] = set()
        if len(devices) > MAX_DEVICES:
            raise ValueError(f"At most {MAX_DEVICES} remote devices")
        for d in devices:
            if not isinstance(d, dict):
                raise ValueError("remote access device entry is malformed")
            name = validate_device_name(d.get("name"))
            if name != d.get("name"):
                raise ValueError(f"Device name {d.get('name')!r} must be lowercase")
            ip = ipaddress.IPv4Address(str(d.get("ip") or ""))
            if ip not in net or ip in (net.network_address, net.broadcast_address, server_ip):
                raise ValueError(f"Device {name}: address {ip} is not usable in {net}")
            key = validate_key(d.get("public_key"))
            validate_key(d.get("preshared_key"))
            for seen, value, what in ((seen_names, name, "name"), (seen_ips, str(ip), "address"), (seen_keys, key, "key")):
                if value in seen:
                    raise ValueError(f"Two devices share the same {what} ({value})")
                seen.add(value)
    elif devices:
        raise ValueError("devices listed but WireGuard is not set up")
    return state


def load_state(path: Path | None = None) -> dict[str, Any]:
    target = path or default_state_file()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return empty_state()
    except json.JSONDecodeError as exc:
        raise ValueError(f"{target} is not valid JSON: {exc}") from exc
    state = {**empty_state(), **raw}
    return check_state(state)


def save_state(state: dict[str, Any], path: Path | None = None) -> Path:
    check_state(state)
    target = path or default_state_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".remote_access.", suffix=".tmp", dir=str(target.parent))
    try:
        os.fchmod(fd, 0o600)  # holds the server's private key
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


# --------------------------------------------------------------------------- WireGuard


def setup_wireguard(endpoint: str, *, subnet: str = DEFAULT_SUBNET, listen_port: int = DEFAULT_LISTEN_PORT,
                    state_file: Path | None = None) -> dict[str, Any]:
    """Create (or update the endpoint/port of) the Master's WireGuard server. Keys are kept on re-runs."""
    if not (1 <= int(listen_port) <= 65535):
        raise ValueError(f"Invalid listen port {listen_port}")
    ep = parse_endpoint(endpoint, int(listen_port))
    net = validate_subnet(subnet)
    state = load_state(state_file)
    wg = dict(state.get("wireguard") or {})
    if wg and str(validate_subnet(wg["subnet"])) != str(net) and state["devices"]:
        raise ValueError(f"Devices already use {wg['subnet']}; remove them before changing the subnet")
    if not wg.get("server_private_key"):
        wg["server_private_key"] = generate_private_key()
        wg["server_public_key"] = public_key(wg["server_private_key"])
    wg.update({"endpoint": ep, "subnet": str(net), "listen_port": int(listen_port)})
    state.update({"mode": "wireguard", "wireguard": wg})
    save_state(state, state_file)
    return state


def _next_free_ip(state: dict[str, Any]) -> str:
    net = validate_subnet(state["wireguard"]["subnet"])
    hosts = net.hosts()
    next(hosts)  # the Master
    used = {d["ip"] for d in state["devices"]}
    for ip in hosts:
        if str(ip) not in used:
            return str(ip)
    raise ValueError(f"No free addresses left in {net}")


def client_config(state: dict[str, Any], device: dict[str, Any], private_key: str, *, dashboard_port: int,
                  exposed: list[dict[str, Any]] | None = None) -> str:
    wg = state["wireguard"]
    server_ip = str(next(validate_subnet(wg["subnet"]).hosts()))
    lines = [
        f"# PhoneCluster remote access: {device['name']}",
        f"# Dashboard: http://{server_ip}:{dashboard_port}",
        *[f"# {r.get('app_name') or 'app'}: {server_ip}:{r['port']} ({r['proto']})" for r in exposed or []],
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {device['ip']}/32",
        "",
        "[Peer]",
        f"PublicKey = {wg['server_public_key']}",
        f"PresharedKey = {device['preshared_key']}",
        f"Endpoint = {wg['endpoint']}",
        f"AllowedIPs = {server_ip}/32",
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


def qr_payload(conf: str) -> str:
    """The config without comments and blank lines, so the QR code stays small enough to scan easily."""
    return "\n".join(ln for ln in conf.splitlines() if ln.strip() and not ln.startswith("#")) + "\n"


def add_device(name: str, *, state_file: Path | None = None, now: Callable[[], float] = time.time) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Register a device; returns (device, its private key, state). The private key is not stored."""
    state = load_state(state_file)
    if state.get("mode") != "wireguard" or not state.get("wireguard"):
        raise ValueError("WireGuard is not set up yet: pc remote setup wireguard --endpoint <your public address>")
    clean = validate_device_name(name)
    if any(d["name"] == clean for d in state["devices"]):
        raise ValueError(f"A device named '{clean}' already exists (remove it first to make a new key)")
    if len(state["devices"]) >= MAX_DEVICES:
        raise ValueError(f"At most {MAX_DEVICES} remote devices")
    private = generate_private_key()
    device = {
        "name": clean,
        "ip": _next_free_ip(state),
        "public_key": public_key(private),
        "preshared_key": generate_preshared_key(),
        "created": int(now()),
    }
    state["devices"].append(device)
    save_state(state, state_file)
    return device, private, state


def remove_device(name: str, *, state_file: Path | None = None) -> dict[str, Any]:
    state = load_state(state_file)
    clean = str(name or "").strip().lower()
    kept = [d for d in state["devices"] if d["name"] != clean]
    if len(kept) == len(state["devices"]):
        raise KeyError(f"No remote device named '{name}'")
    state["devices"] = kept
    save_state(state, state_file)
    return state


def server_config(state: dict[str, Any], config: Any) -> str:
    """/etc/wireguard/pcwg0.conf for the Master. Everything in it is validated or generated here."""
    from .net_config import wireguard_firewall

    check_state(state)
    wg = state["wireguard"]
    net = validate_subnet(wg["subnet"])
    fw = wireguard_firewall(config, table=NFT_TABLE)
    lines = [
        "# Written by PhoneCluster (pc remote). Edits are overwritten; change devices with pc remote add/remove.",
        f"# VPN clients reach only TCP {', '.join(map(str, fw['tcp']))}"
        + (f" and UDP {', '.join(map(str, fw['udp']))}" if fw["udp"] else "") + " on the Master.",
        "[Interface]",
        f"Address = {next(net.hosts())}/{net.prefixlen}",
        f"ListenPort = {int(wg['listen_port'])}",
        f"PrivateKey = {wg['server_private_key']}",
        fw["post_up"],
        fw["post_down"],
        "",
    ]
    for d in state["devices"]:
        lines += [
            "[Peer]",
            f"# {d['name']}",
            f"PublicKey = {d['public_key']}",
            f"PresharedKey = {d['preshared_key']}",
            f"AllowedIPs = {d['ip']}/32",
            "",
        ]
    return "\n".join(lines)


def _interface_section(conf: str) -> str:
    return conf.split("[Peer]", 1)[0].strip()


Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def _run(argv: list[str], **kw: Any) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, **kw)


def apply_wireguard(state: dict[str, Any], config: Any, *, conf_path: Path = WG_CONF_PATH,
                    run: Runner = _run) -> dict[str, Any]:
    """Write pcwg0.conf if it changed and bring the live interface in line (root only).

    Peer changes are applied without dropping connected devices (`wg syncconf`); a changed
    [Interface] (port, firewall ports) restarts the tunnel.
    """
    if state.get("mode") != "wireguard" or not state.get("wireguard"):
        return {"changed": False, "action": "none"}
    new = server_config(state, config)
    try:
        old = conf_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        old = ""
    up = run(["wg", "show", INTERFACE]).returncode == 0
    if new == old and up:
        return {"changed": False, "action": "none"}
    conf_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix=f".{INTERFACE}.", suffix=".tmp", dir=str(conf_path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(new)
        os.replace(tmp, conf_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    unit = f"wg-quick@{INTERFACE}"
    if not up or _interface_section(new) != _interface_section(old):
        res = run(["systemctl", "restart", unit])
        action = "restart"
    else:
        stripped = run(["wg-quick", "strip", str(conf_path)])
        if stripped.returncode != 0:
            raise RuntimeError(f"wg-quick strip failed: {(stripped.stderr or stripped.stdout).strip()}")
        with tempfile.NamedTemporaryFile("w", prefix=".pcwg-sync.", dir=str(conf_path.parent), delete=False) as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(stripped.stdout)
            sync_path = fh.name
        try:
            res = run(["wg", "syncconf", INTERFACE, sync_path])
        finally:
            os.unlink(sync_path)
        action = "syncconf"
    if res.returncode != 0:
        raise RuntimeError(f"{action} of {INTERFACE} failed: {(res.stderr or res.stdout).strip()}")
    return {"changed": True, "action": action}


def parse_wg_dump(text: str) -> dict[str, dict[str, Any]]:
    """Peers from `wg show <iface> dump`, keyed by public key."""
    peers: dict[str, dict[str, Any]] = {}
    for i, line in enumerate(text.splitlines()):
        cols = line.split("\t")
        if i == 0 or len(cols) < 8:
            continue  # the first line describes the interface itself
        try:
            peers[cols[0]] = {
                "endpoint": "" if cols[2] == "(none)" else cols[2],
                "latest_handshake": int(cols[4]),
                "rx_bytes": int(cols[5]),
                "tx_bytes": int(cols[6]),
            }
        except ValueError:
            continue
    return peers


def write_status(peers: dict[str, dict[str, Any]], *, path: Path = STATUS_PATH, now: float | None = None,
                 interface_up: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"updated": int(now if now is not None else time.time()), "pid": os.getpid(),
               "interface_up": interface_up, "peers": peers}
    fd, tmp = tempfile.mkstemp(prefix=".status.", suffix=".tmp", dir=str(path.parent))
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.chmod(tmp, 0o644)  # handshake times only, no keys
    os.replace(tmp, path)


def read_status(path: Path | None = None) -> dict[str, Any]:
    path = path or STATUS_PATH
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"running": False, "interface_up": False, "peers": {}, "updated": 0}
    pid = data.get("pid")
    running = False
    if isinstance(pid, int) and pid > 0:
        try:
            os.kill(pid, 0)
            running = True
        except PermissionError:
            running = True  # owned by root: it exists
        except OSError:
            running = False
    return {"running": running, "interface_up": bool(data.get("interface_up")),
            "peers": data.get("peers") or {}, "updated": int(data.get("updated") or 0)}


def follow(state_file: Path, config_path: Path, stop: Any, *, interval: float = 2.0, status_every: float = 30.0,
           conf_path: Path = WG_CONF_PATH, status_path: Path = STATUS_PATH, run: Runner = _run,
           log: Callable[[str], None] = print) -> None:
    """Root sync loop: re-apply when the state or cluster config changes; refresh handshakes every 30 s."""
    from .config import load_config

    last_sig: tuple[float, float] | None = None
    last_status = 0.0
    while not stop.is_set():
        sig = (state_file.stat().st_mtime if state_file.exists() else 0.0,
               config_path.stat().st_mtime if config_path.exists() else 0.0)
        if sig != last_sig:
            last_sig = sig  # a bad file is reported once, then waits for the next edit
            try:
                state = load_state(state_file)
                res = apply_wireguard(state, load_config(config_path), conf_path=conf_path, run=run)
                if res["changed"]:
                    log(f"remote access: {res['action']} of {INTERFACE} ({len(state['devices'])} device(s))")
            except (ValueError, OSError, RuntimeError) as exc:
                log(f"remote access: not applied: {exc}")
            last_status = 0.0
        if time.monotonic() - last_status >= status_every:
            dump = run(["wg", "show", INTERFACE, "dump"])
            up = dump.returncode == 0
            write_status(parse_wg_dump(dump.stdout) if up else {}, path=status_path, interface_up=up)
            if not up:
                last_sig = None  # the tunnel went away: bring it back on the next pass
            last_status = time.monotonic()
        stop.wait(interval)


def sync_unit(*, pc_path: str | list[str], config_path: str, state_file: str) -> str:
    """Root service keeping pcwg0 in step with the user's device list (so adding a device needs no sudo)."""
    command = [pc_path] if isinstance(pc_path, str) else list(pc_path)
    for value in (*command, config_path, state_file):
        if not value or any(ch in value for ch in "\n\r\"'\\ ") or (value.startswith("-") and value != "-m"):
            raise ValueError(f"Unsafe value for the service unit: {value!r}")
    return "\n".join([
        "# Written by PhoneCluster (pc remote setup wireguard --apply).",
        "[Unit]",
        "Description=PhoneCluster remote access (keeps WireGuard devices in sync)",
        f"After=network-online.target wg-quick@{INTERFACE}.service",
        "Wants=network-online.target",
        "",
        "[Service]",
        "Environment=PYTHONDONTWRITEBYTECODE=1",  # runs as root: leave no files of root in the user's folder
        f"ExecStart={' '.join(command)} --config {config_path} remote sync --state {state_file}",
        "Restart=always",
        "RestartSec=5",
        "RuntimeDirectory=phonecluster-remote",
        "RuntimeDirectoryMode=0755",
        "ProtectSystem=strict",
        "ReadWritePaths=/etc/wireguard",
        "ProtectHome=read-only",
        "PrivateTmp=true",
        "NoNewPrivileges=true",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])


# --------------------------------------------------------------------------- Tailscale


def tailscale_info(run: Runner = _run, which: Callable[[str], str | None] = shutil.which) -> dict[str, Any]:
    """What Tailscale reports on this machine: login state, MagicDNS name, serve and Funnel settings."""
    info: dict[str, Any] = {"installed": bool(which("tailscale")), "running": False, "dns_name": "", "ips": [],
                            "serve": [], "funnel": []}
    if not info["installed"]:
        return info
    try:
        st = run(["tailscale", "status", "--json"])
        if st.returncode == 0:
            data = json.loads(st.stdout or "{}")
            info["running"] = data.get("BackendState") == "Running"
            me = data.get("Self") or {}
            info["dns_name"] = str(me.get("DNSName") or "").rstrip(".")
            info["ips"] = [str(ip) for ip in me.get("TailscaleIPs") or []]
        sv = run(["tailscale", "serve", "status", "--json"])
        if sv.returncode == 0 and sv.stdout.strip():
            data = json.loads(sv.stdout)
            for hostport, handlers in (data.get("Web") or {}).items():
                for path, h in ((handlers or {}).get("Handlers") or {}).items():
                    info["serve"].append({"url": f"https://{hostport.replace(':443', '')}{path}",
                                          "proxy": str((h or {}).get("Proxy") or "")})
            info["funnel"] = sorted(k for k, v in (data.get("AllowFunnel") or {}).items() if v)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return info


def tailscale_serve_command(dashboard_port: int) -> list[str]:
    return ["tailscale", "serve", "--bg", "--https=443", f"http://127.0.0.1:{int(dashboard_port)}"]


def setup_tailscale(*, state_file: Path | None = None) -> dict[str, Any]:
    """Remember that the dashboard is published over Tailscale (shown on the dashboard card)."""
    state = load_state(state_file)
    state["tailscale"] = True
    if not state.get("mode"):
        state["mode"] = "tailscale"
    save_state(state, state_file)
    return state


# --------------------------------------------------------------------------- dashboard


def dashboard_view(config: Any, *, state_file: Path | None = None, status_path: Path | None = None,
                   tailscale: dict[str, Any] | None = None, now: Callable[[], float] = time.time) -> dict[str, Any]:
    """Secret-free summary for the dashboard card (no private or preshared keys)."""
    state = load_state(state_file)
    wg = (state.get("wireguard") or {}) if state.get("mode") == "wireguard" else {}  # kept but off after `pc remote off`
    status = read_status(status_path)
    t = now()
    devices = []
    for d in state["devices"] if wg else []:
        peer = status["peers"].get(d["public_key"]) or {}
        hs = int(peer.get("latest_handshake") or 0)
        devices.append({
            "name": d["name"], "ip": d["ip"], "created": d.get("created", 0),
            "last_handshake": hs, "online": bool(hs and t - hs <= ONLINE_WINDOW_SEC),
            "endpoint": peer.get("endpoint", ""), "rx_bytes": peer.get("rx_bytes", 0), "tx_bytes": peer.get("tx_bytes", 0),
        })
    server_ip = str(next(validate_subnet(wg["subnet"]).hosts())) if wg else ""
    return {
        "mode": state.get("mode") or "",
        "wireguard": ({"endpoint": wg["endpoint"], "subnet": wg["subnet"], "listen_port": wg["listen_port"],
                       "server_ip": server_ip, "interface": INTERFACE,
                       "dashboard_url": f"http://{server_ip}:{int(config.dashboard_port or 8080)}",
                       "endpoint_private": endpoint_is_private(wg["endpoint"])} if wg else None),
        "devices": devices,
        "service": {"running": status["running"], "interface_up": status["interface_up"], "updated": status["updated"]},
        "tailscale": tailscale if tailscale is not None else (tailscale_info() if state.get("tailscale") else None),
        "login_required": bool(getattr(config, "dashboard_require_auth", False)),
    }
