"""Share a USB serial adapter on the Master with apps on the phones, over TCP (like ser2net, raw mode).

In the USB hub setup the Master is the USB host, so a Zigbee coordinator, Z-Wave stick or LoRa
module plugged into the hub belongs to the Master. Phones cannot open it directly, but most of these
radios are plain serial devices, and the software that drives them accepts a TCP serial port:

- Zigbee2MQTT:          serial.port: tcp://<master>:6638
- Home Assistant ZHA:   radio path socket://<master>:6638
- Z-Wave JS:            tcp://<master>:<port>

A bridge relays raw bytes between one serial device and one TCP client. A radio must have exactly
one owner, so a new client replaces the previous one (a restarted app is never locked out by its own
stale connection). The port has no login, so only allow-listed addresses may connect: by default the
cluster's own nodes and this machine. When the adapter is unplugged the client is dropped and the
device is reopened as soon as it is back.

Python 3.9+ standard library only (termios, selectors); Linux and other POSIX hosts.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import selectors
import socket
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable

LOG = logging.getLogger("phonecluster.serial_bridge")

DEV_ROOT = Path("/dev")
DEFAULT_PORT = 6638
DEFAULT_BAUD = 115200
_TTY_RE = re.compile(r"^tty(USB|ACM|AMA|S)\d{1,3}$")
_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_BY_ID_NAME_RE = re.compile(r"^[A-Za-z0-9._:+@=,-]{1,200}$")
_READ_CHUNK = 4096
MAX_BRIDGES = 16


def default_state_file() -> Path:
    return Path.home() / ".phonecluster" / "serial_bridges.json"


def _baud_constant(baud: int) -> int:
    import termios

    const = getattr(termios, f"B{int(baud)}", None)
    if const is None:
        raise ValueError(f"Unsupported baud rate {baud}")
    return int(const)


def validate_baud(baud: Any) -> int:
    try:
        value = int(baud)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid baud rate {baud!r}") from exc
    if value not in (9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600):
        raise ValueError(f"Unsupported baud rate {value} (use 9600 ... 921600; Zigbee sticks use 115200)")
    return value


def validate_name(name: Any) -> str:
    clean = str(name or "").strip()
    if not _NAME_RE.fullmatch(clean):
        raise ValueError(f"Invalid bridge name {name!r}: 1-32 lowercase letters, digits, '-' or '_'")
    return clean


# --------------------------------------------------------------------------- devices


def list_adapters(dev_root: Path = DEV_ROOT) -> list[dict[str, str]]:
    """USB serial adapters: their stable /dev/serial/by-id name and current tty."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    by_id = dev_root / "serial" / "by-id"
    try:
        links = sorted(by_id.iterdir(), key=lambda p: p.name)
    except OSError:
        links = []
    for link in links:
        tty = os.path.basename(os.path.realpath(link))
        if _TTY_RE.fullmatch(tty):
            out.append({"by_id": f"/dev/serial/by-id/{link.name}", "tty": f"/dev/{tty}"})
            seen.add(tty)
    try:
        bare = sorted(p.name for p in dev_root.iterdir() if re.fullmatch(r"tty(USB|ACM)\d{1,3}", p.name))
    except OSError:
        bare = []
    out.extend({"by_id": "", "tty": f"/dev/{name}"} for name in bare if name not in seen)
    return out


def normalize_device(ref: str) -> str:
    """A device reference as stored: a /dev/serial/by-id path (preferred) or /dev/ttyXXX."""
    clean = str(ref or "").strip()
    if clean.startswith("/dev/serial/by-id/"):
        name = clean[len("/dev/serial/by-id/"):]
        if not _BY_ID_NAME_RE.fullmatch(name):
            raise ValueError(f"Invalid serial adapter path {ref!r}")
        return clean
    tty = clean[5:] if clean.startswith("/dev/") else clean
    if _TTY_RE.fullmatch(tty):
        return f"/dev/{tty}"
    if _BY_ID_NAME_RE.fullmatch(clean) and "/" not in clean:
        return f"/dev/serial/by-id/{clean}"
    raise ValueError(f"{ref!r} is not a serial adapter (use its /dev/serial/by-id path or /dev/ttyUSB0)")


def resolve_device(device: str, dev_root: Path = DEV_ROOT) -> str | None:
    """The tty the device reference points to right now, or None while it is unplugged."""
    rel = device[len("/dev/"):]
    real = os.path.realpath(dev_root / rel)
    if not os.path.exists(real) or not _TTY_RE.fullmatch(os.path.basename(real)):
        return None
    return real


def open_serial(path: str, baud: int, *, rtscts: bool = False) -> int:
    """Open a tty raw (8N1, no echo or line handling), non-blocking."""
    import termios

    fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        attrs = termios.tcgetattr(fd)
        speed = _baud_constant(baud)
        attrs[0] = 0  # iflag: no break/parity/CR translation, no software flow control
        attrs[1] = 0  # oflag: no output processing
        cflag = termios.CS8 | termios.CREAD | termios.CLOCAL
        if rtscts:
            cflag |= getattr(termios, "CRTSCTS", 0)
        attrs[2] = cflag
        attrs[3] = 0  # lflag: no echo, canonical mode or signals
        attrs[4] = speed
        attrs[5] = speed
        attrs[6][termios.VMIN] = 0
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIOFLUSH)
    except BaseException:
        os.close(fd)
        raise
    return fd


# --------------------------------------------------------------------------- access


def parse_allow(entries: Iterable[str]) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    for raw in entries:
        clean = str(raw or "").strip()
        if not clean:
            continue
        try:
            nets.append(ipaddress.ip_network(clean, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid allowed address {raw!r} (use an IP or a network like 10.77.0.0/16)") from exc
    return nets


def is_allowed(address: str, nets: list[ipaddress._BaseNetwork]) -> bool:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in nets)


def cluster_node_addresses(config: Any, resolver: Callable[..., Any] = socket.getaddrinfo) -> list[str]:
    """IP addresses of the cluster's nodes (host names resolved), plus loopback for ADB tunnels."""
    out = ["127.0.0.1", "::1"]
    for node in getattr(config, "nodes", []) or []:
        for host in {str(getattr(node, attr, "") or "") for attr in ("host", "data_host", "usb_host")}:
            host = host.strip().strip("[]")
            if not host:
                continue
            try:
                ipaddress.ip_address(host)
                addrs = [host]
            except ValueError:
                try:
                    addrs = sorted({info[4][0] for info in resolver(host, None)})
                except OSError:
                    LOG.warning("Could not resolve node host %s; it is not allowed until it resolves", host)
                    addrs = []
            for addr in addrs:
                if addr not in out:
                    out.append(addr)
    return out


# --------------------------------------------------------------------------- configuration


@dataclass
class BridgeConfig:
    name: str
    device: str
    port: int = DEFAULT_PORT
    baud: int = DEFAULT_BAUD
    rtscts: bool = False
    bind: str = "0.0.0.0"
    # Extra addresses or networks allowed to connect, on top of the cluster's own nodes.
    allow: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Any) -> "BridgeConfig":
        if not isinstance(data, dict):
            raise ValueError("Each serial bridge must be an object")
        port = int(data.get("port", DEFAULT_PORT))
        if not 1024 <= port <= 65535:
            raise ValueError(f"Bridge port must be 1024-65535 (got {port})")
        bind = str(data.get("bind") or "0.0.0.0").strip()
        ipaddress.ip_address(bind)
        allow = [str(a) for a in data.get("allow") or []]
        parse_allow(allow)
        rtscts = data.get("rtscts", False)
        if not isinstance(rtscts, bool):
            raise ValueError("rtscts must be true or false")
        return cls(name=validate_name(data.get("name")), device=normalize_device(data.get("device")), port=port,
                   baud=validate_baud(data.get("baud", DEFAULT_BAUD)), rtscts=rtscts, bind=bind, allow=allow)


def load_bridges(path: Path | None = None) -> list[BridgeConfig]:
    target = path or default_state_file()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    items = raw.get("bridges") if isinstance(raw, dict) else None
    if not isinstance(items, list) or len(items) > MAX_BRIDGES:
        raise ValueError(f"{target} is not a valid serial bridge file")
    bridges = [BridgeConfig.from_dict(item) for item in items]
    check_conflicts(bridges)
    return bridges


def check_conflicts(bridges: list[BridgeConfig]) -> None:
    for i, a in enumerate(bridges):
        for b in bridges[i + 1:]:
            if a.name == b.name:
                raise ValueError(f"Two serial bridges are named '{a.name}'")
            if a.port == b.port:
                raise ValueError(f"Serial bridges '{a.name}' and '{b.name}' both use port {a.port}")
            if a.device == b.device:
                raise ValueError(f"Serial bridges '{a.name}' and '{b.name}' share {a.device}; a radio has one owner")


def save_bridges(bridges: list[BridgeConfig], path: Path | None = None) -> Path:
    check_conflicts(bridges)
    target = path or default_state_file()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".serial_bridges.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"bridges": [asdict(b) for b in bridges]}, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return target


# --------------------------------------------------------------------------- the relay


class SerialBridge:
    """Relay bytes between one serial device and one TCP client (the newest wins)."""

    def __init__(
        self,
        cfg: BridgeConfig,
        allowed: list[ipaddress._BaseNetwork],
        *,
        dev_root: Path = DEV_ROOT,
        opener: Callable[[str, int], int] | None = None,
        reopen_interval: float = 2.0,
    ) -> None:
        self.cfg = cfg
        self.allowed = allowed
        self.dev_root = dev_root
        self._opener = opener or (lambda path, baud: open_serial(path, baud, rtscts=cfg.rtscts))
        self.reopen_interval = max(0.05, float(reopen_interval))
        self.ready = threading.Event()
        self.port = cfg.port  # the bound port (useful when cfg.port is 0 in tests)
        self.stats = {"clients": 0, "refused": 0, "to_serial": 0, "to_client": 0, "reopens": 0}

    def _listen(self) -> socket.socket:
        family = socket.AF_INET6 if ":" in self.cfg.bind else socket.AF_INET
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.cfg.bind, self.cfg.port))
        srv.listen(4)
        srv.setblocking(False)
        self.port = srv.getsockname()[1]
        return srv

    def serve_forever(self, stop: threading.Event) -> None:
        srv = self._listen()
        sel = selectors.DefaultSelector()
        sel.register(srv, selectors.EVENT_READ, "listen")
        serial_fd: int | None = None
        client: socket.socket | None = None
        to_serial = bytearray()
        to_client = bytearray()
        next_open = 0.0
        missing_logged = False
        self.ready.set()

        def drop_client(reason: str) -> None:
            nonlocal client
            if client is not None:
                LOG.info("[%s] client disconnected (%s)", self.cfg.name, reason)
                try:
                    sel.unregister(client)
                except (KeyError, ValueError):
                    pass
                client.close()
                client = None
            to_serial.clear()
            to_client.clear()

        def drop_serial(reason: str) -> None:
            nonlocal serial_fd
            if serial_fd is not None:
                LOG.warning("[%s] %s: %s", self.cfg.name, self.cfg.device, reason)
                try:
                    sel.unregister(serial_fd)
                except (KeyError, ValueError):
                    pass
                os.close(serial_fd)
                serial_fd = None
            # The app must resynchronise with the radio, so it reconnects from scratch.
            drop_client("serial device went away")

        def update_interest() -> None:
            if serial_fd is not None:
                sel.modify(serial_fd, selectors.EVENT_READ | (selectors.EVENT_WRITE if to_serial else 0), "serial")
            if client is not None:
                sel.modify(client, selectors.EVENT_READ | (selectors.EVENT_WRITE if to_client else 0), "client")

        try:
            while not stop.is_set():
                now = time.monotonic()
                if serial_fd is None and now >= next_open:
                    path = resolve_device(self.cfg.device, self.dev_root)
                    if path is None:
                        if not missing_logged:
                            LOG.warning("[%s] %s is not plugged in; waiting for it", self.cfg.name, self.cfg.device)
                            missing_logged = True
                    else:
                        try:
                            serial_fd = self._opener(path, self.cfg.baud)
                            sel.register(serial_fd, selectors.EVENT_READ, "serial")
                            self.stats["reopens"] += 1
                            missing_logged = False
                            LOG.info("[%s] opened %s (%s) at %d baud", self.cfg.name, self.cfg.device, path, self.cfg.baud)
                        except OSError as exc:
                            LOG.warning("[%s] cannot open %s: %s", self.cfg.name, path, exc)
                            serial_fd = None
                    if serial_fd is None:
                        next_open = now + self.reopen_interval
                timeout = 0.5 if serial_fd is not None else max(0.05, min(0.5, next_open - time.monotonic()))
                for key, mask in sel.select(timeout=timeout):
                    tag = key.data
                    if tag == "listen":
                        try:
                            conn, addr = srv.accept()
                        except OSError:
                            continue
                        if not is_allowed(str(addr[0]), self.allowed):
                            self.stats["refused"] += 1
                            LOG.warning("[%s] refused a connection from %s (not allowed)", self.cfg.name, addr[0])
                            conn.close()
                            continue
                        if serial_fd is None:
                            self.stats["refused"] += 1
                            LOG.warning("[%s] refused %s: %s is not plugged in", self.cfg.name, addr[0], self.cfg.device)
                            conn.close()
                            continue
                        if client is not None:
                            drop_client(f"replaced by a new connection from {addr[0]}")
                        conn.setblocking(False)
                        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                        client = conn
                        sel.register(client, selectors.EVENT_READ, "client")
                        self.stats["clients"] += 1
                        LOG.info("[%s] client connected from %s", self.cfg.name, addr[0])
                    elif tag == "serial" and serial_fd is not None:
                        if mask & selectors.EVENT_READ:
                            try:
                                data = os.read(serial_fd, _READ_CHUNK)
                            except BlockingIOError:
                                data = None
                            except OSError as exc:
                                drop_serial(f"read failed ({exc.strerror or exc}); unplugged?")
                                continue
                            if data == b"":
                                drop_serial("closed")
                                continue
                            if data and client is not None:
                                to_client.extend(data)
                                self.stats["to_client"] += len(data)
                        if mask & selectors.EVENT_WRITE and to_serial and serial_fd is not None:
                            try:
                                sent = os.write(serial_fd, bytes(to_serial[:_READ_CHUNK]))
                                del to_serial[:sent]
                            except BlockingIOError:
                                pass
                            except OSError as exc:
                                drop_serial(f"write failed ({exc.strerror or exc}); unplugged?")
                                continue
                    elif tag == "client" and client is not None:
                        if mask & selectors.EVENT_READ:
                            try:
                                data = client.recv(_READ_CHUNK)
                            except BlockingIOError:
                                data = None
                            except OSError:
                                drop_client("connection error")
                                continue
                            if data == b"":
                                drop_client("closed by the client")
                                continue
                            if data:
                                to_serial.extend(data)
                                self.stats["to_serial"] += len(data)
                        if client is not None and mask & selectors.EVENT_WRITE and to_client:
                            try:
                                sent = client.send(bytes(to_client[:65536]))
                                del to_client[:sent]
                            except BlockingIOError:
                                pass
                            except OSError:
                                drop_client("connection error")
                                continue
                # Never buffer without bound when one side stops reading.
                if len(to_client) > 1 << 20:
                    drop_client("not reading (over 1 MiB queued)")
                if len(to_serial) > 1 << 20:
                    drop_client("sending faster than the serial device accepts")
                update_interest()
        finally:
            drop_client("bridge stopping")
            if serial_fd is not None:
                try:
                    sel.unregister(serial_fd)
                except (KeyError, ValueError):
                    pass
                os.close(serial_fd)
            sel.unregister(srv)
            srv.close()
            sel.close()


def run_bridges(bridges: list[BridgeConfig], allowed_base: list[str], stop: threading.Event,
                **kwargs: Any) -> list[threading.Thread]:
    """Start one thread per bridge; each allows the cluster's nodes plus its own extra entries."""
    threads = []
    for cfg in bridges:
        bridge = SerialBridge(cfg, parse_allow([*allowed_base, *cfg.allow]), **kwargs)
        th = threading.Thread(target=bridge.serve_forever, args=(stop,), name=f"serial-bridge-{cfg.name}", daemon=True)
        th.start()
        threads.append(th)
    return threads


def systemd_unit(*, pc_path: str | list[str], user: str, config_path: str) -> str:
    """A service that keeps every configured bridge running on the Master.

    `pc_path` is the `pc` program, or a command split into words (e.g. [python, "-m", "phonecluster.cli"]).
    """
    command = [pc_path] if isinstance(pc_path, str) else list(pc_path)
    for value in (*command, user, config_path):
        if not value or any(ch in value for ch in "\n\r\"'\\ ") or (value.startswith("-") and value != "-m"):
            raise ValueError(f"Unsafe value for the service unit: {value!r}")
    pc_path = " ".join(command)
    return "\n".join([
        "# Written by PhoneCluster (pc serial-bridge service). Shares USB serial adapters with the phones.",
        "[Unit]",
        "Description=PhoneCluster serial bridges (USB radios shared over TCP)",
        "After=network-online.target",
        "Wants=network-online.target",
        "",
        "[Service]",
        f"User={user}",
        "SupplementaryGroups=dialout",
        f"ExecStart={pc_path} --config {config_path} serial-bridge run",
        "Restart=always",
        "RestartSec=3",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "PrivateTmp=true",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])
