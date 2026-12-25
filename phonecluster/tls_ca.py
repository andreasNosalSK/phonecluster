"""Local Cluster CA, multi-SAN TLS certificates, and Caddyfile export for Master HTTPS Ingress.

Zero external dependencies (Python 3.9+ stdlib plus the offline `openssl` CLI via `shell=False`).

Storage model:
- Private keys and certificates live OUTSIDE the repository by default at
  ``~/.local/share/phonecluster/tls/ingress-ca/`` (overridable via `ca_dir` or
  `$PHONECLUSTER_INGRESS_CA_DIR`).
- Enforces `0700` directory permissions, `0600` private key permissions (`ca-key.pem`,
  `server-key.pem`), `0644` certificate permissions (`ca-cert.pem`, `server-cert.pem`),
  atomic temp-dir creation + `os.replace()`, and strict symlink refusal.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator

try:
    import ssl
except ImportError:  # pragma: no cover - every supported Python build ships ssl
    ssl = None  # type: ignore[assignment]

from .config import (
    ClusterConfig,
    format_host_port,
    is_loopback_or_unspecified_host,
    normalize_host,
    validate_host,
)
from .discovery import detect_local_ip
from .workertls import (
    INSTALL_OPENSSL_HINT,
    TLSIdentityError,
    find_openssl,
    fingerprint_pem,
    format_fingerprint,
)

LOG = logging.getLogger("phonecluster.tls_ca")

DEFAULT_INGRESS_CA_DIR = Path("~/.local/share/phonecluster/tls/ingress-ca")
INGRESS_CA_DIR_ENV = "PHONECLUSTER_INGRESS_CA_DIR"

CA_CERT_FILENAME = "ca-cert.pem"
CA_KEY_FILENAME = "ca-key.pem"
SERVER_CERT_FILENAME = "server-cert.pem"
SERVER_KEY_FILENAME = "server-key.pem"
META_FILENAME = "ca-meta.json"

DEFAULT_CA_COMMON_NAME = "PhoneCluster Local CA"
DEFAULT_VALID_DAYS = 825  # Apple/macOS/iOS maximum leaf certificate lifetime
_CA_MIN_VALID_DAYS = 3650
_RENEW_BEFORE_SEC = 30 * 86400.0
_OPENSSL_TIMEOUT_SEC = 120.0
_TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL"

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DNS_NAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_COMMON_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
_FORBIDDEN_SAN_CHARS = frozenset(",;\"'\\=#{}()[]\x00")
_CADDY_UNSAFE_PATH_CHARS = frozenset("\x00\n\r\t\"'{}")

# X.509 name constraints on the CA: devices that trust it as a root accept its certificates only for
# these local names and private/loopback networks (plus names and IPs requested when the CA is
# created). A leaked CA key then cannot be used to impersonate public sites on those devices.
_DEFAULT_PERMITTED_DNS = ("localhost", "local", "lan", "home.arpa", "internal")
_DEFAULT_PERMITTED_NETS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class LocalCAError(TLSIdentityError):
    """Local Cluster CA files could not be created, validated, or loaded."""


class LocalCANotInitializedError(LocalCAError):
    """Local Cluster CA has not been initialized yet in the target directory."""


# ---------------------------------------------------------------------------
# Paths, permissions & locking
# ---------------------------------------------------------------------------

def resolve_ca_dir(ca_dir: Path | str | None = None) -> Path:
    """Resolve the Local Cluster CA directory (`ca_dir`, `$PHONECLUSTER_INGRESS_CA_DIR`, or default)."""
    if ca_dir is not None:
        return Path(ca_dir).expanduser()
    env_dir = os.environ.get(INGRESS_CA_DIR_ENV, "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return DEFAULT_INGRESS_CA_DIR.expanduser()


def _require_ssl() -> None:
    if ssl is None:
        raise LocalCAError("This Python build has no ssl module, so TLS is unavailable.")


def _check_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise LocalCAError(f"Refusing to use symlinked {label}: {path}")


def _ensure_private_dir(directory: Path) -> Path:
    _check_not_symlink(directory, "CA directory")
    if directory.exists() and not directory.is_dir():
        raise LocalCAError(f"CA directory path is not a directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    _check_not_symlink(directory, "CA directory")
    try:
        os.chmod(directory, 0o700)
    except OSError as exc:
        raise LocalCAError(f"Failed setting 0700 permissions on CA directory {directory}: {exc}") from exc
    return directory


@contextlib.contextmanager
def _ca_lock(directory: Path) -> Iterator[None]:
    """Serialize CA initialization/renewal across concurrent callers."""
    lock_path = directory / ".lock"
    _check_not_symlink(lock_path, "CA lock file")
    try:
        fd = os.open(
            lock_path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError as exc:
        raise LocalCAError(f"Cannot open CA lock file {lock_path}: {exc}") from exc
    try:
        try:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass
        yield
    finally:
        os.close(fd)


def _atomic_replace(src: Path, dst: Path, label: str) -> None:
    _check_not_symlink(dst, label)
    if dst.exists() and not dst.is_file():
        raise LocalCAError(f"Refusing to replace non-regular {label}: {dst}")
    os.replace(src, dst)


def _tighten_key_permissions(key_path: Path) -> None:
    st = key_path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise LocalCAError(f"Private key is not a regular file: {key_path}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(key_path, 0o600)


# ---------------------------------------------------------------------------
# Strict SAN & Common Name validation
# ---------------------------------------------------------------------------

def _validate_common_name(common_name: str) -> str:
    if not isinstance(common_name, str):
        raise ValueError("common_name must be a string")
    if any(ord(c) < 32 or ord(c) >= 127 for c in common_name):
        raise ValueError("common_name contains disallowed control or non-ASCII characters")
    clean = common_name.strip()
    if not clean or not _COMMON_NAME_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid common_name {common_name!r} (allowed: 1..64 ASCII letters, digits, spaces, '.', '_', '-')"
        )
    return clean


def validate_san(raw: str) -> tuple[str, str]:
    """Strictly validate one Subject Alternative Name and return `('IP' | 'DNS', canonical_value)`.

    Hard-blocks newlines, commas, spaces, quotes, brackets, control chars, and arbitrary
    OpenSSL directive prefixes so untrusted input can never inject into the OpenSSL config.
    """
    if not isinstance(raw, str):
        raise ValueError(f"SAN entry must be a string (got {type(raw).__name__})")
    if not raw:
        raise ValueError("SAN entry cannot be empty")
    if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in raw):
        raise ValueError(f"Invalid SAN {raw!r}: whitespace and control characters are forbidden")

    explicit_kind = ""
    body = raw
    upper = raw.upper()
    if upper.startswith("DNS:"):
        explicit_kind = "DNS"
        body = raw[4:]
    elif upper.startswith("IP:"):
        explicit_kind = "IP"
        body = raw[3:]

    if not body or len(body) > 253:
        raise ValueError(f"Invalid SAN {raw!r}")

    # Allow bracketed IPv6 literal ONLY when the entire body is `[<ipv6>]`
    if body.startswith("[") and body.endswith("]") and "[" not in body[1:-1] and "]" not in body[1:-1]:
        body = body[1:-1]
        if explicit_kind == "DNS":
            raise ValueError(f"Invalid DNS SAN {raw!r}")

    if any(c in _FORBIDDEN_SAN_CHARS for c in body) or "%" in body:
        raise ValueError(f"Invalid characters in SAN {raw!r}")

    # Try IPv4 / IPv6 address first (unless explicitly prefixed with DNS:)
    if explicit_kind != "DNS":
        try:
            addr = ipaddress.ip_address(body)
        except ValueError:
            if explicit_kind == "IP":
                raise ValueError(f"Invalid IP SAN {raw!r}") from None
        else:
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            if addr.is_unspecified or addr.is_multicast:
                raise ValueError(f"Disallowed unspecified/multicast IP SAN {raw!r}")
            return "IP", str(addr)

    # Otherwise validate as RFC 1123 DNS hostname (optional single leading `*.` wildcard)
    if ":" in body:
        raise ValueError(f"Invalid SAN {raw!r}: unexpected ':' outside IPv6 or DNS:/IP: prefix")
    lower = body.lower().rstrip(".")
    if not lower or len(lower) > 253 or lower.startswith("-"):
        raise ValueError(f"Invalid DNS SAN {raw!r}")
    if lower.startswith("*."):
        base = lower[2:]
        if not base or "*" in base or "." not in base or not _DNS_NAME_RE.fullmatch(base):
            raise ValueError(f"Invalid wildcard DNS SAN {raw!r}")
        return "DNS", f"*.{base}"
    if "*" in lower or not _DNS_NAME_RE.fullmatch(lower):
        raise ValueError(f"Invalid DNS SAN {raw!r}")
    return "DNS", lower


def _derive_usb_gateway_ip(raw_host: str) -> str:
    """Return Master's `.1` gateway IP for a private `/30` USB subnet host (e.g. `10.77.1.2` -> `10.77.1.1`)."""
    norm = normalize_host(raw_host)
    if not norm:
        return ""
    try:
        addr = ipaddress.IPv4Address(norm)
    except ValueError:
        return ""
    if not addr.is_private or addr.is_loopback or addr.is_unspecified:
        return ""
    net = ipaddress.IPv4Network(f"{addr}/30", strict=False)
    gw = net.network_address + 1
    return str(gw)


def discover_cluster_sans(
    config: ClusterConfig | None = None,
    *,
    extra_sans: list[str] | None = None,
) -> list[tuple[str, str]]:
    """Auto-discover local, mDNS, LAN, and USB subnet SANs plus strictly validated `extra_sans`."""
    entries: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def _add_best_effort(candidate: str) -> None:
        raw = str(candidate or "").strip()
        if not raw:
            return
        try:
            item = validate_san(raw)
        except ValueError:
            return
        if item not in seen:
            seen.add(item)
            entries.append(item)

    # 1. Standard local loopback identities
    for base in ("localhost", "127.0.0.1", "::1", "phonecluster.local", "*.phonecluster.local"):
        _add_best_effort(base)

    # 2. Local hostname & mDNS `<hostname>.local`
    try:
        hostname = (socket.gethostname() or "").strip().lower().rstrip(".")
    except OSError:
        hostname = ""
    if hostname:
        _add_best_effort(hostname)
        if not hostname.endswith(".local"):
            _add_best_effort(f"{hostname}.local")
            short_host = hostname.split(".", 1)[0]
            if short_host and short_host != hostname:
                _add_best_effort(f"{short_host}.local")

    # 3. Best-effort Master host LAN IP
    try:
        lan_ip = detect_local_ip()
    except Exception:
        lan_ip = ""
    if lan_ip and not is_loopback_or_unspecified_host(lan_ip):
        _add_best_effort(lan_ip)

    # 4. Cluster config: Master LAN/Wi-Fi/USB IPs + USB `/30` gateway IPs (`10.77.x.1`)
    if config is not None:
        for node in config.nodes:
            if node.role == "master":
                for cand in (node.host, node.wifi_host, node.usb_host):
                    if cand and not is_loopback_or_unspecified_host(cand):
                        _add_best_effort(cand)
            # USB subnet Master gateway IP (10.77.x.1) derived from USB worker/master hosts
            usb_candidates: list[str] = []
            if node.usb_host and not is_loopback_or_unspecified_host(node.usb_host):
                usb_candidates.append(node.usb_host)
            if node.is_usb_primary() and node.host and not is_loopback_or_unspecified_host(node.host):
                usb_candidates.append(node.host)
            elif normalize_host(node.host).startswith("10.77."):
                usb_candidates.append(node.host)
            for u_cand in usb_candidates:
                gw_ip = _derive_usb_gateway_ip(u_cand)
                if gw_ip:
                    _add_best_effort(gw_ip)

    # 5. Caller-supplied `extra_sans` (strictly fail-closed validation!)
    if extra_sans is not None:
        if not isinstance(extra_sans, (list, tuple)):
            raise ValueError("extra_sans must be a list of DNS names or IP addresses")
        for raw_san in extra_sans:
            item = validate_san(raw_san)
            if item not in seen:
                seen.add(item)
                entries.append(item)

    return entries


# ---------------------------------------------------------------------------
# OpenSSL config rendering & subprocess execution (`shell=False`)
# ---------------------------------------------------------------------------

def _name_constraints_for(sans: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Permitted DNS subtrees and IP networks for a new CA: local defaults plus the requested SANs."""
    dns = list(_DEFAULT_PERMITTED_DNS)
    nets = [ipaddress.ip_network(n) for n in _DEFAULT_PERMITTED_NETS]
    for kind, value in sans:
        if kind == "DNS":
            base = value[2:] if value.startswith("*.") else value
            if not any(base == d or base.endswith("." + d) for d in dns):
                dns.append(base)
        else:
            addr = ipaddress.ip_address(value)
            if not any(addr in n for n in nets):
                nets.append(ipaddress.ip_network(addr))
    return {"dns": dns, "ip": [str(n) for n in nets]}


def _san_within_constraints(kind: str, value: str, constraints: dict[str, list[str]]) -> bool:
    if kind == "DNS":
        name = value[2:] if value.startswith("*.") else value
        return any(name == base or name.endswith("." + base) for base in constraints.get("dns", []))
    addr = ipaddress.ip_address(value)
    return any(addr in ipaddress.ip_network(net) for net in constraints.get("ip", []))


def _clean_name_constraints(raw: Any) -> dict[str, list[str]] | None:
    """Validate name constraints read back from ca-meta.json (None if absent or malformed)."""
    if not isinstance(raw, dict) or not isinstance(raw.get("dns"), list) or not isinstance(raw.get("ip"), list):
        return None
    try:
        dns = [validate_san(f"DNS:{d}")[1] for d in raw["dns"] if isinstance(d, str)]
        nets = [str(ipaddress.ip_network(n, strict=False)) for n in raw["ip"] if isinstance(n, str)]
    except ValueError:
        return None
    return {"dns": dns, "ip": nets}


def _render_ca_config(common_name: str, name_constraints: dict[str, list[str]] | None = None) -> str:
    nc_ext = ""
    nc_section = ""
    if name_constraints:
        nc_ext = "nameConstraints = critical,@name_constraints\n"
        lines = [f"permitted;DNS.{i} = {d}" for i, d in enumerate(name_constraints["dns"])]
        for i, n in enumerate(name_constraints["ip"]):
            net = ipaddress.ip_network(n)
            lines.append(f"permitted;IP.{i} = {net.network_address}/{net.netmask}")
        nc_section = "\n[name_constraints]\n" + "\n".join(lines) + "\n"
    return (
        "[req]\n"
        "distinguished_name = ca_dn\n"
        "x509_extensions = v3_ca\n"
        "prompt = no\n"
        "\n"
        "[ca_dn]\n"
        f"CN = {common_name}\n"
        "O = PhoneCluster\n"
        "\n"
        "[v3_ca]\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always,issuer\n"
        "basicConstraints = critical,CA:TRUE,pathlen:0\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        f"{nc_ext}"
        f"{nc_section}"
    )


def _render_server_req_config(server_cn: str) -> str:
    return (
        "[req]\n"
        "distinguished_name = srv_dn\n"
        "prompt = no\n"
        "\n"
        "[srv_dn]\n"
        f"CN = {server_cn}\n"
        "O = PhoneCluster\n"
    )


def _render_server_ext_config(sans: list[tuple[str, str]], *, key_type: str) -> str:
    key_usage = "critical,digitalSignature" if key_type == "ec" else "critical,digitalSignature,keyEncipherment"
    lines = [
        "[v3_server]",
        "basicConstraints = critical,CA:FALSE",
        f"keyUsage = {key_usage}",
        "extendedKeyUsage = serverAuth",
        "subjectKeyIdentifier = hash",
        "authorityKeyIdentifier = keyid,issuer",
        "subjectAltName = @alt_names",
        "",
        "[alt_names]",
    ]
    dns_idx = 1
    ip_idx = 1
    for kind, val in sans:
        if kind == "DNS":
            lines.append(f"DNS.{dns_idx} = {val}")
            dns_idx += 1
        else:
            lines.append(f"IP.{ip_idx} = {val}")
            ip_idx += 1
    return "\n".join(lines) + "\n"


def _run_openssl(
    openssl_bin: str,
    args: list[str],
    *,
    work_dir: Path,
    openssl_conf: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "RANDFILE": str(work_dir / ".rnd")}
    if openssl_conf is not None:
        env["OPENSSL_CONF"] = str(openssl_conf)
    return subprocess.run(
        [openssl_bin, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=_OPENSSL_TIMEOUT_SEC,
        env=env,
        cwd=str(work_dir),
        shell=False,
    )


def _random_cert_serial_hex() -> str:
    """Return a positive 128-bit hex serial (`0x...`) with MSB cleared per RFC 5280."""
    raw = bytearray(secrets.token_bytes(16))
    raw[0] = (raw[0] & 0x7F) | 0x01  # strictly positive, non-zero high byte
    return "0x" + raw.hex()


def _extract_sans_from_cert(cert_path: Path, *, openssl_bin: str | None = None) -> list[tuple[str, str]]:
    """Best-effort parse of X.509 `subjectAltName` extension via `openssl x509`."""
    exe = find_openssl(openssl_bin)
    if not exe:
        return []
    try:
        proc = subprocess.run(
            [exe, "x509", "-in", str(cert_path), "-noout", "-ext", "subjectAltName"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=15.0,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in proc.stdout.splitlines():
        if "DNS:" not in line and "IP Address:" not in line:
            continue
        for token in line.split(","):
            tok = token.strip()
            if tok.startswith("DNS:"):
                cand = tok
            elif tok.startswith("IP Address:"):
                cand = "IP:" + tok[len("IP Address:"):].strip()
            else:
                continue
            try:
                parsed = validate_san(cand)
            except ValueError:
                continue
            if parsed not in seen:
                seen.add(parsed)
                out.append(parsed)
    return out


def _build_ssl_context_from_paths(server_cert: Path, server_key: Path) -> "ssl.SSLContext":
    _require_ssl()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    with contextlib.suppress(ssl.SSLError):
        ctx.set_ciphers(_TLS12_CIPHERS)
    ctx.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
    return ctx


def cert_validity(cert_path: Path, openssl_bin: str) -> tuple[float, float] | None:
    """When a certificate starts and ends (Unix time), or None when openssl cannot tell."""
    try:
        proc = subprocess.run(
            [openssl_bin, "x509", "-in", str(cert_path), "-noout", "-startdate", "-enddate"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=15.0,
        )
        dates = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
        return (float(ssl.cert_time_to_seconds(dates["notBefore"].strip())),
                float(ssl.cert_time_to_seconds(dates["notAfter"].strip())))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return None


def needs_renewal(validity: tuple[float, float] | None) -> bool:
    """True in the last 30 days of a certificate, and for one made while the clock was ahead."""
    if validity is None:
        return False
    start, end = validity
    now = time.time()
    return now < start or now > end - min(_RENEW_BEFORE_SEC, (end - start) / 3)


def _load_existing_bundle(directory: Path) -> dict[str, Any] | None:
    """Validate and inspect an existing CA + server bundle, or return None if uninitialized.

    Raises `LocalCAError` if symlinks or partial/corrupted files exist.
    """
    _check_not_symlink(directory, "CA directory")
    ca_cert = directory / CA_CERT_FILENAME
    ca_key = directory / CA_KEY_FILENAME
    srv_cert = directory / SERVER_CERT_FILENAME
    srv_key = directory / SERVER_KEY_FILENAME
    meta_path = directory / META_FILENAME

    for p, lbl in (
        (ca_cert, "CA cert"),
        (ca_key, "CA key"),
        (srv_cert, "server cert"),
        (srv_key, "server key"),
        (meta_path, "CA metadata"),
    ):
        _check_not_symlink(p, lbl)

    core_files = (ca_cert, ca_key, srv_cert, srv_key)
    existing = [p for p in core_files if p.exists()]
    if not existing:
        return None
    if len(existing) != len(core_files):
        missing = [p.name for p in core_files if not p.exists()]
        raise LocalCAError(
            f"Incomplete Local Cluster CA bundle in {directory} (missing: {', '.join(missing)}). "
            "Re-initialize with `force=True`."
        )

    try:
        for p in core_files:
            if not p.is_file():
                raise ValueError(f"{p} is not a regular file")
        _tighten_key_permissions(ca_key)
        _tighten_key_permissions(srv_key)
        ca_fp = fingerprint_pem(ca_cert.read_text(encoding="ascii"))
        srv_fp = fingerprint_pem(srv_cert.read_text(encoding="ascii"))
        _build_ssl_context_from_paths(srv_cert, srv_key)
    except (OSError, ValueError, UnicodeDecodeError, ssl.SSLError) as exc:
        raise LocalCAError(
            f"Local Cluster CA bundle in {directory} is unusable ({exc}). "
            "Re-initialize with `force=True`."
        ) from exc

    san_tuples: list[tuple[str, str]] = []
    common_name = DEFAULT_CA_COMMON_NAME
    valid_days = DEFAULT_VALID_DAYS
    name_constraints: dict[str, list[str]] | None = None
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(meta, dict) and meta.get("ca_fingerprint_sha256") == ca_fp:
                name_constraints = _clean_name_constraints(meta.get("name_constraints"))
            if (
                isinstance(meta, dict)
                and meta.get("server_fingerprint_sha256") == srv_fp
                and meta.get("ca_fingerprint_sha256") == ca_fp
            ):
                if isinstance(meta.get("common_name"), str) and meta["common_name"]:
                    common_name = meta["common_name"]
                if isinstance(meta.get("valid_days"), int):
                    valid_days = meta["valid_days"]
                raw_entries = meta.get("san_entries") or meta.get("sans") or []
                if isinstance(raw_entries, list):
                    for item in raw_entries:
                        try:
                            parsed = validate_san(str(item))
                        except ValueError:
                            continue
                        if parsed not in san_tuples:
                            san_tuples.append(parsed)
        except (OSError, ValueError):
            pass

    if not san_tuples:
        san_tuples = _extract_sans_from_cert(srv_cert)

    return {
        "ca_dir": str(directory),
        "ca_cert_path": str(ca_cert),
        "server_cert_path": str(srv_cert),
        "server_key_path": str(srv_key),
        "ca_fingerprint_sha256": ca_fp,
        "ca_fingerprint_display": format_fingerprint(ca_fp),
        "server_fingerprint_sha256": srv_fp,
        "server_fingerprint_display": format_fingerprint(srv_fp),
        "sans": [val for _, val in san_tuples],
        "san_entries": [f"{kind}:{val}" for kind, val in san_tuples],
        "san_tuples": san_tuples,
        "name_constraints": name_constraints,
        "common_name": common_name,
        "valid_days": valid_days,
    }


def _damaged_server_cert_sans(directory: Path) -> tuple[list[tuple[str, str]], dict[str, list[str]] | None] | None:
    """What to put into a new server certificate when only that one is damaged, or None when the CA is too.

    A power cut between writing the key and the certificate leaves two files that do not belong together.
    A new CA would have to be trusted again on every device, so the CA is kept whenever it is whole.
    """
    for name in (CA_CERT_FILENAME, CA_KEY_FILENAME, SERVER_CERT_FILENAME, SERVER_KEY_FILENAME, META_FILENAME):
        _check_not_symlink(directory / name, name)
    ca_cert, ca_key = directory / CA_CERT_FILENAME, directory / CA_KEY_FILENAME
    try:
        _tighten_key_permissions(ca_key)
        _build_ssl_context_from_paths(ca_cert, ca_key)  # fails unless the key belongs to the certificate
        ca_fp = fingerprint_pem(ca_cert.read_text(encoding="ascii"))
    except (OSError, ValueError, ssl.SSLError):
        return None
    sans = _extract_sans_from_cert(directory / SERVER_CERT_FILENAME)
    constraints: dict[str, list[str]] | None = None
    try:
        meta = json.loads((directory / META_FILENAME).read_text(encoding="utf-8"))
        if isinstance(meta, dict) and meta.get("ca_fingerprint_sha256") == ca_fp:
            constraints = _clean_name_constraints(meta.get("name_constraints"))
            for item in meta.get("san_entries") or []:
                parsed = validate_san(str(item))
                if parsed not in sans:
                    sans.append(parsed)
    except (OSError, ValueError, TypeError):
        pass
    return sans, constraints


def _generate_ca_and_or_server(
    directory: Path,
    *,
    sans: list[tuple[str, str]],
    common_name: str,
    valid_days: int,
    openssl_bin: str,
    reuse_existing_ca: bool = False,
    name_constraints: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    if reuse_existing_ca:
        if name_constraints:
            outside = [f"{k}:{v}" for k, v in sans if not _san_within_constraints(k, v, name_constraints)]
            if outside:
                raise LocalCAError(
                    f"{', '.join(outside)} is outside the names this Local Cluster CA may sign (its name "
                    "constraints keep a leaked CA key from impersonating other sites). Re-initialize the CA "
                    "with force=True to include it; every device must then trust the new CA."
                )
    else:
        name_constraints = _name_constraints_for(sans)
    work: Path | None = None
    try:
        work = Path(tempfile.mkdtemp(prefix=".ca-new-", dir=str(directory)))
        os.chmod(work, 0o700)
        ca_cert_tmp = work / CA_CERT_FILENAME
        ca_key_tmp = work / CA_KEY_FILENAME
        srv_cert_tmp = work / SERVER_CERT_FILENAME
        srv_key_tmp = work / SERVER_KEY_FILENAME
        srv_csr_tmp = work / "server.csr"
        meta_tmp = work / META_FILENAME

        if reuse_existing_ca:
            shutil.copyfile(directory / CA_CERT_FILENAME, ca_cert_tmp)
            shutil.copyfile(directory / CA_KEY_FILENAME, ca_key_tmp)
            os.chmod(ca_key_tmp, 0o600)
            os.chmod(ca_cert_tmp, 0o644)
        else:
            ca_cnf = work / "ca.cnf"
            ca_cnf.write_text(_render_ca_config(common_name, name_constraints), encoding="ascii")
            ca_days = max(valid_days, _CA_MIN_VALID_DAYS)
            ca_common = [
                "-nodes",
                "-keyout", str(ca_key_tmp),
                "-out", str(ca_cert_tmp),
                "-days", str(ca_days),
                "-sha256",
                "-config", str(ca_cnf),
                "-batch",
            ]
            ca_attempts = (
                ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", *ca_common],
                ["req", "-x509", "-newkey", "rsa:2048", *ca_common],
            )
            ca_errors: list[str] = []
            for args in ca_attempts:
                for leftover in (ca_key_tmp, ca_cert_tmp):
                    with contextlib.suppress(FileNotFoundError):
                        leftover.unlink()
                try:
                    proc = _run_openssl(openssl_bin, args, work_dir=work, openssl_conf=ca_cnf)
                except (OSError, subprocess.SubprocessError) as exc:
                    ca_errors.append(str(exc))
                    continue
                if proc.returncode == 0 and ca_key_tmp.is_file() and ca_cert_tmp.is_file():
                    break
                tail = (proc.stderr or proc.stdout or "").strip().splitlines()
                ca_errors.append(tail[-1] if tail else f"exit status {proc.returncode}")
            else:
                raise LocalCAError(f"openssl could not create Local Cluster CA: {'; '.join(ca_errors)}")
            os.chmod(ca_key_tmp, 0o600)
            os.chmod(ca_cert_tmp, 0o644)

        # Generate Server private key + CSR (ECDSA P-256 with RSA-2048 fallback)
        server_cn = (
            "PhoneCluster Local Ingress"
            if common_name != "PhoneCluster Local Ingress"
            else "PhoneCluster Ingress Server"
        )
        srv_req_cnf = work / "srv_req.cnf"
        srv_req_cnf.write_text(_render_server_req_config(server_cn), encoding="ascii")
        srv_common = [
            "-nodes",
            "-keyout", str(srv_key_tmp),
            "-out", str(srv_csr_tmp),
            "-sha256",
            "-config", str(srv_req_cnf),
            "-batch",
        ]
        srv_attempts = (
            ("ec", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", *srv_common]),
            ("rsa", ["req", "-new", "-newkey", "rsa:2048", *srv_common]),
        )
        srv_errors: list[str] = []
        chosen_key_type = "ec"
        for key_type, args in srv_attempts:
            for leftover in (srv_key_tmp, srv_csr_tmp):
                with contextlib.suppress(FileNotFoundError):
                    leftover.unlink()
            try:
                proc = _run_openssl(openssl_bin, args, work_dir=work, openssl_conf=srv_req_cnf)
            except (OSError, subprocess.SubprocessError) as exc:
                srv_errors.append(str(exc))
                continue
            if proc.returncode == 0 and srv_key_tmp.is_file() and srv_csr_tmp.is_file():
                chosen_key_type = key_type
                break
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            srv_errors.append(tail[-1] if tail else f"exit status {proc.returncode}")
        else:
            raise LocalCAError(f"openssl could not create Ingress server CSR: {'; '.join(srv_errors)}")

        # Sign Server leaf cert with Root CA + v3_server SAN extensions
        srv_ext_cnf = work / "srv_ext.cnf"
        srv_ext_cnf.write_text(_render_server_ext_config(sans, key_type=chosen_key_type), encoding="ascii")
        sign_args = [
            "x509",
            "-req",
            "-in", str(srv_csr_tmp),
            "-CA", str(ca_cert_tmp),
            "-CAkey", str(ca_key_tmp),
            "-set_serial", _random_cert_serial_hex(),
            "-out", str(srv_cert_tmp),
            "-days", str(valid_days),
            "-sha256",
            "-extfile", str(srv_ext_cnf),
            "-extensions", "v3_server",
        ]
        proc_sign = _run_openssl(openssl_bin, sign_args, work_dir=work, openssl_conf=srv_ext_cnf)
        if proc_sign.returncode != 0 or not srv_cert_tmp.is_file():
            tail = (proc_sign.stderr or proc_sign.stdout or "").strip().splitlines()
            err_msg = tail[-1] if tail else f"exit status {proc_sign.returncode}"
            raise LocalCAError(f"openssl could not sign Ingress server certificate: {err_msg}")

        os.chmod(srv_key_tmp, 0o600)
        os.chmod(srv_cert_tmp, 0o644)

        # Verify chain & load into Python SSLContext before replacing files on disk
        proc_verify = _run_openssl(
            openssl_bin,
            ["verify", "-CAfile", str(ca_cert_tmp), str(srv_cert_tmp)],
            work_dir=work,
        )
        if proc_verify.returncode != 0:
            tail = (proc_verify.stderr or proc_verify.stdout or "").strip().splitlines()
            raise LocalCAError(f"Generated server cert failed CA verification: {tail[-1] if tail else 'verify failed'}")

        ca_fp = fingerprint_pem(ca_cert_tmp.read_text(encoding="ascii"))
        srv_fp = fingerprint_pem(srv_cert_tmp.read_text(encoding="ascii"))
        _build_ssl_context_from_paths(srv_cert_tmp, srv_key_tmp)

        san_values = [val for _, val in sans]
        san_entries = [f"{kind}:{val}" for kind, val in sans]
        meta_payload = {
            "schema_version": 1,
            "common_name": common_name,
            "valid_days": valid_days,
            "key_type": chosen_key_type,
            "ca_fingerprint_sha256": ca_fp,
            "server_fingerprint_sha256": srv_fp,
            "sans": san_values,
            "san_entries": san_entries,
            "name_constraints": name_constraints,
            "updated_at": int(time.time()),
        }
        meta_tmp.write_text(json.dumps(meta_payload, indent=2) + "\n", encoding="utf-8")
        os.chmod(meta_tmp, 0o644)

        # Atomic replacements (keys before certs)
        if not reuse_existing_ca:
            _atomic_replace(ca_key_tmp, directory / CA_KEY_FILENAME, "CA private key")
            _atomic_replace(ca_cert_tmp, directory / CA_CERT_FILENAME, "CA certificate")
        _atomic_replace(srv_key_tmp, directory / SERVER_KEY_FILENAME, "server private key")
        _atomic_replace(srv_cert_tmp, directory / SERVER_CERT_FILENAME, "server certificate")
        _atomic_replace(meta_tmp, directory / META_FILENAME, "CA metadata")

        return {
            "ca_dir": str(directory),
            "ca_cert_path": str(directory / CA_CERT_FILENAME),
            "server_cert_path": str(directory / SERVER_CERT_FILENAME),
            "server_key_path": str(directory / SERVER_KEY_FILENAME),
            "ca_fingerprint_sha256": ca_fp,
            "ca_fingerprint_display": format_fingerprint(ca_fp),
            "server_fingerprint_sha256": srv_fp,
            "server_fingerprint_display": format_fingerprint(srv_fp),
            "sans": san_values,
            "san_entries": san_entries,
            "name_constraints": name_constraints,
            "common_name": common_name,
            "valid_days": valid_days,
        }
    except LocalCAError:
        raise
    except (OSError, ValueError, ssl.SSLError, subprocess.SubprocessError) as exc:
        raise LocalCAError(f"Could not generate Local Cluster CA in {directory}: {exc}") from exc
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def is_ca_initialized(*, ca_dir: Path | str | None = None) -> bool:
    """Return True if a valid Local Cluster CA + server cert/key pair exists at `ca_dir`."""
    directory = resolve_ca_dir(ca_dir)
    _check_not_symlink(directory, "CA directory")
    if not directory.is_dir():
        return False
    for name in (CA_CERT_FILENAME, CA_KEY_FILENAME, SERVER_CERT_FILENAME, SERVER_KEY_FILENAME):
        p = directory / name
        _check_not_symlink(p, name)
        if not p.is_file():
            return False
    return True


def init_local_cluster_ca(
    *,
    config: ClusterConfig | None = None,
    ca_dir: Path | str | None = None,
    extra_sans: list[str] | None = None,
    common_name: str = DEFAULT_CA_COMMON_NAME,
    valid_days: int = DEFAULT_VALID_DAYS,
    force: bool = False,
    openssl_bin: str | None = None,
) -> dict[str, Any]:
    """Initialize (or idempotently reuse) the Local Cluster Root CA and multi-SAN server cert.

    Auto-discovers local loopback (`localhost`, `127.0.0.1`, `::1`), mDNS (`<hostname>.local`),
    Master LAN IP, and USB `/30` subnet gateway IPs (`10.77.x.1`), plus strictly validated
    `extra_sans`. Private keys are written with `0600` inside a `0700` directory outside the repo.
    """
    _require_ssl()
    clean_cn = _validate_common_name(common_name)
    if isinstance(valid_days, bool) or not isinstance(valid_days, int) or not (1 <= valid_days <= 3650):
        raise ValueError("valid_days must be an integer between 1 and 3650")

    # Validate SANs upfront so malicious `extra_sans` always fails before touching disk.
    requested_sans = discover_cluster_sans(config, extra_sans=extra_sans)
    explicit_san_set = {validate_san(s) for s in (extra_sans or [])}

    directory = _ensure_private_dir(resolve_ca_dir(ca_dir))
    with _ca_lock(directory):
        if not force:
            try:
                existing = _load_existing_bundle(directory)
            except LocalCAError as damage:
                exe = find_openssl(openssl_bin)
                saved = _damaged_server_cert_sans(directory)
                if saved is None or not exe:
                    raise
                old_sans, constraints = saved
                sans = old_sans + [
                    item for item in requested_sans if item not in old_sans
                    and (item in explicit_san_set or not constraints or _san_within_constraints(*item, constraints))
                ]
                LOG.warning("Making a new Ingress server certificate under the existing CA: %s", damage)
                renewed = _generate_ca_and_or_server(
                    directory, sans=sans, common_name=clean_cn, valid_days=valid_days, openssl_bin=exe,
                    reuse_existing_ca=True, name_constraints=constraints,
                )
                return {**renewed, "created": False, "reused": True}
            if existing is not None:
                existing_tuples: list[tuple[str, str]] = list(existing.pop("san_tuples"))
                existing_set = set(existing_tuples)
                missing_explicit = [item for item in requested_sans if item in explicit_san_set and item not in existing_set]
                if not missing_explicit:
                    kept = {**existing, "created": False, "reused": True}
                    exe = find_openssl(openssl_bin)
                    if not exe or not needs_renewal(cert_validity(directory / SERVER_CERT_FILENAME, exe)):
                        return kept
                    try:
                        renewed = _generate_ca_and_or_server(
                            directory, sans=existing_tuples, common_name=existing["common_name"],
                            valid_days=existing["valid_days"], openssl_bin=exe, reuse_existing_ca=True,
                            name_constraints=existing.get("name_constraints"),
                        )
                    except LocalCAError as exc:  # for example a wrong clock: a later start tries again
                        LOG.warning("The Ingress server certificate should be renewed, but: %s", exc)
                        return kept
                    LOG.info("Renewed the Ingress server certificate in %s before its end", directory)
                    return {**renewed, "created": False, "reused": True}
                # Preserve the trusted Root CA while renewing the leaf cert with newly requested SANs.
                exe = find_openssl(openssl_bin)
                if not exe:
                    raise LocalCAError(
                        f"Cannot renew Ingress server certificate with new SANs: openssl not found. {INSTALL_OPENSSL_HINT}"
                    )
                merged_sans = list(existing_tuples)
                for item in requested_sans:
                    if item not in existing_set:
                        existing_set.add(item)
                        merged_sans.append(item)
                renewed = _generate_ca_and_or_server(
                    directory,
                    sans=merged_sans,
                    common_name=existing["common_name"],
                    valid_days=valid_days,
                    openssl_bin=exe,
                    reuse_existing_ca=True,
                    name_constraints=existing.get("name_constraints"),
                )
                LOG.info(
                    "Renewed Ingress server cert in %s under existing CA %s (SANs=%d)",
                    directory,
                    renewed["ca_fingerprint_display"][:23],
                    len(renewed["sans"]),
                )
                return {
                    **renewed,
                    "created": False,
                    "reused": True,
                }

        exe = find_openssl(openssl_bin)
        if not exe:
            raise LocalCAError(
                f"Cannot initialize Local Cluster CA because the `openssl` command was not found. {INSTALL_OPENSSL_HINT}"
            )
        bundle = _generate_ca_and_or_server(
            directory,
            sans=requested_sans,
            common_name=clean_cn,
            valid_days=valid_days,
            openssl_bin=exe,
            reuse_existing_ca=False,
        )
        LOG.info(
            "Initialized Local Cluster CA in %s (CA SHA-256 %s, SANs=%d)",
            directory,
            bundle["ca_fingerprint_display"][:23],
            len(bundle["sans"]),
        )
        return {
            **bundle,
            "created": True,
            "reused": False,
        }


def _trust_instructions(ca_cert_path: Path) -> dict[str, str]:
    posix_q = shlex.quote(str(ca_cert_path))
    win_path = str(ca_cert_path).replace('"', "")
    return {
        "linux": (
            f"Debian/Ubuntu: sudo cp {posix_q} /usr/local/share/ca-certificates/phonecluster-local-ca.crt "
            "&& sudo update-ca-certificates\n"
            f"Fedora/RHEL:   sudo cp {posix_q} /etc/pki/ca-trust/source/anchors/phonecluster-local-ca.crt "
            "&& sudo update-ca-trust"
        ),
        "macos": (
            f"sudo security add-trusted-cert -d -r trustRoot "
            f"-k /Library/Keychains/System.keychain {posix_q}"
        ),
        "windows": (
            f'Run in elevated PowerShell / Command Prompt: certutil -addstore Root "{win_path}"'
        ),
        "android": (
            f"Copy {ca_cert_path.name} (renamed to phonecluster-local-ca.crt) to your Android device, then open "
            "Settings -> Security -> Encryption & credentials -> Install a certificate -> CA certificate."
        ),
        "ios": (
            f"Transfer {ca_cert_path.name} to your iPhone/iPad (AirDrop or local download), open "
            "Settings -> Profile Downloaded -> Install, then enable full trust under "
            "Settings -> General -> About -> Certificate Trust Settings."
        ),
    }


def get_ca_trust_info(*, ca_dir: Path | str | None = None) -> dict[str, Any]:
    """Return Local Cluster CA initialization status, paths, SHA-256 fingerprint, SANs, and OS trust steps."""
    directory = resolve_ca_dir(ca_dir)
    _check_not_symlink(directory, "CA directory")
    ca_cert = directory / CA_CERT_FILENAME
    srv_cert = directory / SERVER_CERT_FILENAME
    srv_key = directory / SERVER_KEY_FILENAME
    instructions = _trust_instructions(ca_cert)

    if not directory.exists():
        return {
            "initialized": False,
            "ca_dir": str(directory),
            "ca_cert_path": str(ca_cert),
            "server_cert_path": str(srv_cert),
            "server_key_path": str(srv_key),
            "ca_fingerprint_sha256": "",
            "ca_fingerprint_display": "",
            "server_fingerprint_sha256": "",
            "server_fingerprint_display": "",
            "sans": [],
            "san_entries": [],
            "instructions": instructions,
        }

    bundle = _load_existing_bundle(directory)
    if bundle is None:
        return {
            "initialized": False,
            "ca_dir": str(directory),
            "ca_cert_path": str(ca_cert),
            "server_cert_path": str(srv_cert),
            "server_key_path": str(srv_key),
            "ca_fingerprint_sha256": "",
            "ca_fingerprint_display": "",
            "server_fingerprint_sha256": "",
            "server_fingerprint_display": "",
            "sans": [],
            "san_entries": [],
            "instructions": instructions,
        }
    bundle.pop("san_tuples", None)
    return {
        "initialized": True,
        **bundle,
        "instructions": instructions,
    }


def build_ingress_server_ssl_context(*, ca_dir: Path | str | None = None) -> "ssl.SSLContext":
    """Build a hardened TLS 1.2+ server `SSLContext` backed by the Local Cluster CA server cert/key."""
    _require_ssl()
    directory = resolve_ca_dir(ca_dir)
    _check_not_symlink(directory, "CA directory")
    server_cert = directory / SERVER_CERT_FILENAME
    server_key = directory / SERVER_KEY_FILENAME
    _check_not_symlink(server_cert, "server certificate")
    _check_not_symlink(server_key, "server private key")

    if not (server_cert.exists() and server_key.exists()):
        raise LocalCANotInitializedError(
            f"Local Cluster CA server cert/key not found in {directory}. "
            "Run `init_local_cluster_ca()` (or `pc ingress tls init`) first."
        )
    if not server_cert.is_file() or not server_key.is_file():
        raise LocalCAError(f"Server cert/key in {directory} must be regular files")
    try:
        _tighten_key_permissions(server_key)
        return _build_ssl_context_from_paths(server_cert, server_key)
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise LocalCAError(f"Failed loading Ingress server TLS credentials from {directory}: {exc}") from exc


def server_cert_needs_care(*, ca_dir: Path | str | None = None) -> bool:
    """True when the existing server certificate is damaged or should be renewed (`init_local_cluster_ca` does both)."""
    try:
        build_ingress_server_ssl_context(ca_dir=ca_dir)
    except LocalCAError:
        return True
    exe = find_openssl(None)
    return bool(exe) and needs_renewal(cert_validity(resolve_ca_dir(ca_dir) / SERVER_CERT_FILENAME, exe))


# ---------------------------------------------------------------------------
# Injection-safe Caddyfile exporter
# ---------------------------------------------------------------------------

def _validate_caddy_host_domain(host_domain: str) -> str:
    if not isinstance(host_domain, str):
        raise ValueError("host_domain must be a string")
    if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in host_domain):
        raise ValueError(f"Invalid host_domain {host_domain!r}: whitespace/control characters forbidden")
    clean = host_domain.lower().rstrip(".")
    if not clean or len(clean) > 200 or not _DNS_NAME_RE.fullmatch(clean):
        raise ValueError(f"Invalid host_domain {host_domain!r} (expected RFC DNS domain like 'phonecluster.local')")
    return clean


def _sanitize_caddy_subdomain(raw_label: str, *, fallback_port: int) -> str:
    text = str(raw_label or "").strip().lower().replace("_", "-")
    cleaned = re.sub(r"[^a-z0-9-]+", "-", text).strip("-")
    cleaned = re.sub(r"-{2,}", "-", cleaned)[:50].strip("-")
    if cleaned and _DNS_LABEL_RE.fullmatch(cleaned):
        return cleaned
    return f"svc-{int(fallback_port)}"


def _format_caddy_tls_directive(ca_dir: Path | str | None) -> str:
    directory = resolve_ca_dir(ca_dir)
    if directory.is_symlink():
        raise LocalCAError(f"Refusing to use symlinked CA directory: {directory}")
    srv_cert = directory / SERVER_CERT_FILENAME
    srv_key = directory / SERVER_KEY_FILENAME
    _check_not_symlink(srv_cert, "server certificate")
    _check_not_symlink(srv_key, "server private key")
    if srv_cert.is_file() and srv_key.is_file():
        cert_s = str(srv_cert.resolve())
        key_s = str(srv_key.resolve())
        if any(c in _CADDY_UNSAFE_PATH_CHARS for c in cert_s + key_s):
            raise LocalCAError("CA certificate/key path contains characters unsafe for Caddyfile export")
        if " " in cert_s:
            cert_s = f'"{cert_s}"'
        if " " in key_s:
            key_s = f'"{key_s}"'
        return f"tls {cert_s} {key_s}"
    return "tls internal"


def _resolve_caddy_upstream(config: ClusterConfig, node_id: str, target_port: int) -> str | None:
    if isinstance(target_port, bool) or not isinstance(target_port, int) or not (1 <= target_port <= 65535):
        return None
    try:
        node = config.get_node(node_id)
    except KeyError:
        return None
    cand = node.wifi_host or node.host
    try:
        clean_host = validate_host(cand)
    except ValueError:
        return None
    # Reject unspecified/multicast/link-local addresses in exported reverse_proxy targets
    try:
        addr = ipaddress.ip_address(clean_host)
        if addr.is_unspecified or addr.is_multicast or addr.is_link_local:
            return None
    except ValueError:
        pass
    return format_host_port(clean_host, target_port)


def export_caddyfile(
    config: ClusterConfig,
    *,
    ca_dir: Path | str | None = None,
    host_domain: str = "phonecluster.local",
) -> str:
    """Export an injection-safe Caddy v2 Caddyfile covering all active TCP ingress routes.

    Uses non-privileged ports (`8444` HTTPS, `8082` HTTP redirect) matching `apps/caddy-local-https.json`.
    Uses `tls <server-cert.pem> <server-key.pem>` when the Local Cluster CA is initialized,
    falling back cleanly to `tls internal` otherwise.
    """
    domain = _validate_caddy_host_domain(host_domain)
    tls_line = _format_caddy_tls_directive(ca_dir)

    lines: list[str] = [
        "# Generated by PhoneCluster Local HTTPS Ingress",
        "# Non-privileged ports avoid root and CAP_NET_BIND_SERVICE.",
        "{",
        "    admin off",
        "    https_port 8444",
        "    http_port 8082",
        "    auto_https disable_redirects",
        "}",
        "",
        "# Caddy itself would send visitors to port 443",
        ":8082 {",
        "    redir https://{host}:8444{uri}",
        "}",
        "",
    ]

    used_hosts: set[str] = set()
    emitted_blocks = 0

    for route in config.ingress_routes:
        if not route.enabled:
            continue
        if str(route.proto or "tcp").strip().lower() != "tcp":
            continue
        upstream = _resolve_caddy_upstream(config, route.target_node, int(route.target_port))
        if not upstream:
            continue
        sub = _sanitize_caddy_subdomain(route.app_name, fallback_port=int(route.listen_port))
        site_host = f"{sub}.{domain}"
        if site_host in used_hosts:
            site_host = f"{sub}-{int(route.listen_port)}.{domain}"
        dedup_n = 2
        while site_host in used_hosts:
            site_host = f"{sub}-{int(route.listen_port)}-{dedup_n}.{domain}"
            dedup_n += 1
        used_hosts.add(site_host)

        lines.extend([f"{site_host} {{", f"    {tls_line}"])
        if route.allow_from:
            # Same source allowlist as the PhoneCluster ingress route. Entries are validated IP/CIDR
            # literals (IngressRouteConfig), so they cannot inject Caddyfile syntax.
            lines.extend(
                [
                    f"    @pc_outside_allow_from not remote_ip {' '.join(route.allow_from)}",
                    "    abort @pc_outside_allow_from",
                ]
            )
        lines.extend(
            [
                f"    reverse_proxy {upstream} {{",
                "        header_up X-Forwarded-Proto {scheme}",
                "        header_up X-Real-IP {remote_host}",
                "    }",
                "}",
                "",
            ]
        )
        emitted_blocks += 1

    if emitted_blocks == 0:
        dash_port = int(config.dashboard_port) if 1 <= int(config.dashboard_port) <= 65535 else 0
        lines.append(f"{domain} {{")
        lines.append(f"    {tls_line}")
        if dash_port > 0:
            lines.append(f"    reverse_proxy 127.0.0.1:{dash_port}")
        else:
            lines.append('    respond "PhoneCluster Local HTTPS Ready" 200')
        lines.append("}")
        lines.append("")

    return "\n".join(lines)
