"""Friendly hostname HTTPS routing, SNI-safe leaf cert minting, streaming HTTP/WebSocket proxy,
and local DNS/mDNS helpers for PhoneCluster Master Ingress.

Zero external dependencies (Python 3.9+ stdlib plus offline `openssl` CLI with `shell=False`).

Design invariants:
- Non-root by default: binds port `9443` (`DEFAULT_HOSTNAME_HTTPS_PORT`, never `<1024` and
  never `8443` which `code-server` uses).
- SNI-DoS safe: `SSLContext.sni_callback` ONLY accepts hostnames already registered in memory
  and rejects unknown/missing SNIs with `ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME` without
  writing files or running `openssl`.
- Exact-hostname SAN leaf certificates (`DNS:<hostname>`) are minted ONLY at route-registration
  time from the Local Cluster CA (`phonecluster.tls_ca`) with atomic `0600` keys and symlink checks.
- Strips client-supplied proxy headers (`X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
  `X-Real-IP`, `Forwarded`) before setting authoritative values.
- Enforces per-route `allow_from` IP allowlists via `phonecluster.allowfrom.SourceAllowlist`
  (including `::ffff:` IPv4-mapped IPv6 canonicalization) and optional per-host forward-auth
  via `phonecluster.forward_auth.ForwardAuthManager`.
- Streams HTTP/1.1 request and response bodies in `64 KiB` chunks without buffering full bodies
  in RAM, and switches to bidirectional raw `selectors` tunneling after upstream `101` WebSocket
  upgrades.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import os
import re
import secrets
import selectors
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

try:
    import ssl
except ImportError:  # pragma: no cover - every supported Python build ships ssl
    ssl = None  # type: ignore[assignment]

from .allowfrom import SourceAllowlist, validate_allow_from
from .config import is_loopback_or_unspecified_host, normalize_host, validate_app_name, validate_host
from .forward_auth import (
    AUTH_PATH_PREFIX,
    MAX_LOGIN_FORM_BYTES,
    ForwardAuthManager,
    ForwardAuthResponse,
    forward_auth_warning_for_app,
    strip_auth_cookie_from_header,
)
from .tls_ca import (
    CA_CERT_FILENAME,
    CA_KEY_FILENAME,
    DEFAULT_VALID_DAYS,
    LocalCAError,
    LocalCANotInitializedError,
    cert_validity,
    init_local_cluster_ca,
    needs_renewal,
    resolve_ca_dir,
    validate_san,
)
from .gateway import BAD_HEADER_CHAR_RE, CoalescingWriter
from .ingress import _ACCEPT_RETRY_SEC, _LISTEN_POLL_SEC, RelaySelector, _listener_is_gone, _shutdown
from .workertls import (
    INSTALL_OPENSSL_HINT,
    find_openssl,
    fingerprint_pem,
    format_fingerprint,
)

LOG = logging.getLogger("phonecluster.ingress_hostname")

DEFAULT_HOSTNAME_HTTPS_PORT = 9443  # Never 443 (root) and never 8443 (code-server)
DEFAULT_CLUSTER_DOMAIN = "home.arpa"  # RFC 8375 local home network zone
ALLOWED_LOCAL_TLDS: tuple[str, ...] = ("home.arpa", "lan", "local", "internal")

MAX_HTTP_HEADER_BYTES = 64 * 1024
STREAM_CHUNK_BYTES = 64 * 1024
DEFAULT_TLS_HANDSHAKE_TIMEOUT_SEC = 10.0
DEFAULT_UPSTREAM_TIMEOUT_SEC = 10.0
DEFAULT_IDLE_TIMEOUT_SEC = 60.0
DEFAULT_KEEP_ALIVE_SEC = 10.0  # an open connection waits this long for the browser's next request
DEFAULT_MAX_CONNECTIONS = 128

_OPENSSL_TIMEOUT_SEC = 120.0
_TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL"

_ROUTE_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_HTTP_METHOD_RE = re.compile(r"^[A-Z!#$%&'*+\-.^_`|~0-9]{1,24}$")
_HTTP_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}$")
_BAD_TARGET_CHAR_RE = re.compile(r"[^\x21-\x7e]")
_ASCII_UINT_RE = re.compile(r"^[0-9]{1,18}$")
_ASCII_PORT_RE = re.compile(r"^[0-9]{1,5}$")
_HEX_CHUNK_RE = re.compile(rb"^[0-9A-Fa-f]{1,16}$")

_STRIPPED_PROXY_HEADERS: frozenset[str] = frozenset(
    {
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-forwarded-host",
        "x-real-ip",
        "forwarded",
    }
)
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
    }
)
# Never dropped because a `Connection:` header names them: without them a body would look like the next request.
_FRAMING_HEADERS: frozenset[str] = frozenset({"host", "content-length", "transfer-encoding"})
# Not passed on after a chunked body, where they would get around the checks of the header block.
_DROPPED_TRAILERS: frozenset[str] = _STRIPPED_PROXY_HEADERS | _HOP_BY_HOP_HEADERS | _FRAMING_HEADERS | {"cookie"}
_ADGUARD_TLDS: tuple[str, ...] = ("home.arpa", "lan", "internal")


# ---------------------------------------------------------------------------
# Hostname & route validation
# ---------------------------------------------------------------------------

def validate_route_hostname(hostname: str) -> str:
    """Validate and normalize a local HTTPS route hostname.

    Enforces RFC 1123 multi-label lowercase DNS syntax, rejects IP literals,
    wildcards, spaces, control characters, and restricts TLDs to allowed local
    zones (`home.arpa`, `lan`, `local`, `internal`).
    """
    if not isinstance(hostname, str):
        raise ValueError("Route hostname must be a string")
    if not hostname:
        raise ValueError("Route hostname cannot be empty")
    if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in hostname):
        raise ValueError(f"Invalid route hostname {hostname!r}: spaces and control chars are forbidden")
    if any(c in "*:/\\%[]@?#;'\"" for c in hostname):
        raise ValueError(f"Invalid route hostname {hostname!r}: wildcards and URI punctuation are forbidden")

    clean = hostname.lower()
    if clean.endswith("."):
        clean = clean[:-1]
    if not clean or len(clean) > 253:
        raise ValueError(f"Invalid route hostname {hostname!r}")

    try:
        ipaddress.ip_address(clean)
    except ValueError:
        pass
    else:
        raise ValueError(f"Route hostname must be a DNS name, not an IP literal: {hostname!r}")

    if not _ROUTE_HOSTNAME_RE.fullmatch(clean):
        raise ValueError(f"Invalid DNS route hostname {hostname!r}")
    if not any(clean.endswith("." + tld) for tld in ALLOWED_LOCAL_TLDS):
        allowed = ", ".join("." + t for t in ALLOWED_LOCAL_TLDS)
        raise ValueError(
            f"Route hostname {hostname!r} must end with an allowed local TLD ({allowed})"
        )
    return clean


def suggest_route_hostname(app_name: str, domain: str = DEFAULT_CLUSTER_DOMAIN) -> str:
    """Build a validated default hostname such as `<app>.home.arpa` for an app slug."""
    slug = validate_app_name(app_name).replace("_", "-")
    dom = str(domain or DEFAULT_CLUSTER_DOMAIN).strip().lower().strip(".")
    return validate_route_hostname(f"{slug}.{dom}")


def _is_target_ip_unsafe(host: str) -> bool:
    clean = normalize_host(host)
    if not clean or "%" in clean:
        return True
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if addr.is_loopback:
            return False
        if addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return True
        if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.IPv4Network("169.254.0.0/16"):
            return True
        return False
    except ValueError:
        return False


def _validate_master_ip(master_ip: str) -> str:
    if not isinstance(master_ip, str) or not master_ip.strip():
        raise ValueError("master_ip must be a non-empty IPv4 or IPv6 address")
    clean = normalize_host(master_ip)
    if not clean or "%" in clean:
        raise ValueError(f"Invalid master_ip {master_ip!r}")
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError as exc:
        raise ValueError(f"master_ip must be an IPv4 or IPv6 literal (got {master_ip!r})") from exc
    if addr.is_unspecified or addr.is_multicast:
        raise ValueError(f"master_ip cannot be unspecified or multicast: {master_ip!r}")
    return str(addr)


@dataclass
class HostnameRoute:
    """One virtual-hosted HTTPS reverse-proxy route served on the shared hostname port."""

    hostname: str
    app_name: str
    target_host: str
    target_port: int
    require_cluster_login: bool = False
    allow_from: list[str] = field(default_factory=list)
    enabled: bool = True
    target_tls: bool = False

    def __post_init__(self) -> None:
        self.hostname = validate_route_hostname(self.hostname)
        if not isinstance(self.app_name, str):
            raise ValueError("hostname_route.app_name must be a string")
        self.app_name = validate_app_name(self.app_name) if self.app_name.strip() else ""
        if not isinstance(self.target_host, str) or not self.target_host.strip():
            raise ValueError("hostname_route.target_host must be a non-empty host or IP")
        self.target_host = validate_host(self.target_host)
        if _is_target_ip_unsafe(self.target_host):
            raise ValueError(f"hostname_route.target_host {self.target_host!r} is disallowed")
        if (
            isinstance(self.target_port, bool)
            or not isinstance(self.target_port, int)
            or not (1 <= self.target_port <= 65535)
        ):
            raise ValueError(f"hostname_route.target_port must be 1..65535 (got {self.target_port!r})")
        if not isinstance(self.require_cluster_login, bool):
            raise ValueError("hostname_route.require_cluster_login must be a boolean")
        self.allow_from = validate_allow_from(self.allow_from, field_name="hostname_route.allow_from")
        if not isinstance(self.enabled, bool):
            raise ValueError("hostname_route.enabled must be a boolean")
        if not isinstance(self.target_tls, bool):
            raise ValueError("hostname_route.target_tls must be a boolean")

    def to_dict(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "app_name": self.app_name,
            "target_host": self.target_host,
            "target_port": self.target_port,
            "require_cluster_login": self.require_cluster_login,
            "allow_from": list(self.allow_from),
            "enabled": self.enabled,
            "target_tls": self.target_tls,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HostnameRoute":
        if not isinstance(data, dict):
            raise ValueError("HostnameRoute entry must be a JSON object")
        return cls(
            hostname=data.get("hostname", ""),
            app_name=data.get("app_name", ""),
            target_host=data.get("target_host", ""),
            target_port=data.get("target_port", 0),
            require_cluster_login=data.get("require_cluster_login", False),
            allow_from=data.get("allow_from", []),
            enabled=data.get("enabled", True),
            target_tls=data.get("target_tls", False),
        )


# ---------------------------------------------------------------------------
# Per-hostname exact-SAN leaf certificate minting (registration-time ONLY)
# ---------------------------------------------------------------------------

def _require_ssl() -> None:
    if ssl is None:
        raise LocalCAError("This Python build has no ssl module; HTTPS hostname routing is unavailable.")


def _check_not_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise LocalCAError(f"Refusing to use symlinked {label}: {path}")


def _ensure_private_dir(directory: Path, label: str) -> Path:
    _check_not_symlink(directory, label)
    if directory.exists() and not directory.is_dir():
        raise LocalCAError(f"{label} path is not a directory: {directory}")
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    _check_not_symlink(directory, label)
    os.chmod(directory, 0o700)
    return directory


@contextlib.contextmanager
def _ca_dir_lock(directory: Path) -> Any:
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


def _tighten_key_permissions(key_path: Path) -> None:
    st = key_path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise LocalCAError(f"Private key is not a regular file: {key_path}")
    if stat.S_IMODE(st.st_mode) & 0o077:
        os.chmod(key_path, 0o600)


def _atomic_replace(src: Path, dst: Path, label: str) -> None:
    _check_not_symlink(dst, label)
    if dst.exists() and not dst.is_file():
        raise LocalCAError(f"Refusing to replace non-regular {label}: {dst}")
    os.replace(src, dst)


def _random_serial_hex() -> str:
    raw = bytearray(secrets.token_bytes(16))
    raw[0] = (raw[0] & 0x7F) | 0x01
    return "0x" + raw.hex()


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


def _extract_cert_sans(cert_path: Path, openssl_bin: str) -> list[tuple[str, str]]:
    try:
        proc = subprocess.run(
            [openssl_bin, "x509", "-in", str(cert_path), "-noout", "-ext", "subjectAltName"],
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
    for line in proc.stdout.splitlines():
        if "DNS:" not in line and "IP Address:" not in line:
            continue
        for token in line.split(","):
            tok = token.strip()
            if tok.startswith("DNS:"):
                cand = tok
            elif tok.startswith("IP Address:"):
                cand = "IP:" + tok[len("IP Address:") :].strip()
            else:
                continue
            try:
                parsed = validate_san(cand)
            except ValueError:
                continue
            if parsed not in out:
                out.append(parsed)
    return out


def build_hostname_ssl_context(cert_path: Path | str, key_path: Path | str) -> "ssl.SSLContext":
    """Build a hardened TLS 1.2+ server `SSLContext` for a single minted hostname leaf cert."""
    _require_ssl()
    cert_p = Path(cert_path)
    key_p = Path(key_path)
    _check_not_symlink(cert_p, "hostname leaf cert")
    _check_not_symlink(key_p, "hostname leaf key")
    _tighten_key_permissions(key_p)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    with contextlib.suppress(ssl.SSLError):
        ctx.set_ciphers(_TLS12_CIPHERS)
    ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
    return ctx


def mint_hostname_leaf_cert(
    hostname: str,
    *,
    ca_dir: Path | str | None = None,
    valid_days: int = DEFAULT_VALID_DAYS,
    force: bool = False,
    openssl_bin: str | None = None,
) -> dict[str, Any]:
    """Mint (or idempotently reuse) an exact-hostname SAN leaf cert signed by Local Cluster CA.

    Writes `<ca_dir>/hosts/<hostname>.crt` (`0644`) and `<ca_dir>/hosts/<hostname>.key` (`0600`)
    atomically with symlink refusal. MUST be called only at route-registration time, NEVER
    inside TLS SNI handshake callbacks.
    """
    _require_ssl()
    host = validate_route_hostname(hostname)
    if isinstance(valid_days, bool) or not isinstance(valid_days, int) or not (1 <= valid_days <= 3650):
        raise ValueError("valid_days must be an integer between 1 and 3650")

    directory = resolve_ca_dir(ca_dir)
    _check_not_symlink(directory, "CA directory")
    ca_cert = directory / CA_CERT_FILENAME
    ca_key = directory / CA_KEY_FILENAME
    _check_not_symlink(ca_cert, "CA cert")
    _check_not_symlink(ca_key, "CA key")
    if not (ca_cert.is_file() and ca_key.is_file()):
        raise LocalCANotInitializedError(
            f"Local Cluster CA not initialized in {directory}. Run `init_local_cluster_ca()` first."
        )
    _tighten_key_permissions(ca_key)

    hosts_dir = _ensure_private_dir(directory / "hosts", "hosts certificate directory")
    cert_path = hosts_dir / f"{host}.crt"
    key_path = hosts_dir / f"{host}.key"
    _check_not_symlink(cert_path, "hostname leaf cert")
    _check_not_symlink(key_path, "hostname leaf key")

    exe = find_openssl(openssl_bin)

    with _ca_dir_lock(directory):
        current: dict[str, Any] | None = None  # the certificate in use, when it is whole and from this CA
        if not force and cert_path.is_file() and key_path.is_file():
            try:
                _tighten_key_permissions(key_path)
                build_hostname_ssl_context(cert_path, key_path)
                reusable = True
                validity = cert_validity(cert_path, exe) if exe else None
                if exe:
                    # Checked for the time it was made: today's clock can be wrong after a power cut.
                    at_time = ["-attime", str(int(validity[0]) + 1)] if validity else []
                    v_proc = subprocess.run(
                        [exe, "verify", *at_time, "-CAfile", str(ca_cert), str(cert_path)],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        errors="replace",
                        timeout=15.0,
                        shell=False,
                    )
                    sans = _extract_cert_sans(cert_path, exe)
                    reusable = v_proc.returncode == 0 and sans == [("DNS", host)]
                if reusable:
                    fp = fingerprint_pem(cert_path.read_text(encoding="ascii"))
                    current = {
                        "hostname": host,
                        "cert_path": str(cert_path),
                        "key_path": str(key_path),
                        "ca_cert_path": str(ca_cert),
                        "fingerprint_sha256": fp,
                        "fingerprint_display": format_fingerprint(fp),
                        "san_entries": [f"DNS:{host}"],
                        "created": False,
                        "reused": True,
                    }
                    if not needs_renewal(validity):
                        return current
            except (OSError, ValueError, UnicodeDecodeError, ssl.SSLError, LocalCAError):
                pass

        if not exe:
            raise LocalCAError(
                f"Cannot mint hostname certificate for {host}: openssl not found. {INSTALL_OPENSSL_HINT}"
            )

        work: Path | None = None
        try:
            work = Path(tempfile.mkdtemp(prefix=".host-cert-", dir=str(hosts_dir)))
            os.chmod(work, 0o700)
            req_cnf = work / "req.cnf"
            ext_cnf = work / "ext.cnf"
            tmp_key = work / "leaf.key"
            tmp_csr = work / "leaf.csr"
            tmp_crt = work / "leaf.crt"

            req_cnf.write_text(
                "[req]\n"
                "distinguished_name = leaf_dn\n"
                "prompt = no\n"
                "\n"
                "[leaf_dn]\n"
                f"CN = {host}\n"
                "O = PhoneCluster\n",
                encoding="ascii",
            )
            req_common = [
                "-nodes",
                "-keyout", str(tmp_key),
                "-out", str(tmp_csr),
                "-sha256",
                "-config", str(req_cnf),
                "-batch",
            ]
            attempts = (
                ("ec", ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", *req_common]),
                ("rsa", ["req", "-new", "-newkey", "rsa:2048", *req_common]),
            )
            chosen_key_type = "ec"
            errs: list[str] = []
            for key_type, args in attempts:
                for leftover in (tmp_key, tmp_csr):
                    with contextlib.suppress(FileNotFoundError):
                        leftover.unlink()
                proc = _run_openssl(exe, args, work_dir=work, openssl_conf=req_cnf)
                if proc.returncode == 0 and tmp_key.is_file() and tmp_csr.is_file():
                    chosen_key_type = key_type
                    break
                tail = (proc.stderr or proc.stdout or "").strip().splitlines()
                errs.append(tail[-1] if tail else f"exit status {proc.returncode}")
            else:
                raise LocalCAError(f"openssl failed generating leaf CSR for {host}: {'; '.join(errs)}")

            key_usage = (
                "critical,digitalSignature"
                if chosen_key_type == "ec"
                else "critical,digitalSignature,keyEncipherment"
            )
            ext_cnf.write_text(
                "[v3_server]\n"
                "basicConstraints = critical,CA:FALSE\n"
                f"keyUsage = {key_usage}\n"
                "extendedKeyUsage = serverAuth\n"
                "subjectKeyIdentifier = hash\n"
                "authorityKeyIdentifier = keyid,issuer\n"
                "subjectAltName = @alt_names\n"
                "\n"
                "[alt_names]\n"
                f"DNS.1 = {host}\n",
                encoding="ascii",
            )
            sign_args = [
                "x509",
                "-req",
                "-in", str(tmp_csr),
                "-CA", str(ca_cert),
                "-CAkey", str(ca_key),
                "-set_serial", _random_serial_hex(),
                "-out", str(tmp_crt),
                "-days", str(valid_days),
                "-sha256",
                "-extfile", str(ext_cnf),
                "-extensions", "v3_server",
            ]
            proc_sign = _run_openssl(exe, sign_args, work_dir=work, openssl_conf=ext_cnf)
            if proc_sign.returncode != 0 or not tmp_crt.is_file():
                tail = (proc_sign.stderr or proc_sign.stdout or "").strip().splitlines()
                raise LocalCAError(
                    f"openssl failed signing leaf cert for {host}: {tail[-1] if tail else proc_sign.returncode}"
                )

            os.chmod(tmp_key, 0o600)
            os.chmod(tmp_crt, 0o644)

            proc_verify = _run_openssl(
                exe,
                ["verify", "-CAfile", str(ca_cert), str(tmp_crt)],
                work_dir=work,
            )
            if proc_verify.returncode != 0:
                tail = (proc_verify.stderr or proc_verify.stdout or "").strip().splitlines()
                raise LocalCAError(
                    f"Minted cert for {host} failed CA verification: {tail[-1] if tail else 'verify failed'}"
                )

            fp = fingerprint_pem(tmp_crt.read_text(encoding="ascii"))
            build_hostname_ssl_context(tmp_crt, tmp_key)

            _atomic_replace(tmp_key, key_path, "hostname leaf key")
            _atomic_replace(tmp_crt, cert_path, "hostname leaf cert")

            return {
                "hostname": host,
                "cert_path": str(cert_path),
                "key_path": str(key_path),
                "ca_cert_path": str(ca_cert),
                "fingerprint_sha256": fp,
                "fingerprint_display": format_fingerprint(fp),
                "san_entries": [f"DNS:{host}"],
                "created": True,
                "reused": False,
            }
        except (LocalCAError, OSError, ValueError, ssl.SSLError, subprocess.SubprocessError) as exc:
            if current is not None:  # for example a wrong clock or a full disk: a later start tries again
                LOG.warning("The certificate of %s should be renewed, but: %s", host, exc)
                return current
            if isinstance(exc, LocalCAError):
                raise
            raise LocalCAError(f"Failed minting hostname leaf certificate for {host}: {exc}") from exc
        finally:
            if work is not None:
                shutil.rmtree(work, ignore_errors=True)


# ---------------------------------------------------------------------------
# SNI-DoS-safe route table & SSLContext router
# ---------------------------------------------------------------------------

@dataclass
class _RegisteredRoute:
    route: HostnameRoute
    ssl_context: Any
    allowlist: SourceAllowlist | None
    cert_path: str
    key_path: str
    fingerprint_sha256: str


class HostnameHTTPSRouter:
    """Thread-safe route registry and SNI-DoS-safe TLS certificate selector."""

    def __init__(
        self,
        *,
        ca_dir: Path | str | None = None,
        auto_init_ca: bool = False,
        valid_days: int = DEFAULT_VALID_DAYS,
        openssl_bin: str | None = None,
    ) -> None:
        self._ca_dir: Path | None = Path(ca_dir) if ca_dir is not None else None
        self._auto_init_ca = bool(auto_init_ca)
        self._valid_days = int(valid_days)
        self._openssl_bin = openssl_bin
        self._lock = threading.RLock()
        self._routes: dict[str, _RegisteredRoute] = {}
        self._sni_by_sock: dict[int, str] = {}
        self.unrecognized_sni_count = 0

    @property
    def ca_dir(self) -> Path:
        return resolve_ca_dir(self._ca_dir)

    def register_route(self, route: HostnameRoute, *, force_cert: bool = False) -> dict[str, Any]:
        """Validate `route`, mint its exact-hostname leaf cert, and insert it into the route table.

        A name that is already served keeps its certificate when a new one cannot be made, so that the
        route's other settings (login, `allow_from`, target) still take effect.
        """
        if not isinstance(route, HostnameRoute):
            raise ValueError("route must be a HostnameRoute instance")
        if self._auto_init_ca:
            ca_path = resolve_ca_dir(self._ca_dir)
            if not ((ca_path / CA_CERT_FILENAME).is_file() and (ca_path / CA_KEY_FILENAME).is_file()):
                init_local_cluster_ca(ca_dir=ca_path, openssl_bin=self._openssl_bin)

        try:
            minted = mint_hostname_leaf_cert(
                route.hostname,
                ca_dir=self._ca_dir,
                valid_days=self._valid_days,
                force=force_cert,
                openssl_bin=self._openssl_bin,
            )
            ctx = build_hostname_ssl_context(minted["cert_path"], minted["key_path"])
        except (LocalCAError, OSError, subprocess.SubprocessError) as exc:
            with self._lock:
                served = self._routes.get(route.hostname)
            if served is None or force_cert:
                raise
            LOG.warning("%s keeps its current certificate: %s", route.hostname, exc)
            ctx = served.ssl_context
            minted = {"cert_path": served.cert_path, "key_path": served.key_path,
                      "fingerprint_sha256": served.fingerprint_sha256, "created": False}
        allowlist = (
            SourceAllowlist(route.allow_from, field_name="hostname_route.allow_from")
            if route.allow_from
            else None
        )
        entry = _RegisteredRoute(
            route=route,
            ssl_context=ctx,
            allowlist=allowlist,
            cert_path=minted["cert_path"],
            key_path=minted["key_path"],
            fingerprint_sha256=minted["fingerprint_sha256"],
        )
        with self._lock:
            self._routes[route.hostname] = entry

        warning = forward_auth_warning_for_app(route.app_name) if route.require_cluster_login else None
        return {
            **route.to_dict(),
            "cert_path": minted["cert_path"],
            "key_path": minted["key_path"],
            "fingerprint_sha256": minted["fingerprint_sha256"],
            "cert_created": minted["created"],
            "warning": warning,
        }

    def renew_certificate(self, hostname: str) -> bool:
        """Replace the certificate of a served name when it ends soon. Returns whether there is a new one."""
        before = self.lookup_entry(hostname)
        exe = find_openssl(self._openssl_bin)
        if before is None or not exe or not needs_renewal(cert_validity(before.cert_path, exe)):
            return False
        minted = mint_hostname_leaf_cert(hostname, ca_dir=self._ca_dir, valid_days=self._valid_days, openssl_bin=exe)
        if minted["fingerprint_sha256"] == before.fingerprint_sha256:
            return False
        ctx = build_hostname_ssl_context(minted["cert_path"], minted["key_path"])
        with self._lock:
            entry = self._routes.get(hostname)
            if entry is None:
                return False  # removed meanwhile
            self._routes[hostname] = replace(entry, ssl_context=ctx, cert_path=minted["cert_path"],
                                             key_path=minted["key_path"], fingerprint_sha256=minted["fingerprint_sha256"])
        return True

    def unregister_route(self, hostname: str) -> bool:
        """Remove a route from the in-memory router table (returns True if present)."""
        clean = validate_route_hostname(hostname)
        with self._lock:
            return self._routes.pop(clean, None) is not None

    def hostnames(self) -> list[str]:
        with self._lock:
            return list(self._routes)

    def get_route(self, hostname: str) -> tuple[HostnameRoute, "ssl.SSLContext"] | None:
        """Return `(HostnameRoute, SSLContext)` for a registered enabled hostname, or None."""
        entry = self.lookup_entry(hostname)
        if entry is None:
            return None
        return entry.route, entry.ssl_context

    def lookup_entry(self, hostname: str) -> _RegisteredRoute | None:
        raw = str(hostname or "").strip().lower().rstrip(".")
        if not raw or len(raw) > 253:
            return None
        with self._lock:
            entry = self._routes.get(raw)
            if entry is None or not entry.route.enabled:
                return None
            return entry

    def list_routes(self) -> list[dict[str, Any]]:
        with self._lock:
            entries = list(self._routes.values())
        out: list[dict[str, Any]] = []
        for entry in entries:
            warn = (
                forward_auth_warning_for_app(entry.route.app_name)
                if entry.route.require_cluster_login
                else None
            )
            out.append(
                {
                    **entry.route.to_dict(),
                    "cert_path": entry.cert_path,
                    "fingerprint_sha256": entry.fingerprint_sha256,
                    "warning": warn,
                }
            )
        return out

    def sni_callback(
        self,
        ssl_sock: Any,
        server_name: str | None,
        _ssl_ctx: Any,
    ) -> int | None:
        """SNI-DoS-safe TLS callback: serves ONLY pre-registered hostnames, never touches disk."""
        if not server_name or not isinstance(server_name, str) or len(server_name) > 253:
            with self._lock:
                self.unrecognized_sni_count += 1
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
        norm = server_name.strip().lower().rstrip(".")
        with self._lock:
            entry = self._routes.get(norm)
            if entry is None or not entry.route.enabled:
                self.unrecognized_sni_count += 1
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            ssl_sock.context = entry.ssl_context
            self._sni_by_sock[id(ssl_sock)] = norm
        return None

    def pop_negotiated_sni(self, ssl_sock: Any) -> str:
        with self._lock:
            return self._sni_by_sock.pop(id(ssl_sock), "")

    def build_listener_ssl_context(self) -> "ssl.SSLContext":
        """Build the base listener `SSLContext` delegating certificate selection to `sni_callback`."""
        _require_ssl()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        with contextlib.suppress(ssl.SSLError):
            ctx.set_ciphers(_TLS12_CIPHERS)
        ctx.sni_callback = self.sni_callback
        return ctx


# ---------------------------------------------------------------------------
# Streaming HTTP/1.1 & WebSocket helpers (bounded RAM, 64 KiB chunks)
# ---------------------------------------------------------------------------

class _HttpProtocolError(Exception):
    def __init__(self, status: int, reason: str, detail: str = "") -> None:
        super().__init__(detail or reason)
        self.status = int(status)
        self.reason = reason
        self.detail = detail or reason


class _BufferedSocketReader:
    """Bounded streaming reader over a blocking socket with leftover bytes from header parsing.

    `writer` is the destination of the streamed bytes, flushed before each blocking receive.
    """

    def __init__(self, sock: socket.socket, initial: bytes = b"", *, writer: CoalescingWriter | None = None) -> None:
        self._sock = sock
        self._buf = bytearray(initial)
        self._writer = writer
        self._scratch: memoryview | None = None

    def remaining_buffered(self) -> bytes:
        data = bytes(self._buf)
        self._buf.clear()
        return data

    def _recv(self, limit: int = STREAM_CHUNK_BYTES) -> memoryview:
        """Receive up to `limit` bytes. The view is only valid until the next call."""
        if self._writer is not None:
            self._writer.flush()
        limit = min(limit, STREAM_CHUNK_BYTES)
        if self._scratch is None or len(self._scratch) < limit:
            self._scratch = memoryview(bytearray(limit))
        return self._scratch[: self._sock.recv_into(self._scratch, limit)]

    def read_line(self, *, max_len: int = 8192) -> bytes:
        while True:
            idx = self._buf.find(b"\r\n", 0, max_len + 2)
            if idx != -1:
                line = bytes(self._buf[: idx + 2])
                del self._buf[: idx + 2]
                return line
            if len(self._buf) > max_len + 1:
                raise _HttpProtocolError(400, "Bad Request", "HTTP framing line exceeds limit")
            chunk = self._recv()
            if not chunk:
                return b""
            self._buf += chunk

    def read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._recv(n - len(self._buf))
            if not chunk:
                break
            self._buf += chunk
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def stream_exact_to(self, n: int, dst: socket.socket | CoalescingWriter) -> int:
        remaining = int(n)
        while remaining > 0:
            if self._buf:
                take = min(remaining, STREAM_CHUNK_BYTES, len(self._buf))
                with memoryview(self._buf) as view, view[:take] as piece:
                    dst.sendall(piece)
                del self._buf[:take]
            else:
                piece = self._recv(remaining)
                take = len(piece)
                if not take:
                    raise _HttpProtocolError(400, "Bad Request", "Unexpected EOF in HTTP body")
                dst.sendall(piece)
            remaining -= take
        return int(n)

    def stream_until_eof_to(self, dst: socket.socket | CoalescingWriter) -> int:
        sent_total = 0
        if self._buf:
            sent_total = self.stream_exact_to(len(self._buf), dst)
        while True:
            chunk = self._recv()
            if not chunk:
                return sent_total
            dst.sendall(chunk)
            sent_total += len(chunk)


def _read_http_head(
    sock: socket.socket, *, max_bytes: int = MAX_HTTP_HEADER_BYTES, initial: bytes = b"", within_sec: float = 0.0
) -> tuple[bytes, bytes]:
    """Read one header block. With `within_sec` all of it must arrive in that time, not only the next byte."""
    deadline = time.monotonic() + within_sec
    buf = bytearray(initial)
    while True:
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            end = idx + 4
            return bytes(buf[:end]), bytes(buf[end:])
        if len(buf) >= max_bytes:
            raise _HttpProtocolError(431, "Request Header Fields Too Large")
        if within_sec:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _HttpProtocolError(408, "Request Timeout", "The request headers took too long")
            sock.settimeout(remaining)
        chunk = sock.recv(min(STREAM_CHUNK_BYTES, max_bytes - len(buf) + 1))
        if not chunk:
            if not buf:
                return b"", b""
            raise _HttpProtocolError(400, "Bad Request", "Incomplete HTTP header block")
        buf.extend(chunk)
        if len(buf) > max_bytes and buf.find(b"\r\n\r\n") == -1:
            raise _HttpProtocolError(431, "Request Header Fields Too Large")


def _parse_host_header(raw_host: str) -> str:
    raw = raw_host.strip()
    if not raw or any(c.isspace() or ord(c) < 32 or ord(c) >= 127 or c in "@/\\?#;'\"" for c in raw):
        raise _HttpProtocolError(400, "Bad Request", "Malformed Host header")
    if raw.startswith("[") or raw.count(":") > 1:
        raise _HttpProtocolError(400, "Bad Request", "IPv6 literal Host header rejected for hostname route")
    if ":" in raw:
        host_part, port_part = raw.rsplit(":", 1)
        if not host_part or not _ASCII_PORT_RE.fullmatch(port_part):
            raise _HttpProtocolError(400, "Bad Request", "Malformed port in Host header")
        p_num = int(port_part)
        if not (1 <= p_num <= 65535):
            raise _HttpProtocolError(400, "Bad Request", "Invalid port in Host header")
    else:
        host_part = raw
    norm = host_part.strip().lower().rstrip(".")
    if not norm or len(norm) > 253:
        raise _HttpProtocolError(400, "Bad Request", "Empty Host header")
    return norm


def _parse_request_head(head_bytes: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    raw_lines = head_bytes[:-4].split(b"\r\n")
    if not raw_lines:
        raise _HttpProtocolError(400, "Bad Request", "Empty request")
    try:
        req_line = raw_lines[0].decode("ascii", errors="strict")
    except UnicodeDecodeError as exc:
        raise _HttpProtocolError(400, "Bad Request", "Non-ASCII request line") from exc
    if "\r" in req_line or "\n" in req_line:
        raise _HttpProtocolError(400, "Bad Request", "Bare CR/LF in request line")
    parts = req_line.split(" ")
    if len(parts) != 3:
        raise _HttpProtocolError(400, "Bad Request", "Malformed HTTP request line")
    method, target, version = parts
    if not _HTTP_METHOD_RE.fullmatch(method):
        raise _HttpProtocolError(400, "Bad Request", "Invalid HTTP method")
    if version not in {"HTTP/1.1", "HTTP/1.0"}:
        raise _HttpProtocolError(505, "HTTP Version Not Supported")
    if not target or (not target.startswith("/") and not (method == "OPTIONS" and target == "*")):
        raise _HttpProtocolError(400, "Bad Request", "Only origin-form request targets are allowed")
    if _BAD_TARGET_CHAR_RE.search(target):
        raise _HttpProtocolError(400, "Bad Request", "Invalid characters in request target")

    headers: list[tuple[str, str]] = []
    for raw_hdr in raw_lines[1:]:
        if not raw_hdr:
            continue
        if raw_hdr[0:1] in (b" ", b"\t"):
            raise _HttpProtocolError(400, "Bad Request", "Obsolete header folding rejected")
        if b":" not in raw_hdr:
            raise _HttpProtocolError(400, "Bad Request", "Malformed HTTP header line")
        raw_name, raw_val = raw_hdr.split(b":", 1)
        try:
            name = raw_name.decode("ascii", errors="strict")
            val = raw_val.decode("latin-1", errors="strict").strip(" \t")
        except UnicodeDecodeError as exc:
            raise _HttpProtocolError(400, "Bad Request", "Invalid header name encoding") from exc
        if not _HTTP_HEADER_NAME_RE.fullmatch(name):
            raise _HttpProtocolError(400, "Bad Request", "Invalid HTTP header name")
        if BAD_HEADER_CHAR_RE.search(val):
            raise _HttpProtocolError(400, "Bad Request", "Control character in HTTP header value")
        headers.append((name, val))
    return method, target, version, headers


def _parse_response_head(head_bytes: bytes) -> tuple[str, int, str, list[tuple[str, str]]]:
    raw_lines = head_bytes[:-4].split(b"\r\n")
    if not raw_lines:
        raise _HttpProtocolError(502, "Bad Gateway", "Empty upstream response")
    try:
        status_line = raw_lines[0].decode("latin-1", errors="strict")
    except UnicodeDecodeError as exc:
        raise _HttpProtocolError(502, "Bad Gateway", "Malformed upstream status line") from exc
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1."):
        raise _HttpProtocolError(502, "Bad Gateway", "Invalid upstream HTTP status line")
    if not re.fullmatch(r"^[0-9]{3}$", parts[1]):
        raise _HttpProtocolError(502, "Bad Gateway", "Invalid upstream status code")
    version = parts[0]
    status_code = int(parts[1])
    reason = parts[2] if len(parts) == 3 else ""

    headers: list[tuple[str, str]] = []
    for raw_hdr in raw_lines[1:]:
        if not raw_hdr or b":" not in raw_hdr:
            continue
        raw_name, raw_val = raw_hdr.split(b":", 1)
        try:
            name = raw_name.decode("ascii", errors="strict").strip()
            val = raw_val.decode("latin-1", errors="strict").strip(" \t")
        except UnicodeDecodeError:
            continue
        if name and _HTTP_HEADER_NAME_RE.fullmatch(name):
            headers.append((name, val))
    return version, status_code, reason, headers


def _parse_body_framing(
    headers: list[tuple[str, str]],
    *,
    is_request: bool,
) -> tuple[int | None, bool]:
    """Return `(content_length, is_chunked)` while rejecting CL+TE smuggling."""
    cl_vals = [v.strip() for k, v in headers if k.lower() == "content-length"]
    te_vals = [v.strip() for k, v in headers if k.lower() == "transfer-encoding" and v.strip()]

    if cl_vals and te_vals:
        code = 400 if is_request else 502
        raise _HttpProtocolError(code, "Bad Request" if is_request else "Bad Gateway", "Conflicting CL and TE")

    if te_vals:
        tokens: list[str] = []
        for raw_te in te_vals:
            for tok in raw_te.split(","):
                t = tok.strip().lower()
                if t:
                    tokens.append(t)
        if tokens != ["chunked"]:
            code = 501 if is_request else 502
            raise _HttpProtocolError(code, "Not Implemented" if is_request else "Bad Gateway", "Unsupported TE")
        return None, True

    if cl_vals:
        parsed_lengths: set[int] = set()
        for raw_cl in cl_vals:
            if not _ASCII_UINT_RE.fullmatch(raw_cl):
                code = 400 if is_request else 502
                raise _HttpProtocolError(code, "Bad Request" if is_request else "Bad Gateway", "Invalid CL")
            parsed_lengths.add(int(raw_cl))
        if len(parsed_lengths) != 1:
            code = 400 if is_request else 502
            raise _HttpProtocolError(code, "Bad Request" if is_request else "Bad Gateway", "Mismatched CL")
        return next(iter(parsed_lengths)), False

    return (0 if is_request else None), False


def _stream_chunked_body(reader: _BufferedSocketReader, dst_sock: socket.socket | CoalescingWriter) -> int:
    """Stream an RFC 9112 chunked body in <= 64 KiB slices without buffering whole chunks."""
    total = 0
    while True:
        size_line = reader.read_line(max_len=4096)
        if not size_line:
            raise _HttpProtocolError(400, "Bad Request", "Unexpected EOF in chunked stream")
        raw_size = size_line[:-2].split(b";", 1)[0].strip()
        if not raw_size or not _HEX_CHUNK_RE.fullmatch(raw_size):
            raise _HttpProtocolError(400, "Bad Request", "Malformed chunked size")
        chunk_len = int(raw_size, 16)
        # Written anew, without chunk extensions: apps disagree about where a strange one ends.
        size_line = b"%x\r\n" % chunk_len
        dst_sock.sendall(size_line)
        total += len(size_line)
        if chunk_len == 0:
            trailer_total = 0
            while True:
                tline = reader.read_line(max_len=4096)
                if not tline:
                    raise _HttpProtocolError(400, "Bad Request", "Unexpected EOF in chunked trailers")
                trailer_total += len(tline)
                if trailer_total > MAX_HTTP_HEADER_BYTES:
                    raise _HttpProtocolError(431, "Request Header Fields Too Large")
                if tline != b"\r\n":
                    name, colon, value = tline[:-2].decode("latin-1").partition(":")
                    if not colon or not _HTTP_HEADER_NAME_RE.fullmatch(name) or BAD_HEADER_CHAR_RE.search(value):
                        raise _HttpProtocolError(400, "Bad Request", "Malformed chunked trailer")
                    if name.lower().replace("_", "-") in _DROPPED_TRAILERS:
                        continue
                dst_sock.sendall(tline)
                total += len(tline)
                if tline == b"\r\n":
                    return total
        total += reader.stream_exact_to(chunk_len, dst_sock)
        crlf = reader.read_exact(2)
        if crlf != b"\r\n":
            raise _HttpProtocolError(400, "Bad Request", "Missing CRLF after chunk payload")
        dst_sock.sendall(crlf)
        total += 2


def _connection_tokens(headers: list[tuple[str, str]]) -> set[str]:
    return {
        tok.strip().lower()
        for k, v in headers
        if k.lower() == "connection"
        for tok in v.split(",")
        if tok.strip()
    }


def _is_websocket_upgrade_request(headers: list[tuple[str, str]]) -> bool:
    has_ws = any(v.strip().lower() == "websocket" for k, v in headers if k.lower() == "upgrade")
    return has_ws and "upgrade" in _connection_tokens(headers)


def _build_forwarded_request_head(
    method: str,
    target: str,
    headers: list[tuple[str, str]],
    *,
    client_ip: str,
    raw_host: str,
    is_websocket: bool,
    strip_auth_cookie: bool,
) -> bytes:
    """Strip client-spoofed proxy headers and emit authoritative forwarding headers."""
    conn_extra_strip = _connection_tokens(headers) - _FRAMING_HEADERS

    lines = [f"{method} {target} HTTP/1.1"]
    for name, val in headers:
        low = name.lower()
        if low.replace("_", "-") in _STRIPPED_PROXY_HEADERS:  # many apps read X_Real_IP as X-Real-IP
            continue
        if low in _HOP_BY_HOP_HEADERS:
            continue
        if low in conn_extra_strip:
            continue
        if strip_auth_cookie and low == "cookie":
            cleaned_cookie = strip_auth_cookie_from_header(val)
            if not cleaned_cookie:
                continue
            val = cleaned_cookie
        lines.append(f"{name}: {val}")

    if is_websocket:
        lines.append("Connection: Upgrade")
        lines.append("Upgrade: websocket")
    else:
        lines.append("Connection: close")

    lines.append(f"X-Forwarded-For: {client_ip}")
    lines.append("X-Forwarded-Proto: https")
    lines.append(f"X-Forwarded-Host: {raw_host}")
    lines.append(f"X-Real-IP: {client_ip}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def _build_forwarded_response_head(
    version: str,
    status_code: int,
    reason: str,
    headers: list[tuple[str, str]],
    *,
    keep_alive_sec: float = 0.0,
) -> bytes:
    conn_extra_strip = _connection_tokens(headers) - _FRAMING_HEADERS
    if keep_alive_sec:
        version = "HTTP/1.1"  # an app that answers in HTTP/1.0 does not decide about the browser's connection
    status_line = f"{version} {status_code}" + (f" {reason}" if reason else "")
    lines = [status_line]
    for name, val in headers:
        low = name.lower()
        if low in _HOP_BY_HOP_HEADERS or low in conn_extra_strip:
            continue
        lines.append(f"{name}: {val}")
    if keep_alive_sec:
        lines.append("Connection: keep-alive")
        lines.append(f"Keep-Alive: timeout={int(keep_alive_sec)}")
    else:
        lines.append("Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def _send_simple_response(
    sock: socket.socket,
    status: int,
    reason: str,
    body: bytes,
    *,
    headers: tuple[tuple[str, str], ...] = (),
) -> None:
    hdr_lines = [f"HTTP/1.1 {status} {reason}"]
    has_ct = False
    for k, v in headers:
        if k.lower() in {"content-length", "connection"}:
            continue
        if k.lower() == "content-type":
            has_ct = True
        hdr_lines.append(f"{k}: {v}")
    if not has_ct:
        hdr_lines.append("Content-Type: text/plain; charset=utf-8")
    hdr_lines.append(f"Content-Length: {len(body)}")
    hdr_lines.append("Connection: close")
    payload = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("latin-1") + body
    with contextlib.suppress(OSError):
        sock.sendall(payload)


def _graceful_close(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_WR)
        sock.settimeout(0.2)
        sock.recv(1024)
    with contextlib.suppress(OSError):
        sock.close()


def _open_listen_socket(bind_host: str, *, dual_stack: bool) -> socket.socket:
    bind_h = normalize_host(bind_host) or "0.0.0.0"
    fam = socket.AF_INET6 if ":" in bind_h else socket.AF_INET
    sock = socket.socket(fam, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6 and dual_stack and hasattr(socket, "IPV6_V6ONLY"):
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except OSError:
        sock.close()
        raise
    return sock


def _relay_bidirectional(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    *,
    initial_to_upstream: bytes = b"",
    initial_to_client: bytes = b"",
    idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
    stop_event: threading.Event | None = None,
) -> tuple[int, int]:
    """Bidirectional non-blocking `selectors` relay safe for `ssl.SSLSocket`.

    It waits without polling: after setting `stop_event`, shut both sockets down to wake it.
    """
    client_sock.setblocking(False)
    upstream_sock.setblocking(False)
    sel = RelaySelector()
    ssl_want_read = (ssl.SSLWantReadError,) if ssl is not None else ()
    ssl_want_write = (ssl.SSLWantWriteError,) if ssl is not None else ()
    ssl_eof_err = (ssl.SSLEOFError,) if ssl is not None else ()
    is_tls = {
        client_sock: ssl is not None and isinstance(client_sock, ssl.SSLSocket),
        upstream_sock: ssl is not None and isinstance(upstream_sock, ssl.SSLSocket),
    }
    peer = {client_sock: upstream_sock, upstream_sock: client_sock}
    out_buf = {
        client_sock: bytearray(initial_to_client),
        upstream_sock: bytearray(initial_to_upstream),
    }
    eof_from = {client_sock: False, upstream_sock: False}
    shut_wr = {client_sock: False, upstream_sock: False}
    ssl_read_needs_write = {client_sock: False, upstream_sock: False}
    ssl_write_needs_read = {client_sock: False, upstream_sock: False}
    max_buf = 64 * 1024
    idle_to = max(2.0, float(idle_timeout_sec))
    last_act = time.monotonic()
    bytes_in = 0
    bytes_out = 0

    def _mark_eof(src: socket.socket) -> None:
        eof_from[src] = True
        other_s = peer[src]
        if not out_buf[other_s] and not shut_wr[other_s]:
            shut_wr[other_s] = True
            _shutdown(other_s, socket.SHUT_WR)

    def _flush(dst: socket.socket) -> bool:
        """Send what `dst` accepts right now. Returns True when the connection must end."""
        nonlocal bytes_in, bytes_out
        try:
            sent = dst.send(out_buf[dst])
        except ssl_want_write:
            ssl_write_needs_read[dst] = False
            return False
        except ssl_want_read:
            ssl_write_needs_read[dst] = True
            return False
        except (BlockingIOError, InterruptedError):
            return False
        except OSError:
            return True
        if sent > 0:
            ssl_write_needs_read[dst] = False
            del out_buf[dst][:sent]
            if dst is upstream_sock:
                bytes_out += sent
            else:
                bytes_in += sent
        if not out_buf[dst] and eof_from[peer[dst]] and not shut_wr[dst]:
            shut_wr[dst] = True
            _shutdown(dst, socket.SHUT_WR)
        return False

    def _forward(dst: socket.socket, chunk: bytes) -> bool:
        """Queue `chunk`, and send it at once when nothing older is waiting."""
        was_empty = not out_buf[dst]
        out_buf[dst].extend(chunk)
        return was_empty and _flush(dst)

    try:
        while stop_event is None or not stop_event.is_set():
            if (
                (eof_from[client_sock] and not out_buf[upstream_sock])
                and (eof_from[upstream_sock] and not out_buf[client_sock])
            ):
                break

            abort = False
            for s in (client_sock, upstream_sock):
                if (
                    is_tls[s]
                    and not eof_from[s]
                    and len(out_buf[peer[s]]) < max_buf
                    and s.pending() > 0  # type: ignore[attr-defined]
                ):
                    while (
                        not eof_from[s]
                        and len(out_buf[peer[s]]) < max_buf
                        and s.pending() > 0  # type: ignore[attr-defined]
                    ):
                        try:
                            chunk = s.recv(STREAM_CHUNK_BYTES)
                        except ssl_want_read:
                            ssl_read_needs_write[s] = False
                            break
                        except ssl_want_write:
                            ssl_read_needs_write[s] = True
                            break
                        except ssl_eof_err:
                            _mark_eof(s)
                            break
                        except (BlockingIOError, InterruptedError):
                            break
                        except OSError:
                            abort = True
                            break
                        if not chunk:
                            _mark_eof(s)
                            break
                        ssl_read_needs_write[s] = False
                        last_act = time.monotonic()
                        if _forward(peer[s], chunk):
                            abort = True
                            break
            if abort:
                break

            for s in (client_sock, upstream_sock):
                mask = 0
                if not eof_from[s] and len(out_buf[peer[s]]) < max_buf:
                    mask |= selectors.EVENT_WRITE if ssl_read_needs_write[s] else selectors.EVENT_READ
                if out_buf[s]:
                    mask |= selectors.EVENT_READ if ssl_write_needs_read[s] else selectors.EVENT_WRITE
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
                break

            rem_idle = idle_to - (time.monotonic() - last_act)
            if rem_idle <= 0.0:
                break
            events = sel.select(timeout=rem_idle)
            if not events:
                continue
            last_act = time.monotonic()

            for key, mask in events:
                s: socket.socket = key.fileobj  # type: ignore[assignment]
                other = peer[s]
                write_ready = bool(out_buf[s]) and (
                    bool(mask & selectors.EVENT_READ)
                    if ssl_write_needs_read[s]
                    else bool(mask & selectors.EVENT_WRITE)
                )
                if write_ready and _flush(s):
                    abort = True
                    break

                read_ready = (
                    not eof_from[s]
                    and len(out_buf[other]) < max_buf
                    and (
                        bool(mask & selectors.EVENT_WRITE)
                        if ssl_read_needs_write[s]
                        else bool(mask & selectors.EVENT_READ)
                    )
                )
                if read_ready:
                    try:
                        chunk = s.recv(STREAM_CHUNK_BYTES)
                    except ssl_want_read:
                        ssl_read_needs_write[s] = False
                        continue
                    except ssl_want_write:
                        ssl_read_needs_write[s] = True
                        continue
                    except ssl_eof_err:
                        _mark_eof(s)
                        continue
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        abort = True
                        break
                    if not chunk:
                        _mark_eof(s)
                    else:
                        ssl_read_needs_write[s] = False
                        if _forward(other, chunk):
                            abort = True
                            break
            if abort:
                break
    finally:
        sel.close()
    return bytes_in, bytes_out


# ---------------------------------------------------------------------------
# Shared HTTPS Hostname Reverse Proxy Server (default port 9443)
# ---------------------------------------------------------------------------

class HostnameHTTPSServer:
    """Shared non-root HTTPS hostname reverse proxy with SNI routing, streaming, WebSocket,
    per-route `allow_from`, and optional isolated per-host forward-auth.
    """

    def __init__(
        self,
        router: HostnameHTTPSRouter,
        *,
        bind_host: str = "0.0.0.0",
        listen_port: int = DEFAULT_HOSTNAME_HTTPS_PORT,
        dual_stack: bool = False,
        forward_auth: ForwardAuthManager | None = None,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        tls_handshake_timeout: float = DEFAULT_TLS_HANDSHAKE_TIMEOUT_SEC,
        upstream_timeout_sec: float = DEFAULT_UPSTREAM_TIMEOUT_SEC,
        idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
        keep_alive_sec: float = DEFAULT_KEEP_ALIVE_SEC,
    ) -> None:
        if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not (0 <= listen_port <= 65535):
            raise ValueError(f"listen_port must be 0..65535 (got {listen_port!r})")
        self.router = router
        self.bind_host = validate_host(bind_host) if str(bind_host or "").strip() else "0.0.0.0"
        self.listen_port = int(listen_port)
        self._dual_stack = bool(dual_stack)
        self._forward_auth = forward_auth
        self._max_connections = max(1, int(max_connections))
        self._tls_handshake_timeout = max(0.5, float(tls_handshake_timeout))
        self._upstream_timeout = max(0.5, float(upstream_timeout_sec))
        self._idle_timeout = max(2.0, float(idle_timeout_sec))
        self._keep_alive = max(0.0, float(keep_alive_sec))  # 0: one request per connection

        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._sem = threading.BoundedSemaphore(self._max_connections)
        # One device must not take every connection away from the others.
        self._max_per_client = max(1, self._max_connections * 3 // 4)
        self._per_client: dict[str, int] = {}
        self._sock: socket.socket | None = None
        self._ssl_ctx: Any = None
        self._accept_thread: threading.Thread | None = None
        # Sockets of open websocket relays and of browsers between two requests: stop() wakes them.
        self._waiting: set[socket.socket] = set()
        self._websockets: dict[socket.socket, tuple[str, socket.socket]] = {}  # browser -> (hostname, app)

        self.bound_port = self.listen_port
        self.active_connections = 0
        self.total_connections = 0
        self.rejected_connections = 0
        self.denied_connections = 0
        self.misdirected_requests = 0
        self.websocket_upgrades = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.last_error = ""

    @property
    def is_running(self) -> bool:
        return self._sock is not None and not self._stop.is_set()

    def set_forward_auth(self, forward_auth: ForwardAuthManager) -> None:
        """Use another login manager from the next request on."""
        self._forward_auth = forward_auth

    def close_websockets(self, hostname: str) -> None:
        """End the open websockets of one name. Unlike requests, they are checked only when they start."""
        with self._lock:
            socks = [s for client, (name, app) in self._websockets.items() if name == hostname for s in (client, app)]
        for s in socks:
            _shutdown(s, socket.SHUT_RDWR)

    def register_route(self, route: HostnameRoute, *, force_cert: bool = False) -> dict[str, Any]:
        return self.router.register_route(route, force_cert=force_cert)

    def unregister_route(self, hostname: str) -> bool:
        return self.router.unregister_route(hostname)

    def start(self) -> None:
        self._ssl_ctx = self.router.build_listener_ssl_context()
        sock = _open_listen_socket(self.bind_host, dual_stack=self._dual_stack)
        try:
            sock.bind((self.bind_host, self.listen_port))
            sock.listen(min(128, max(16, self._max_connections)))
            sock.settimeout(_LISTEN_POLL_SEC)
        except OSError:
            sock.close()
            raise
        self._sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._stop.clear()
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name=f"hostname-https-{self.bound_port}",
            daemon=True,
        )
        self._accept_thread.start()

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            _shutdown(sock, socket.SHUT_RDWR)  # wakes accept()
        with self._lock:
            waiting = list(self._waiting)
        for s in waiting:
            _shutdown(s, socket.SHUT_RDWR)
        t = self._accept_thread
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                return
            try:
                client, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set() or _listener_is_gone(exc):
                    return
                with self._lock:
                    self.last_error = str(exc)[:180]
                self._stop.wait(_ACCEPT_RETRY_SEC)
                continue
            client_ip = self._canonical_client_ip(addr)
            with self._lock:
                full = (self._per_client.get(client_ip, 0) >= self._max_per_client
                        and not is_loopback_or_unspecified_host(client_ip))
            if full or not self._sem.acquire(blocking=False):
                with self._lock:
                    self.rejected_connections += 1
                with contextlib.suppress(OSError):
                    client.close()
                continue
            with self._lock:
                self._per_client[client_ip] = self._per_client.get(client_ip, 0) + 1
                self.active_connections += 1
                self.total_connections += 1
            try:
                t = threading.Thread(target=self._handle_conn, args=(client, addr, client_ip), daemon=True)
                t.start()
            except RuntimeError as exc:
                with self._lock:
                    self.active_connections = max(0, self.active_connections - 1)
                    self.rejected_connections += 1
                    self.last_error = str(exc)[:180]
                    self._forget_client_locked(client_ip)
                with contextlib.suppress(OSError):
                    client.close()
                self._sem.release()

    def _forget_client_locked(self, client_ip: str) -> None:
        left = self._per_client.get(client_ip, 0) - 1
        if left > 0:
            self._per_client[client_ip] = left
        else:
            self._per_client.pop(client_ip, None)

    @staticmethod
    def _canonical_client_ip(addr: Any) -> str:
        raw = str(addr[0] if isinstance(addr, tuple) and addr else addr or "")
        return normalize_host(raw.split("%", 1)[0]) or raw

    def _open_upstream(self, route: HostnameRoute) -> socket.socket:
        raw_up = socket.create_connection((route.target_host, route.target_port), timeout=self._upstream_timeout)
        if not route.target_tls:
            return raw_up
        _require_ssl()
        try:
            up_ctx = ssl.create_default_context()
            ca_cert = self.router.ca_dir / CA_CERT_FILENAME
            if ca_cert.is_file():
                up_ctx.load_verify_locations(cafile=str(ca_cert))
            return up_ctx.wrap_socket(raw_up, server_hostname=route.target_host)
        except BaseException:
            with contextlib.suppress(OSError):
                raw_up.close()
            raise

    def _handle_conn(self, client: socket.socket, addr: Any, client_ip: str) -> None:
        tls_sock: socket.socket | None = None
        negotiated_sni = ""
        try:
            client.settimeout(self._tls_handshake_timeout)
            with contextlib.suppress(OSError):
                client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            tls_sock = self._ssl_ctx.wrap_socket(
                client, server_side=True, do_handshake_on_connect=False
            )
            try:
                tls_sock.do_handshake()
            except (ssl.SSLError, OSError, ValueError) as exc:
                with self._lock:
                    self.last_error = f"TLS handshake failed: {exc}"[:180]
                return
            finally:
                negotiated_sni = self.router.pop_negotiated_sni(tls_sock)

            received = b""
            while self._serve_request(tls_sock, addr, negotiated_sni, received):
                received = self._wait_for_next_request(tls_sock)
                if not received:
                    return
        except OSError as exc:
            with self._lock:
                self.last_error = str(exc)[:180]
        finally:
            with contextlib.suppress(OSError):
                (tls_sock if tls_sock is not None else client).close()
            with self._lock:
                self.active_connections = max(0, self.active_connections - 1)
                self._forget_client_locked(client_ip)
            self._sem.release()

    def _wait_for_next_request(self, tls_sock: socket.socket) -> bytes:
        """The first bytes of the browser's next request, or nothing when the connection should close."""
        with self._lock:
            if self._stop.is_set():
                return b""
            self._waiting.add(tls_sock)
        try:
            tls_sock.settimeout(self._keep_alive)
            return tls_sock.recv(STREAM_CHUNK_BYTES)
        except OSError:  # silent for too long, or gone
            return b""
        finally:
            with self._lock:
                self._waiting.discard(tls_sock)

    def _may_stay_open(self, version: str, headers: list[tuple[str, str]]) -> bool:
        """Whether the browser may send another request on this connection after the current one."""
        if not self._keep_alive or version != "HTTP/1.1" or "close" in _connection_tokens(headers):
            return False
        # Waiting browsers must never use up the connections: past half of them, each request closes.
        return not self._stop.is_set() and self.active_connections * 2 <= self._max_connections

    def _serve_request(self, tls_sock: socket.socket, addr: Any, negotiated_sni: str, received: bytes) -> bool:
        """Check and forward one request, starting with the bytes `received`.

        Returns True when the browser may send another one. That one passes every check here again: route,
        `allow_from`, Host header and login. Each request gets its own connection to the app.
        """
        upstream: socket.socket | None = None
        resp_out: CoalescingWriter | None = None
        response_started = False
        try:
            entry = self.router.lookup_entry(negotiated_sni)
            if entry is None:
                return False

            # Enforce PR #2 `allow_from` IP allowlist BEFORE reading request bodies or touching upstream.
            if entry.allowlist is not None and not entry.allowlist.allows(addr):
                with self._lock:
                    self.denied_connections += 1
                _send_simple_response(tls_sock, 403, "Forbidden", b"Forbidden\n")
                _graceful_close(tls_sock)
                return False

            head_bytes, req_leftover = _read_http_head(
                tls_sock, max_bytes=MAX_HTTP_HEADER_BYTES, initial=received, within_sec=self._idle_timeout
            )
            tls_sock.settimeout(self._idle_timeout)
            if not head_bytes:
                return False
            method, target, version, headers = _parse_request_head(head_bytes)

            host_vals = [v for k, v in headers if k.lower() == "host"]
            if len(host_vals) != 1:
                raise _HttpProtocolError(400, "Bad Request", "Exactly one Host header is required")
            raw_host_hdr = host_vals[0].strip()
            parsed_host = _parse_host_header(raw_host_hdr)
            if parsed_host != negotiated_sni:
                with self._lock:
                    self.misdirected_requests += 1
                _send_simple_response(
                    tls_sock,
                    421,
                    "Misdirected Request",
                    b"Host header does not match TLS SNI hostname\n",
                )
                return False

            # Re-verify route is still registered and enabled
            entry = self.router.lookup_entry(parsed_host)
            if entry is None:
                _send_simple_response(tls_sock, 404, "Not Found", b"Unknown route\n")
                return False
            route = entry.route
            client_ip = self._canonical_client_ip(addr)
            is_ws = _is_websocket_upgrade_request(headers)
            req_cl, req_chunked = _parse_body_framing(headers, is_request=True)

            # Optional isolated per-host forward-auth gate
            if route.require_cluster_login:
                if self._forward_auth is None:
                    _send_simple_response(
                        tls_sock,
                        503,
                        "Service Unavailable",
                        b"Forward-auth manager is not configured\n",
                    )
                    return False
                path_only = target.split("?", 1)[0]
                if path_only == AUTH_PATH_PREFIX or path_only.startswith(AUTH_PATH_PREFIX + "/"):
                    auth_body = b""
                    if method.upper() == "POST":
                        if req_chunked:
                            raise _HttpProtocolError(411, "Length Required", "Chunked auth login not supported")
                        if req_cl is not None and req_cl > MAX_LOGIN_FORM_BYTES:
                            raise _HttpProtocolError(413, "Payload Too Large")
                        reader = _BufferedSocketReader(tls_sock, req_leftover)
                        auth_body = reader.read_exact(req_cl or 0)
                    auth_resp: ForwardAuthResponse = self._forward_auth.handle_auth_endpoint(
                        hostname=route.hostname,
                        method=method,
                        target=target,
                        headers=headers,
                        body=auth_body,
                        client_ip=client_ip,
                    )
                    _send_simple_response(
                        tls_sock,
                        auth_resp.status,
                        auth_resp.reason,
                        auth_resp.body,
                        headers=auth_resp.headers,
                    )
                    return False

                denied_resp = self._forward_auth.check_request(
                    hostname=route.hostname,
                    method=method,
                    target=target,
                    headers=headers,
                    is_websocket=is_ws,
                )
                if denied_resp is not None:
                    _send_simple_response(
                        tls_sock,
                        denied_resp.status,
                        denied_resp.reason,
                        denied_resp.body,
                        headers=denied_resp.headers,
                    )
                    return False

            # Open upstream socket and forward rewritten headers
            try:
                upstream = self._open_upstream(route)
                upstream.settimeout(self._idle_timeout)
            except OSError as exc:
                with self._lock:
                    self.last_error = f"Upstream connect failed ({route.hostname}): {exc}"[:180]
                _send_simple_response(tls_sock, 502, "Bad Gateway", b"Bad Gateway\n")
                return False

            if version == "HTTP/1.1" and (req_chunked or req_cl) and any(
                k.lower() == "expect" and v.lower() == "100-continue" for k, v in headers
            ):
                # The body is read here before the app answers, so ask for it now: curl and other
                # upload tools wait a second for this.
                headers = [(k, v) for k, v in headers if k.lower() != "expect"]
                tls_sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

            fwd_req_head = _build_forwarded_request_head(
                method,
                target,
                headers,
                client_ip=client_ip,
                raw_host=raw_host_hdr,
                is_websocket=is_ws,
                strip_auth_cookie=route.require_cluster_login,
            )
            req_out = CoalescingWriter(upstream)
            req_out.sendall(fwd_req_head)
            req_bytes_sent = len(fwd_req_head)

            req_reader = _BufferedSocketReader(tls_sock, req_leftover, writer=req_out)
            if req_chunked:
                req_bytes_sent += _stream_chunked_body(req_reader, req_out)
            elif req_cl and req_cl > 0:
                req_bytes_sent += req_reader.stream_exact_to(req_cl, req_out)
            req_out.flush()
            # Set only now: it sends the end of the request at once, while a large upload still
            # travels in full packets. Websocket messages need it too.
            with contextlib.suppress(OSError):
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

            with self._lock:
                self.bytes_out += req_bytes_sent

            # Read upstream response head (skipping non-101 interim 1xx headers)
            resp_leftover = b""
            for _ in range(5):
                resp_head_bytes, resp_leftover = _read_http_head(upstream, max_bytes=MAX_HTTP_HEADER_BYTES)
                if not resp_head_bytes:
                    raise _HttpProtocolError(502, "Bad Gateway", "Upstream closed before response headers")
                resp_ver, resp_status, resp_reason, resp_headers = _parse_response_head(resp_head_bytes)
                if 100 <= resp_status < 200 and resp_status != 101:
                    response_started = True
                    tls_sock.sendall(resp_head_bytes)
                    continue
                break
            else:
                raise _HttpProtocolError(502, "Bad Gateway", "Too many interim 1xx responses")

            # WebSocket 101 Switching Protocols -> bidirectional raw socket tunneling
            if is_ws and resp_status == 101 and any(
                v.strip().lower() == "websocket" for k, v in resp_headers if k.lower() == "upgrade"
            ):
                response_started = True
                tls_sock.sendall(resp_head_bytes)
                with self._lock:
                    self.websocket_upgrades += 1
                    self.bytes_in += len(resp_head_bytes)
                    self._waiting.update((tls_sock, upstream))
                    self._websockets[tls_sock] = (route.hostname, upstream)
                try:
                    b_in, b_out = _relay_bidirectional(
                        tls_sock,
                        upstream,
                        initial_to_upstream=req_reader.remaining_buffered(),
                        initial_to_client=resp_leftover,
                        idle_timeout_sec=self._idle_timeout,
                        stop_event=self._stop,
                    )
                finally:
                    with self._lock:
                        self._waiting.difference_update((tls_sock, upstream))
                        self._websockets.pop(tls_sock, None)
                with self._lock:
                    self.bytes_in += b_in
                    self.bytes_out += b_out
                return False

            # Standard HTTP response streaming (64 KiB chunks, zero full-body RAM buffering)
            has_body = method.upper() != "HEAD" and not (100 <= resp_status < 200 or resp_status in {204, 304})
            resp_cl, resp_chunked = _parse_body_framing(resp_headers, is_request=False) if has_body else (0, False)
            # The browser must know where this answer ends, and must not have sent anything we did not read.
            stay_open = (
                resp_status >= 200
                and (resp_cl is not None or (resp_chunked and resp_ver == "HTTP/1.1"))
                and not is_ws
                and not req_reader.remaining_buffered()
                and self._may_stay_open(version, headers)
            )
            fwd_resp_head = _build_forwarded_response_head(
                resp_ver, resp_status, resp_reason, resp_headers, keep_alive_sec=self._keep_alive if stay_open else 0.0
            )
            response_started = True
            resp_out = CoalescingWriter(tls_sock)
            resp_out.sendall(fwd_resp_head)
            resp_bytes_sent = len(fwd_resp_head)

            if has_body:
                resp_reader = _BufferedSocketReader(upstream, resp_leftover, writer=resp_out)
                if resp_chunked:
                    resp_bytes_sent += _stream_chunked_body(resp_reader, resp_out)
                elif resp_cl is not None:
                    if resp_cl > 0:
                        resp_bytes_sent += resp_reader.stream_exact_to(resp_cl, resp_out)
                else:
                    resp_bytes_sent += resp_reader.stream_until_eof_to(resp_out)
            resp_out.flush()

            with self._lock:
                self.bytes_in += resp_bytes_sent
            return stay_open

        except _HttpProtocolError as exc:
            if not response_started:
                _send_simple_response(
                    tls_sock,
                    exc.status,
                    exc.reason,
                    (exc.detail + "\n").encode("utf-8", errors="replace"),
                )
                # Perform a clean half-close + brief bounded drain so clients reading 431/400 do not get TCP RST.
                try:
                    tls_sock.shutdown(socket.SHUT_WR)
                    tls_sock.settimeout(0.1)
                    drained = 0
                    while drained < 65536:
                        chunk = tls_sock.recv(8192)
                        if not chunk:
                            break
                        drained += len(chunk)
                except OSError:
                    pass
            else:
                if resp_out is not None:  # everything valid before the bad part still goes out
                    with contextlib.suppress(OSError):
                        resp_out.flush()
                with self._lock:
                    self.last_error = str(exc)[:180]
            return False
        finally:
            if upstream is not None:
                with contextlib.suppress(OSError):
                    upstream.close()

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self.is_running,
                "bind_host": self.bind_host,
                "listen_port": self.listen_port,
                "bound_port": self.bound_port,
                "active_connections": self.active_connections,
                "total_connections": self.total_connections,
                "rejected_connections": self.rejected_connections,
                "denied_connections": self.denied_connections,
                "misdirected_requests": self.misdirected_requests,
                "unrecognized_sni_count": self.router.unrecognized_sni_count,
                "websocket_upgrades": self.websocket_upgrades,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "last_error": self.last_error,
                "route_count": len(self.router.hostnames()),
            }


# ---------------------------------------------------------------------------
# DNS (AdGuard Home), mDNS (Avahi opt-in .local), & Portless Redirect Docs
# ---------------------------------------------------------------------------

def build_adguard_dns_rewrites(
    routes: list[HostnameRoute],
    master_ip: str,
) -> list[dict[str, str]]:
    """Generate AdGuard Home DNS rewrite entries (`{domain, answer}`) for unicast local routes.

    Emits rewrites for enabled `.home.arpa`, `.lan` (including `.cluster.lan`), and `.internal`
    hostnames. Skips `.local` hostnames (RFC 6762 mDNS belongs in Avahi, not unicast DNS).
    """
    clean_ip = _validate_master_ip(master_ip)
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for route in routes:
        if not route.enabled:
            continue
        host = validate_route_hostname(route.hostname)
        if not any(host.endswith("." + tld) for tld in _ADGUARD_TLDS):
            continue
        if host in seen:
            continue
        seen.add(host)
        entries.append({"domain": host, "answer": clean_ip})
    return entries


def build_avahi_service_commands(
    routes: list[HostnameRoute],
    master_ip: str,
) -> list[list[str]]:
    """Build opt-in `avahi-publish-address` argv lists (`shell=False`) ONLY for `.local` routes."""
    clean_ip = _validate_master_ip(master_ip)
    commands: list[list[str]] = []
    seen: set[str] = set()
    for route in routes:
        if not route.enabled:
            continue
        host = validate_route_hostname(route.hostname)
        if not host.endswith(".local"):
            continue
        if host in seen:
            continue
        seen.add(host)
        commands.append(["avahi-publish-address", "-R", host, clean_ip])
    return commands


def render_portless_redirect_docs(listen_port: int = DEFAULT_HOSTNAME_HTTPS_PORT) -> str:
    """Document optional host-level 443 -> `listen_port` redirects without requiring a root daemon."""
    if isinstance(listen_port, bool) or not isinstance(listen_port, int) or not (1024 <= listen_port <= 65535):
        raise ValueError(f"listen_port must be an unprivileged port 1024..65535 (got {listen_port!r})")
    return (
        f"PhoneCluster Hostname HTTPS Routing runs unprivileged on TCP port {listen_port}\n"
        "(default 9443 — never privileged port 443 and never 8443 used by code-server).\n"
        "\n"
        "Optional: Portless `https://<app>.home.arpa` URLs on a dedicated Linux Master\n"
        "-----------------------------------------------------------------------------\n"
        "Option A — nftables port redirect (recommended; daemon stays unprivileged):\n"
        "  As host administrator (outside the PhoneCluster daemon), apply:\n"
        "    nft add table inet phonecluster_ingress\n"
        "    nft 'add chain inet phonecluster_ingress prerouting "
        "{ type nat hook prerouting priority dstnat; policy accept; }'\n"
        f"    nft add rule inet phonecluster_ingress prerouting tcp dport 443 redirect to :{listen_port}\n"
        "\n"
        "Option B — unprivileged port start sysctl (allows binding 443 without root):\n"
        "  As host administrator, configure:\n"
        "    sysctl -w net.ipv4.ip_unprivileged_port_start=443\n"
        "  Persist in /etc/sysctl.d/99-phonecluster-ports.conf:\n"
        "    net.ipv4.ip_unprivileged_port_start = 443\n"
    )
