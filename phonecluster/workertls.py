"""Pinned TLS for the Master -> Worker control API (Python stdlib plus the `openssl` CLI).

Worker side
    * :func:`ensure_worker_identity` creates a self-signed certificate and private key with the
      ``openssl`` command (Termux ``openssl-tool``, Debian/Ubuntu ``openssl``) the first time a
      worker starts. Files live in ``~/.phonecluster/tls/`` (``0700`` directory, ``0600`` key).
    * :class:`TLSSniffingServerMixin` serves TLS on the existing worker port. While a cluster
      migrates, the same port still answers legacy plain-HTTP clients unless
      ``network.require_worker_tls`` is on.

Master side
    * Each node's ``tls_fingerprint`` in ``cluster.json`` pins the SHA-256 of the worker's
      certificate (DER). It arrives through the PIN-authenticated pairing handshake or over SSH
      during ``pc sync``.
    * :func:`worker_request` builds every Master -> Worker request and :func:`build_worker_opener`
      is the opener that sends them. It connects with ``check_hostname=False`` (self-signed, no CA),
      compares the presented certificate with the pin before any request byte is written, and
      refuses plain HTTP unless the node is an explicit ``legacy_http`` fallback or the endpoint
      is on this machine (loopback or one of its own addresses, never an ADB forward). HMAC
      request signing stays on top of TLS.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

try:
    import ssl
except ImportError:  # pragma: no cover - every supported Python build ships ssl
    ssl = None  # type: ignore[assignment]

from .auth import _NoRedirectHandler
from .config import (
    ConfigConflictError,
    format_host_port,
    is_loopback_or_unspecified_host,
    load_config,
    normalize_host,
    save_config,
    validate_tls_fingerprint,
)

LOG = logging.getLogger("phonecluster.workertls")

TLS_DIR_ENV = "PHONECLUSTER_TLS_DIR"
CERT_FILENAME = "worker-cert.pem"
KEY_FILENAME = "worker-key.pem"
MASTER_CLIENT_CERT_FILENAME = "master-client-cert.pem"
MASTER_CLIENT_KEY_FILENAME = "master-client-key.pem"
MTLS_CLIENT_CERT_FILENAME = "master-mtls-cert.pem"
# Pinning ignores expiry; 10 years still ends before 2038 for phones with a 32-bit time_t.
CERT_VALID_DAYS = 3650
TLS_HANDSHAKE_RECORD = 0x16
SERVER_HANDSHAKE_TIMEOUT_SEC = 10.0
CLIENT_HANDSHAKE_TIMEOUT_SEC = 20.0
_OPENSSL_TIMEOUT_SEC = 120.0
_TLS12_CIPHERS = "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL"
_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
_CN_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
_PLAINTEXT_DRAIN_BYTES = 4 * 1024 * 1024

MODE_TLS = "tls"
MODE_LEGACY_HTTP = "legacy-http"
MODE_LOCAL_HTTP = "local-http"
MODE_UNPINNED = "unpinned"
PLAINTEXT_MODES = frozenset({MODE_LEGACY_HTTP, MODE_LOCAL_HTTP})

INSTALL_OPENSSL_HINT = (
    "Install the openssl command (`pkg install openssl-tool` on Termux, `sudo apt install openssl` "
    "on Debian/Ubuntu), or run the cluster over a WireGuard/Tailscale overlay (see docs/SECURITY.md)."
)

normalize_fingerprint = validate_tls_fingerprint


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class TLSIdentityError(RuntimeError):
    """A worker's TLS certificate could not be created or loaded."""


class WorkerTLSError(ConnectionRefusedError):
    """The Master refused a worker connection before sending any request bytes.

    Subclassing ConnectionRefusedError keeps every call site's existing pre-delivery handling:
    jobs are reported as not delivered (never "may have run") and dual-plane failover may retry
    the other plane, where the same pin is enforced again.
    """


class WorkerTLSPolicyError(WorkerTLSError):
    """No pinned certificate and no explicit plain-HTTP fallback for this endpoint."""


class WorkerTLSHandshakeError(WorkerTLSError):
    """The TLS handshake with the worker failed."""


class WorkerTLSPinMismatch(WorkerTLSError):
    """The worker presented a certificate other than the pinned one."""

    def __init__(self, message: str, *, expected: str = "", actual: str = "") -> None:
        super().__init__(message)
        self.expected = expected
        self.actual = actual


# ---------------------------------------------------------------------------
# Fingerprints
# ---------------------------------------------------------------------------

def format_fingerprint(fingerprint: str) -> str:
    """Return `AB:CD:...` (the `openssl x509 -fingerprint -sha256` layout) for display."""
    clean = normalize_fingerprint(fingerprint)
    return ":".join(clean[i:i + 2] for i in range(0, len(clean), 2)).upper()


def short_fingerprint(fingerprint: str) -> str:
    """Return the first 8 bytes as `AB12:CD34:EF56:7890` for compact tables."""
    clean = normalize_fingerprint(fingerprint)[:16].upper()
    return ":".join(clean[i:i + 4] for i in range(0, len(clean), 4))


def fingerprint_der(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def fingerprint_pem(pem_text: str) -> str:
    """Return the SHA-256 fingerprint of the first certificate in a PEM document."""
    if ssl is None:
        raise TLSIdentityError("This Python build has no ssl module.")
    match = _PEM_CERT_RE.search(pem_text or "")
    if match is None:
        raise ValueError("no PEM certificate found")
    return fingerprint_der(ssl.PEM_cert_to_DER_cert(match.group(0)))


# ---------------------------------------------------------------------------
# Worker identity (certificate + key created with the openssl CLI)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WorkerTLSIdentity:
    cert_path: Path
    key_path: Path
    fingerprint: str
    created: bool = False

    @property
    def display_fingerprint(self) -> str:
        return format_fingerprint(self.fingerprint)


def default_tls_dir() -> Path:
    """`$PHONECLUSTER_TLS_DIR`, else `~/.phonecluster/tls`."""
    env_dir = os.environ.get(TLS_DIR_ENV, "").strip()
    return Path(env_dir).expanduser() if env_dir else Path.home() / ".phonecluster" / "tls"


def find_openssl(explicit: str | None = None) -> str | None:
    """Locate the `openssl` command (Termux `openssl-tool`, Debian `openssl`)."""
    return shutil.which(explicit or "openssl")


def _require_ssl() -> None:
    if ssl is None:
        raise TLSIdentityError("This Python build has no ssl module, so TLS is unavailable.")


def build_server_context(
    cert_path: str | Path,
    key_path: str | Path,
    *,
    require_mtls: bool = False,
    client_ca_or_cert_path: str | Path | None = None,
) -> "ssl.SSLContext":
    """TLS 1.2+ server context for the worker port (raises ssl.SSLError on a bad cert/key pair).

    When ``require_mtls=True``, ``client_ca_or_cert_path`` must point to a regular, non-symlink
    PEM certificate/CA file used to authenticate the Master client via ``ssl.CERT_REQUIRED``.
    When ``require_mtls=False`` (default), behavior is unchanged (server-auth pinned TLS only).
    """
    _require_ssl()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with contextlib.suppress(ssl.SSLError):
        ctx.set_ciphers(_TLS12_CIPHERS)
    with contextlib.suppress(AttributeError, ValueError):
        ctx.num_tickets = 0  # The Master opens a fresh connection per call; tickets would be wasted bytes.
    ctx.load_cert_chain(str(cert_path), str(key_path))
    if require_mtls:
        if client_ca_or_cert_path is None:
            raise TLSIdentityError(
                "require_mtls=True requires client_ca_or_cert_path pointing to the trusted Master client certificate."
            )
        ca_path = Path(client_ca_or_cert_path).expanduser()
        if ca_path.is_symlink() or not ca_path.is_file():
            raise TLSIdentityError(f"Trusted mTLS client certificate is missing or not a regular file: {ca_path}")
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(ca_path))
    return ctx


def _private_dir(path: Path) -> Path:
    if path.is_symlink():
        raise TLSIdentityError(f"Refusing to use symlinked TLS directory {path}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)
    return path


@contextlib.contextmanager
def _identity_lock(tls_dir: Path) -> Iterator[None]:
    """Serialize certificate creation (e.g. `pc sync` racing a worker start)."""
    lock_path = tls_dir / ".lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass
        yield
    finally:
        os.close(fd)


def load_worker_identity(tls_dir: str | Path | None = None) -> WorkerTLSIdentity | None:
    """Load the worker certificate, or return None when it has not been created yet.

    Raises TLSIdentityError when the files exist but cannot be used; a certificate is never
    replaced silently because the Master has pinned its fingerprint.
    """
    _require_ssl()
    directory = Path(tls_dir) if tls_dir else default_tls_dir()
    cert_path, key_path = directory / CERT_FILENAME, directory / KEY_FILENAME
    if not (cert_path.exists() and key_path.exists()):
        return None
    try:
        for p in (cert_path, key_path):
            if p.is_symlink() or not p.is_file():
                raise ValueError(f"{p} is not a regular file")
        if stat.S_IMODE(key_path.stat().st_mode) & 0o077:
            os.chmod(key_path, 0o600)
        fingerprint = fingerprint_pem(cert_path.read_text(encoding="ascii"))
        build_server_context(cert_path, key_path)
    except (OSError, ValueError, UnicodeDecodeError, ssl.SSLError) as exc:
        raise TLSIdentityError(
            f"Worker TLS certificate in {directory} is unusable ({exc}). Move that directory aside to create "
            "a new certificate, then run `pc sync` on the Master to pin it."
        ) from exc
    return WorkerTLSIdentity(cert_path, key_path, fingerprint, created=False)


def _openssl_request_config(common_name: str, *, client_auth: bool = False) -> str:
    default_cn = "phonecluster-master" if client_auth else "phonecluster-worker"
    cn = _CN_UNSAFE_RE.sub("-", common_name or "")[:60] or default_cn
    ext_lines = [
        "basicConstraints = critical,CA:FALSE",
        "keyUsage = critical,digitalSignature" if client_auth else "",
        "extendedKeyUsage = clientAuth" if client_auth else "extendedKeyUsage = serverAuth",
        "subjectKeyIdentifier = hash",
    ]
    ext_block = "\n".join(line for line in ext_lines if line) + "\n"
    return (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = ext\n"
        "prompt = no\n"
        "[dn]\n"
        f"CN = {cn}\n"
        "O = PhoneCluster\n"
        "[ext]\n"
        f"{ext_block}"
    )


def _generate_identity(
    directory: Path,
    common_name: str,
    openssl_bin: str,
    *,
    cert_filename: str = CERT_FILENAME,
    key_filename: str = KEY_FILENAME,
    client_auth: bool = False,
) -> WorkerTLSIdentity:
    work = Path(tempfile.mkdtemp(prefix=".tls-new-", dir=str(directory)))
    try:
        cnf = work / "req.cnf"
        cnf.write_text(_openssl_request_config(common_name, client_auth=client_auth), encoding="ascii")
        tmp_key, tmp_cert = work / key_filename, work / cert_filename
        # A private OPENSSL_CONF and RANDFILE avoid broken system configs and unwritable ~/.rnd files.
        env = {**os.environ, "OPENSSL_CONF": str(cnf), "RANDFILE": str(work / ".rnd")}
        common = ["-nodes", "-keyout", str(tmp_key), "-out", str(tmp_cert), "-days", str(CERT_VALID_DAYS),
                  "-sha256", "-config", str(cnf), "-batch"]
        attempts = (
            ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", *common],
            ["req", "-x509", "-newkey", "rsa:2048", *common],  # Old OpenSSL builds without EC support
        )
        errors: list[str] = []
        for args in attempts:
            for leftover in (tmp_key, tmp_cert):
                with contextlib.suppress(FileNotFoundError):
                    leftover.unlink()
            try:
                proc = subprocess.run(
                    [openssl_bin, *args],
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=_OPENSSL_TIMEOUT_SEC,
                    env=env,
                    cwd=str(work),
                )
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
                continue
            if proc.returncode == 0 and tmp_key.is_file() and tmp_cert.is_file():
                break
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            errors.append(tail[-1] if tail else f"exit status {proc.returncode}")
        else:
            kind = "master client" if client_auth else "worker"
            raise TLSIdentityError(f"openssl could not create a {kind} certificate: {'; '.join(errors)}")
        os.chmod(tmp_key, 0o600)
        os.chmod(tmp_cert, 0o644)
        fingerprint = fingerprint_pem(tmp_cert.read_text(encoding="ascii"))
        if client_auth:
            build_client_ssl_context(client_cert_path=tmp_cert, client_key_path=tmp_key)
        else:
            build_server_context(tmp_cert, tmp_key)
        dst_key, dst_cert = directory / key_filename, directory / cert_filename
        for dst in (dst_key, dst_cert):
            if dst.is_symlink():
                raise TLSIdentityError(f"Refusing to overwrite symlinked TLS file {dst}")
        # Key first: a crash in between leaves an incomplete pair, which is regenerated on next start.
        os.replace(tmp_key, dst_key)
        os.replace(tmp_cert, dst_cert)
    except (OSError, ValueError, ssl.SSLError) as exc:
        kind = "master client" if client_auth else "worker"
        raise TLSIdentityError(f"Could not create the {kind} TLS certificate in {directory}: {exc}") from exc
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return WorkerTLSIdentity(directory / cert_filename, directory / key_filename, fingerprint, created=True)


def generate_worker_identity(
    target_dir: str | Path,
    *,
    common_name: str = "phonecluster-worker",
    openssl_bin: str | None = None,
) -> WorkerTLSIdentity:
    """Always generate a fresh worker cert/key pair into `target_dir` (used for rotation staging)."""
    _require_ssl()
    exe = find_openssl(openssl_bin)
    if not exe:
        raise TLSIdentityError(f"openssl not found. {INSTALL_OPENSSL_HINT}")
    directory = _private_dir(Path(target_dir).expanduser())
    with _identity_lock(directory):
        return _generate_identity(directory, common_name, exe)


def load_master_client_identity(tls_dir: str | Path | None = None) -> WorkerTLSIdentity | None:
    """Load the Master's optional mTLS client certificate, or return None if not created yet."""
    _require_ssl()
    directory = Path(tls_dir).expanduser() if tls_dir else default_tls_dir()
    if directory.is_symlink():
        raise TLSIdentityError(f"Refusing to use symlinked TLS directory {directory}")
    cert_path = directory / MASTER_CLIENT_CERT_FILENAME
    key_path = directory / MASTER_CLIENT_KEY_FILENAME
    if not (cert_path.exists() and key_path.exists()):
        return None
    try:
        for p in (cert_path, key_path):
            if p.is_symlink() or not p.is_file():
                raise ValueError(f"{p} is not a regular file")
        if stat.S_IMODE(key_path.stat().st_mode) & 0o077:
            os.chmod(key_path, 0o600)
        fingerprint = fingerprint_pem(cert_path.read_text(encoding="ascii"))
        build_client_ssl_context(client_cert_path=cert_path, client_key_path=key_path)
    except (OSError, ValueError, UnicodeDecodeError, ssl.SSLError) as exc:
        raise TLSIdentityError(
            f"Master client TLS identity in {directory} is unusable ({exc})."
        ) from exc
    return WorkerTLSIdentity(cert_path, key_path, fingerprint, created=False)


def ensure_master_client_identity(
    tls_dir: str | Path | None = None,
    *,
    common_name: str = "phonecluster-master",
    openssl_bin: str | None = None,
) -> WorkerTLSIdentity | None:
    """Load or create the Master's mTLS client cert/key (`master-client-cert.pem` + `0600` key)."""
    _require_ssl()
    directory = Path(tls_dir).expanduser() if tls_dir else default_tls_dir()
    existing = load_master_client_identity(directory)
    if existing is not None:
        return existing
    exe = find_openssl(openssl_bin)
    if not exe:
        return None
    _private_dir(directory)
    with _identity_lock(directory):
        existing = load_master_client_identity(directory)
        if existing is not None:
            return existing
        identity = _generate_identity(
            directory,
            common_name,
            exe,
            cert_filename=MASTER_CLIENT_CERT_FILENAME,
            key_filename=MASTER_CLIENT_KEY_FILENAME,
            client_auth=True,
        )
    LOG.info("Created Master mTLS client certificate %s (SHA-256 %s)", identity.cert_path, identity.display_fingerprint)
    return identity


def ensure_worker_identity(
    tls_dir: str | Path | None = None,
    *,
    common_name: str = "phonecluster-worker",
    openssl_bin: str | None = None,
) -> WorkerTLSIdentity | None:
    """Load this worker's certificate, creating it with `openssl` on first use.

    Returns None when no certificate exists and the `openssl` command is unavailable.
    """
    _require_ssl()
    directory = Path(tls_dir) if tls_dir else default_tls_dir()
    existing = load_worker_identity(directory)
    if existing is not None:
        return existing
    exe = find_openssl(openssl_bin)
    if not exe:
        return None
    _private_dir(directory)
    with _identity_lock(directory):
        existing = load_worker_identity(directory)
        if existing is not None:
            return existing
        identity = _generate_identity(directory, common_name, exe)
    LOG.info("Created worker TLS certificate %s (SHA-256 %s)", identity.cert_path, identity.display_fingerprint)
    return identity


def setup_worker_tls(
    node_id: str,
    *,
    require: bool = False,
    disabled: bool = False,
    tls_dir: str | Path | None = None,
    require_mtls: bool = False,
    client_ca_or_cert_path: str | Path | None = None,
) -> tuple["ssl.SSLContext | None", WorkerTLSIdentity | None]:
    """Prepare the worker's TLS server context.

    Returns `(None, None)` when TLS is unavailable and not required. Raises TLSIdentityError when
    `require` is set (network.require_worker_tls) or `require_mtls` is set and TLS/mTLS cannot be served.
    """
    effective_require = bool(require or require_mtls)
    if disabled:
        if effective_require:
            raise TLSIdentityError("--no-tls conflicts with network.require_worker_tls/require_mtls in this config.")
        return None, None
    try:
        identity = ensure_worker_identity(tls_dir, common_name=f"phonecluster-{node_id}")
    except TLSIdentityError as exc:
        if effective_require:
            raise
        LOG.error("TLS disabled for worker '%s'; serving legacy plain HTTP only: %s", node_id, exc)
        return None, None
    if identity is None:
        if effective_require:
            raise TLSIdentityError(
                "network.require_worker_tls is on, but this worker has no TLS certificate and the openssl "
                f"command was not found. {INSTALL_OPENSSL_HINT}"
            )
        LOG.warning("TLS disabled for worker '%s': openssl not found. %s", node_id, INSTALL_OPENSSL_HINT)
        return None, None
    ca_path = client_ca_or_cert_path
    if require_mtls and ca_path is None:
        candidate = identity.cert_path.parent / MTLS_CLIENT_CERT_FILENAME
        if candidate.is_file() and not candidate.is_symlink():
            ca_path = candidate
    return (
        build_server_context(
            identity.cert_path,
            identity.key_path,
            require_mtls=require_mtls,
            client_ca_or_cert_path=ca_path,
        ),
        identity,
    )


# ---------------------------------------------------------------------------
# Worker server: TLS and (during migration) plain HTTP on one port
# ---------------------------------------------------------------------------

def _close_quietly(sock: Any) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_WR)
    with contextlib.suppress(OSError):
        sock.close()


def _reject_plaintext(sock: socket.socket) -> None:
    """Answer a plain-HTTP client with 426 so legacy Masters see why they were refused."""
    body = json.dumps(
        {
            "error": "TLS required: this worker refuses plain HTTP (network.require_worker_tls). "
            "Pin its certificate on the Master with `pc sync`, then retry."
        }
    ).encode("utf-8")
    head = (
        "HTTP/1.1 426 Upgrade Required\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    try:
        sock.settimeout(2.0)
        sock.sendall(head + body)
        sock.shutdown(socket.SHUT_WR)
        # Drain the unread request so closing does not reset the connection before the client reads the reply.
        deadline = time.monotonic() + 2.0
        drained = 0
        while drained < _PLAINTEXT_DRAIN_BYTES and time.monotonic() < deadline:
            chunk = sock.recv(65536)
            if not chunk:
                break
            drained += len(chunk)
    except OSError:
        pass


class TLSSniffingServerMixin:
    """socketserver mixin that serves TLS and, optionally, legacy plain HTTP on one listening port.

    Put it before the server class (`class S(TLSSniffingServerMixin, ThreadingHTTPServer)`). The
    first byte of each connection is peeked in the per-connection thread: `0x16` (a TLS handshake
    record) is wrapped with `tls_context`; anything else is plain HTTP, served only while
    `plain_http_allowed()` is true.
    """

    tls_context: "ssl.SSLContext | None" = None
    tls_handshake_timeout: float = SERVER_HANDSHAKE_TIMEOUT_SEC
    _tls_context_lock: threading.Lock | None = None

    def plain_http_allowed(self) -> bool:
        return True

    def expected_client_tls_fingerprint(self) -> str:
        """Optional expected SHA-256 fingerprint of Master's mTLS client certificate ('' = disabled)."""
        return ""

    def get_tls_context(self) -> "ssl.SSLContext | None":
        lock = getattr(self, "_tls_context_lock", None)
        if lock is not None:
            with lock:
                return self.tls_context
        return self.tls_context

    def set_tls_context(self, new_context: "ssl.SSLContext | None") -> None:
        """Atomically hot-swap the active TLS SSLContext for all subsequent connections."""
        lock = getattr(self, "_tls_context_lock", None)
        if lock is not None:
            with lock:
                self.tls_context = new_context
        else:
            self.tls_context = new_context

    def finish_request(self, request: Any, client_address: Any) -> None:
        ctx = self.get_tls_context()
        if ctx is None:
            super().finish_request(request, client_address)  # type: ignore[misc]
            return
        try:
            request.settimeout(self.tls_handshake_timeout)
            first = request.recv(1, socket.MSG_PEEK)
        except OSError:
            return
        if not first:
            return
        if first[0] != TLS_HANDSHAKE_RECORD:
            if self.plain_http_allowed():
                super().finish_request(request, client_address)  # type: ignore[misc]
            else:
                _reject_plaintext(request)
            return
        try:
            # wrap_socket detaches `request`; on failure the TLS socket closes itself.
            tls_sock = ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError, ValueError) as exc:
            LOG.info("TLS handshake from %s failed: %s", client_address[0], exc)
            return
        expected_client_fp = self.expected_client_tls_fingerprint()
        if expected_client_fp:
            der = tls_sock.getpeercert(binary_form=True) or b""
            actual_fp = fingerprint_der(der) if der else ""
            if not actual_fp or not hmac.compare_digest(actual_fp, expected_client_fp):
                LOG.warning(
                    "Rejected mTLS client from %s: client cert fingerprint mismatch (got %s)",
                    client_address[0],
                    short_fingerprint(actual_fp) if actual_fp else "none",
                )
                _close_quietly(tls_sock)
                return
        try:
            super().finish_request(tls_sock, client_address)  # type: ignore[misc]
        finally:
            _close_quietly(tls_sock)


# ---------------------------------------------------------------------------
# Master client: per-node transport policy, pinned HTTPS, fail-closed plain HTTP
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WorkerTransportPolicy:
    """How the Master may talk to one worker endpoint."""

    node_id: str
    mode: str
    fingerprint: str = ""

    @property
    def scheme(self) -> str:
        return "http" if self.mode in PLAINTEXT_MODES else "https"

    @property
    def encrypted(self) -> bool:
        return self.mode == MODE_TLS


_LOCAL_ADDR_TTL_SEC = 30.0
_local_addr_cache: dict[str, tuple[float, bool]] = {}
_local_addr_lock = threading.Lock()


def _route_source_is_self(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if the kernel would send to `addr` from `addr` itself, i.e. it is this machine's address.

    A connected UDP socket sends nothing; unlike bind() this is unaffected by `ip_nonlocal_bind`.
    """
    family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as probe:
            probe.connect((str(addr), 9))
            source = str(probe.getsockname()[0]).split("%", 1)[0]
        return ipaddress.ip_address(source) == addr
    except (OSError, ValueError):
        return False


def is_same_host_endpoint(host: str) -> bool:
    """True for loopback/unspecified hosts and IP literals assigned to this machine.

    Traffic to them never leaves the kernel. Other hostnames are never treated as local, so no DNS
    lookup happens here.
    """
    h = normalize_host(host)
    if not h:
        return False
    if is_loopback_or_unspecified_host(h):
        return True
    try:
        addr = ipaddress.ip_address(h)
    except ValueError:
        return False
    if addr.is_multicast:
        return False
    key = str(addr)
    now = time.monotonic()
    with _local_addr_lock:
        hit = _local_addr_cache.get(key)
        if hit is not None and now - hit[0] < _LOCAL_ADDR_TTL_SEC:
            return hit[1]
    result = _route_source_is_self(addr)
    with _local_addr_lock:
        if len(_local_addr_cache) >= 256:
            _local_addr_cache.clear()
        _local_addr_cache[key] = (now, result)
    return result


def is_adb_forwarded(node: Any) -> bool:
    """ADB-forwarded endpoints are loopback on the Master but cross USB (or `adb tcpip` Wi-Fi)."""
    return getattr(node, "adb", None) is not None or "usb-mode:adb" in (getattr(node, "tags", None) or [])


def worker_transport_policy(node: Any, host: str | None = None) -> WorkerTransportPolicy:
    """Decide the transport for `node` at endpoint `host` (default: its primary host).

    A pinned fingerprint always means TLS, on every plane, with no plain-HTTP downgrade.
    """
    node_id = str(getattr(node, "id", "") or "")
    fingerprint = str(getattr(node, "tls_fingerprint", "") or "")
    if fingerprint:
        return WorkerTransportPolicy(node_id, MODE_TLS, fingerprint)
    if bool(getattr(node, "legacy_http", False)):
        return WorkerTransportPolicy(node_id, MODE_LEGACY_HTTP)
    endpoint = str(getattr(node, "host", "") or "") if host is None else host
    if not is_adb_forwarded(node) and is_same_host_endpoint(endpoint):
        return WorkerTransportPolicy(node_id, MODE_LOCAL_HTTP)
    return WorkerTransportPolicy(node_id, MODE_UNPINNED)


def node_transport_modes(node: Any) -> dict[str, str]:
    """Return `{plane_or_host: mode}` for every configured endpoint of `node` (for audits)."""
    planes: dict[str, str] = {}
    for plane in ("usb", "wifi"):
        try:
            host, port = node.plane_endpoint(plane)
        except (AttributeError, ValueError):
            host, port = "", 0
        if host and port:
            planes[plane] = worker_transport_policy(node, host).mode
    if not planes:
        planes["primary"] = worker_transport_policy(node).mode
    return planes


def node_transport_summary(node: Any) -> str:
    """Collapse a node's endpoint modes to one label (the least secure non-local mode wins)."""
    modes = set(node_transport_modes(node).values())
    for mode in (MODE_UNPINNED, MODE_LEGACY_HTTP, MODE_TLS, MODE_LOCAL_HTTP):
        if mode in modes:
            return mode
    return MODE_UNPINNED


def unpinned_error_message(node_id: str, endpoint: str = "") -> str:
    where = f" at {endpoint}" if endpoint else ""
    return (
        f"{node_id}{where}: no pinned TLS certificate, so the Master will not send it commands in plain text. "
        f"Run `pc sync` (or re-pair the phone) to pin it; temporary legacy fallback: `pc tls allow-http {node_id}`."
    )


def worker_base_url(node: Any, host: str, port: int) -> str:
    return f"{worker_transport_policy(node, host).scheme}://{format_host_port(host, int(port))}"


def worker_request(
    node: Any,
    host: str,
    port: int,
    path: str,
    *,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    method: str = "GET",
    require_tls: bool = False,
) -> urllib.request.Request:
    """Build a Master -> Worker request carrying the node's transport policy.

    Send it with :func:`build_worker_opener`; that opener refuses requests built any other way.
    When ``require_tls=True``, any plaintext fallback (``legacy_http`` or same-host plain HTTP)
    and any unpinned node are refused immediately with :class:`WorkerTLSPolicyError`.
    """
    policy = worker_transport_policy(node, host)
    endpoint = format_host_port(host, int(port))
    if require_tls and (policy.mode != MODE_TLS or not policy.fingerprint):
        raise WorkerTLSPolicyError(
            f"{policy.node_id} ({endpoint}): pinned TLS is strictly required for this operation "
            f"(current transport mode: {policy.mode}). Run `pc sync` or `pc tls pin {policy.node_id}` first."
        )
    url = f"{policy.scheme}://{endpoint}{path}"
    req = urllib.request.Request(url, data=data, headers=dict(headers or {}), method=method)
    req.pc_worker_policy = policy  # type: ignore[attr-defined]
    req.pc_require_tls = bool(require_tls)  # type: ignore[attr-defined]
    return req


def _policy_of(req: Any) -> WorkerTransportPolicy | None:
    policy = getattr(req, "pc_worker_policy", None)
    return policy if isinstance(policy, WorkerTransportPolicy) else None


def _refusal(req: Any, policy: WorkerTransportPolicy | None) -> urllib.error.URLError:
    endpoint = str(getattr(req, "host", "") or "")
    if policy is None:
        exc: WorkerTLSError = WorkerTLSPolicyError(
            f"Refused worker request to {endpoint}: it was not built with workertls.worker_request()."
        )
    else:
        exc = WorkerTLSPolicyError(unpinned_error_message(policy.node_id, endpoint))
    return urllib.error.URLError(exc)


_client_ctx: "ssl.SSLContext | None" = None
_client_ctx_lock = threading.Lock()


def build_client_ssl_context(
    *,
    client_cert_path: str | Path | None = None,
    client_key_path: str | Path | None = None,
) -> "ssl.SSLContext":
    """Build a TLS 1.2+ client SSLContext (with optional Master mTLS client certificate + key)."""
    _require_ssl()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with contextlib.suppress(ssl.SSLError):
        ctx.set_ciphers(_TLS12_CIPHERS)
    if client_cert_path is not None or client_key_path is not None:
        if client_cert_path is None or client_key_path is None:
            raise TLSIdentityError("Both client_cert_path and client_key_path are required for mTLS.")
        cert_p = Path(client_cert_path).expanduser()
        key_p = Path(client_key_path).expanduser()
        for p in (cert_p, key_p):
            if p.is_symlink() or not p.is_file():
                raise TLSIdentityError(f"Master client TLS file is missing or not a regular file: {p}")
        ctx.load_cert_chain(str(cert_p), str(key_p))
    return ctx


def client_context() -> "ssl.SSLContext":
    """Shared TLS 1.2+ client context: no CA, no hostname check; the pin is checked after the handshake."""
    global _client_ctx
    _require_ssl()
    with _client_ctx_lock:
        if _client_ctx is None:
            _client_ctx = build_client_ssl_context()
        return _client_ctx


def _handshake(sock: socket.socket, *, ssl_context: "ssl.SSLContext | None" = None) -> "ssl.SSLSocket":
    """Run the client TLS handshake with a bounded timeout, then restore the socket's own timeout.

    Long `/exec` calls use socket timeouts of hours; the handshake itself never needs that long.
    """
    ctx = ssl_context if ssl_context is not None else client_context()
    original = sock.gettimeout()
    bounded = CLIENT_HANDSHAKE_TIMEOUT_SEC if original is None else min(original, CLIENT_HANDSHAKE_TIMEOUT_SEC)
    sock.settimeout(bounded)
    tls_sock = ctx.wrap_socket(sock, server_hostname=None)
    tls_sock.settimeout(original)
    return tls_sock


def verify_pinned_peer(tls_sock: "ssl.SSLSocket", policy: WorkerTransportPolicy, endpoint: str) -> None:
    der = tls_sock.getpeercert(binary_form=True) or b""
    actual = fingerprint_der(der) if der else ""
    if not hmac.compare_digest(actual, policy.fingerprint):
        raise WorkerTLSPinMismatch(
            f"TLS certificate fingerprint mismatch for {policy.node_id} at {endpoint}: pinned "
            f"{short_fingerprint(policy.fingerprint)}..., worker presented "
            f"{short_fingerprint(actual) + '...' if actual else 'no certificate'}. Refusing to send commands "
            "(possible interception). If the phone was reinstalled or its ~/.phonecluster/tls was reset, "
            f"run `pc sync` to re-pin it or check with `pc tls status --probe`.",
            expected=policy.fingerprint,
            actual=actual,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that verifies the worker's pinned certificate before sending the request."""

    def __init__(
        self,
        host: str,
        *,
        pc_policy: WorkerTransportPolicy,
        pc_ssl_context: "ssl.SSLContext | None" = None,
        **kwargs: Any,
    ) -> None:
        kwargs.pop("context", None)
        kwargs.pop("check_hostname", None)
        super().__init__(host, context=pc_ssl_context or client_context(), **kwargs)
        self._pc_policy = pc_policy
        self._pc_ssl_context = pc_ssl_context

    def connect(self) -> None:
        http.client.HTTPConnection.connect(self)  # TCP only; the handshake below replaces HTTPSConnection's
        raw = self.sock
        endpoint = format_host_port(self.host, self.port)
        try:
            if self._pc_ssl_context is not None:
                tls_sock = _handshake(raw, ssl_context=self._pc_ssl_context)
            else:
                tls_sock = _handshake(raw)
        except (ssl.SSLError, OSError, ValueError) as exc:
            self.sock = None
            with contextlib.suppress(OSError):
                raw.close()
            raise WorkerTLSHandshakeError(
                f"TLS handshake with {self._pc_policy.node_id} at {endpoint} failed ({exc}). Is the worker "
                "upgraded and serving TLS? Run `pc sync` to update it, or check the worker log."
            ) from exc
        try:
            verify_pinned_peer(tls_sock, self._pc_policy, endpoint)
        except WorkerTLSError:
            self.sock = None
            _close_quietly(tls_sock)
            raise
        self.sock = tls_sock


class _WorkerHTTPHandler(urllib.request.HTTPHandler):
    """Plain HTTP only for explicit `legacy_http` nodes and same-host endpoints (when allowed)."""

    def __init__(self, *, allow_plaintext: bool = True) -> None:
        super().__init__()
        self._allow_plaintext = bool(allow_plaintext)

    def http_open(self, req: Any) -> Any:
        policy = _policy_of(req)
        if (
            not self._allow_plaintext
            or getattr(req, "pc_require_tls", False)
            or policy is None
            or policy.mode not in PLAINTEXT_MODES
        ):
            raise _refusal(req, policy)
        return super().http_open(req)


_HTTPSBase: Any = getattr(urllib.request, "HTTPSHandler", urllib.request.BaseHandler)


class _PinnedWorkerHTTPSHandler(_HTTPSBase):  # type: ignore[misc, valid-type]
    def __init__(self, *, ssl_context: "ssl.SSLContext | None" = None) -> None:
        # Not HTTPSHandler.__init__: it loads the public CA certificates, and workers are pinned instead.
        urllib.request.AbstractHTTPHandler.__init__(self)  # type: ignore[arg-type]
        self._ssl_context = ssl_context

    def https_open(self, req: Any) -> Any:
        policy = _policy_of(req)
        if policy is None or policy.mode != MODE_TLS or not policy.fingerprint:
            raise _refusal(req, policy)
        if ssl is None:
            raise urllib.error.URLError(WorkerTLSHandshakeError("This Python build has no ssl module."))

        def _connection(host: str, **kwargs: Any) -> _PinnedHTTPSConnection:
            return _PinnedHTTPSConnection(
                host,
                pc_policy=policy,
                pc_ssl_context=self._ssl_context,
                **kwargs,
            )

        return self.do_open(_connection, req)


def build_worker_opener(
    *,
    allow_plaintext: bool = True,
    client_cert_path: str | Path | None = None,
    client_key_path: str | Path | None = None,
    ssl_context: "ssl.SSLContext | None" = None,
) -> urllib.request.OpenerDirector:
    """Opener for Master -> Worker calls: no proxies, no redirects, pinned TLS, fail-closed plain HTTP.

    Pass ``client_cert_path`` + ``client_key_path`` (or a prebuilt ``ssl_context``) to present the
    Master's client certificate to workers enforcing mutual TLS (``require_mtls``).
    """
    eff_ctx = ssl_context
    if eff_ctx is None and (client_cert_path is not None or client_key_path is not None):
        eff_ctx = build_client_ssl_context(
            client_cert_path=client_cert_path,
            client_key_path=client_key_path,
        )
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        _WorkerHTTPHandler(allow_plaintext=allow_plaintext),
        _PinnedWorkerHTTPSHandler(ssl_context=eff_ctx),
    )


def probe_worker_certificate(
    host: str,
    port: int,
    timeout: float = 3.0,
    *,
    ssl_context: "ssl.SSLContext | None" = None,
) -> str:
    """Return the SHA-256 fingerprint a worker endpoint presents (handshake only, no request sent)."""
    raw = socket.create_connection((normalize_host(host), int(port)), timeout=timeout)
    try:
        if ssl_context is not None:
            tls_sock = _handshake(raw, ssl_context=ssl_context)
        else:
            tls_sock = _handshake(raw)
    except BaseException:
        with contextlib.suppress(OSError):
            raw.close()
        raise
    try:
        der = tls_sock.getpeercert(binary_form=True) or b""
    finally:
        _close_quietly(tls_sock)
    if not der:
        raise WorkerTLSHandshakeError(f"{format_host_port(host, port)} presented no certificate")
    return fingerprint_der(der)


# ---------------------------------------------------------------------------
# Master config helpers (used by `pc sync`, pairing, and `pc tls`)
# ---------------------------------------------------------------------------

TRANSPORT_MODE_LABELS = {
    MODE_TLS: "pinned TLS",
    MODE_LEGACY_HTTP: "PLAIN HTTP (legacy fallback)",
    MODE_LOCAL_HTTP: "same host (no network)",
    MODE_UNPINNED: "NOT PINNED (refused)",
}


def pin_node(node: Any, fingerprint: str) -> dict[str, Any]:
    """Pin `fingerprint` on an in-memory node and clear its plain-HTTP fallback; the caller saves the config.

    `status` is "pinned" (no earlier pin), "changed" (a different pin was replaced) or "unchanged".
    """
    clean = normalize_fingerprint(fingerprint)
    if not clean:
        raise ValueError("A TLS fingerprint is required.")
    previous = str(getattr(node, "tls_fingerprint", "") or "")
    cleared_http = bool(getattr(node, "legacy_http", False))
    node.tls_fingerprint = clean
    node.legacy_http = False
    status = "pinned" if not previous else ("changed" if previous != clean else "unchanged")
    return {
        "node_id": str(node.id),
        "status": status,
        "fingerprint": clean,
        "previous": previous,
        "legacy_http_cleared": cleared_http,
    }


def http_fallback_targets(nodes: Any, allow: bool) -> list[Any]:
    """`pc tls allow-http --unpinned` (nodes the Master refuses) or `deny-http --all` (nodes on plain HTTP)."""
    if allow:
        return [n for n in nodes if node_transport_summary(n) == MODE_UNPINNED]
    return [n for n in nodes if bool(getattr(n, "legacy_http", False))]


def set_http_fallback(nodes: Any, allow: bool) -> tuple[list[str], list[str]]:
    """Turn the explicit plain-HTTP fallback on or off for `nodes`; the caller saves the config.

    A pinned node always uses TLS, so allowing HTTP skips it. Returns `(changed_ids, skipped_pinned_ids)`.
    """
    changed: list[str] = []
    skipped: list[str] = []
    for n in nodes:
        if allow and getattr(n, "tls_fingerprint", ""):
            skipped.append(str(n.id))
            continue
        if bool(n.legacy_http) != allow:
            n.legacy_http = allow
            changed.append(str(n.id))
    return changed, skipped


def require_tls_blockers(nodes: Any) -> dict[str, str]:
    """Return `{node_id: mode}` for every node that keeps `network.require_worker_tls` from being turned on.

    Same-host nodes count too: once workers refuse plain HTTP, the Master's own worker needs a pin.
    """
    blockers: dict[str, str] = {}
    for n in nodes:
        mode = node_transport_summary(n)
        if mode != MODE_TLS:
            blockers[str(n.id)] = mode
    return blockers


def pin_node_fingerprint(config_path: str | Path, node_id: str, fingerprint: str) -> dict[str, Any]:
    """Pin `fingerprint` for `node_id` in the Master's cluster.json and clear its HTTP fallback."""
    clean = normalize_fingerprint(fingerprint)
    if not clean:
        raise ValueError("A TLS fingerprint is required.")
    for attempt in range(3):
        cfg = load_config(config_path)
        result = pin_node(cfg.get_node(node_id), clean)
        cleared_http = result.pop("legacy_http_cleared")
        if result["status"] == "unchanged" and not cleared_http:
            return result
        try:
            save_config(cfg, config_path)
        except ConfigConflictError:
            if attempt == 2:
                raise
            continue
        return result
    raise ConfigConflictError(f"Config '{config_path}' kept changing; retry.")  # pragma: no cover


# ---------------------------------------------------------------------------
# `python3 -m phonecluster.workertls` (runs on phones without loading the full CLI)
# ---------------------------------------------------------------------------

def _cmd_ensure(args: argparse.Namespace) -> int:
    out: dict[str, Any] = {"available": False}
    try:
        identity = ensure_worker_identity(
            args.tls_dir or None,
            common_name=f"phonecluster-{args.node_id}" if args.node_id else "phonecluster-worker",
        )
    except TLSIdentityError as exc:
        out["error"] = str(exc)
    else:
        if identity is None:
            out["error"] = f"openssl not found. {INSTALL_OPENSSL_HINT}"
        else:
            out.update(
                available=True,
                fingerprint=identity.fingerprint,
                created=identity.created,
                cert_path=str(identity.cert_path),
            )
    print(json.dumps(out))
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    try:
        identity = load_worker_identity(args.tls_dir or None)
    except TLSIdentityError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if identity is None:
        print("No worker TLS certificate yet. It is created when the worker starts (needs openssl).", file=sys.stderr)
        return 1
    print(identity.display_fingerprint)
    return 0


def _cmd_record(args: argparse.Namespace) -> int:
    try:
        result = pin_node_fingerprint(args.config, args.node_id, args.fingerprint)
    except (KeyError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m phonecluster.workertls",
        description="Worker TLS certificate helper used by `pc sync` (stdlib + openssl CLI).",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    p_ensure = sub.add_parser("ensure", help="Create this worker's certificate if missing; print JSON with its fingerprint")
    p_ensure.add_argument("--node-id", default="")
    p_ensure.add_argument("--tls-dir", default="")
    p_ensure.set_defaults(func=_cmd_ensure)
    p_show = sub.add_parser("show", help="Print this worker's certificate fingerprint")
    p_show.add_argument("--tls-dir", default="")
    p_show.set_defaults(func=_cmd_show)
    p_record = sub.add_parser("record", help="Pin a node's fingerprint in the Master's cluster.json")
    p_record.add_argument("--config", required=True)
    p_record.add_argument("--node-id", required=True)
    p_record.add_argument("--fingerprint", required=True)
    p_record.set_defaults(func=_cmd_record)
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
