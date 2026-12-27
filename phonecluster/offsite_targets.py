"""Where offsite backup copies can go: a mounted drive, an SFTP server or S3-compatible storage.

Each target stores small, already encrypted objects under plain names and offers the same five calls:
`prepare()`, `put(name, data)`, `fetch(name, sink)`, `list()` and `delete(name)`. They raise `TargetError`
with a sentence for people, which never contains a credential. What is copied, checked, recorded and
deleted is decided in `backup_offsite.py`.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import http.client
import io
import ipaddress
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .auth import (
    _is_non_public_ip,
    _SafeWebhookHTTPConnection,
    _SafeWebhookHTTPSConnection,
    is_webhook_target_unsafe,
)
from .backup_verify import _redact_text, _validate_private_config_file
from .ssh_helper import validate_ssh_host, validate_ssh_port, validate_ssh_user
from .state_vault import MAX_REMOTE_ARCHIVE_BYTES, _atomic_write_bytes, _nearest_existing_dir

# A backup archive is at most MAX_REMOTE_ARCHIVE_BYTES before encryption, which adds under a hundred bytes.
MAX_OBJECT_BYTES = MAX_REMOTE_ARCHIVE_BYTES + 1024 * 1024
OBJECT_PREFIX = "pcbackup1"  # every name this program writes starts with it
_BLOCK = 256 * 1024
_SEND_BLOCK = 64 * 1024  # http.client takes 8 KB otherwise, which is twice the work for a large upload
_KEEP_FREE_BYTES = 64 * 1024 * 1024
_REMOTE_PATH_RE = re.compile(r"^[A-Za-z0-9._/@+-]*$")
_SAFE_NAME_RE = re.compile(r"^" + OBJECT_PREFIX + r"[A-Za-z0-9._-]{1,200}$")
_BUCKET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,61}[A-Za-z0-9]$")
_REGION_RE = re.compile(r"^[A-Za-z0-9-]{1,40}$")
_ACCESS_KEY_RE = re.compile(r"^[A-Za-z0-9_+/=.-]{1,256}$")
_S3_CODE_RE = re.compile(rb"<Code>([A-Za-z0-9]{1,64})</Code>")


class TargetError(RuntimeError):
    """The target cannot be used now. The text is for people and holds no secrets."""


def _check_name(name: str) -> str:
    if not _SAFE_NAME_RE.fullmatch(name) or ".." in name:
        raise ValueError(f"Not a name of an offsite copy: {name!r}")
    return name


def _copy_capped(read: Callable[[int], bytes], sink: Any, limit: int = MAX_OBJECT_BYTES) -> None:
    total = 0
    while True:
        chunk = read(_BLOCK)
        if not chunk:
            return
        total += len(chunk)
        if total > limit:
            raise TargetError("The stored file is larger than any backup made here")
        sink.write(chunk)


# ---------------------------------------------------------------------------
# A USB drive or network folder mounted on the Master
# ---------------------------------------------------------------------------

def mount_problem(path: Path, own_dir: Path) -> str:
    """Why `path` is not on a separate, mounted drive, or ''.

    When a drive is unplugged its mount point stays behind as an ordinary, empty folder. Writing there
    would fill the SD card and protect nothing.
    """
    try:
        here = Path(os.path.realpath(_nearest_existing_dir(path)))
        mount = here
        while not os.path.ismount(mount):
            mount = mount.parent
        if mount == mount.parent:
            return f"No drive is mounted at {path}. Plug it in and mount it, then try again"
        if os.stat(here).st_dev == os.stat(_nearest_existing_dir(own_dir)).st_dev:
            return f"{path} is on the same disk as the backups themselves. Is the other drive plugged in and mounted?"
    except OSError as exc:
        return f"Cannot reach the drive at {path}: {exc.strerror or exc}"
    from .secrets_store import _is_path_on_tmpfs

    if _is_path_on_tmpfs(here):
        return f"{path} is kept in memory only and is empty after a restart. Choose a folder on a drive"
    return ""


def _disk(path: Path) -> str:
    """The physical disk below `path`, or '' if the system does not say."""
    dev = os.stat(_nearest_existing_dir(path)).st_dev
    node = os.path.realpath(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}")
    return os.path.dirname(node) if os.path.exists(f"{node}/partition") else node if os.path.exists(node) else ""


def same_disk(path: Path, own_dir: Path) -> bool:
    """Whether both are on one disk, such as two partitions of the same SD card. They then die together."""
    try:
        return bool(_disk(path)) and _disk(path) == _disk(own_dir)
    except OSError:
        return False


class LocalDirTarget:
    def __init__(self, path: Path, *, own_dir: Path, mount_check: Callable[[Path, Path], str] = mount_problem) -> None:
        self.path = path
        self._own_dir = own_dir
        self._mount_check = mount_check

    def _require_mount(self) -> None:
        problem = self._mount_check(self.path, self._own_dir)
        if problem:
            raise TargetError(problem)

    @contextlib.contextmanager
    def _errors(self, doing: str) -> Iterator[None]:
        try:
            yield
        except (OSError, ValueError) as exc:
            raise TargetError(f"Cannot {doing} {self.path}: {getattr(exc, 'strerror', None) or exc}") from None

    def prepare(self) -> None:
        self._require_mount()
        with self._errors("create the folder"):
            self.path.mkdir(mode=0o700, parents=True, exist_ok=True)
            for left in self.path.glob(f".{OBJECT_PREFIX}*.tmp"):  # from a write that lost power
                if time.time() - left.lstat().st_mtime > 86400:
                    left.unlink()

    def put(self, name: str, data: bytes) -> None:
        self._require_mount()
        dest = self.path / _check_name(name)
        with self._errors("write to"):
            if shutil.disk_usage(self.path).free < len(data) + _KEEP_FREE_BYTES:
                raise TargetError(f"The drive at {self.path} is full. Free some space or keep fewer copies")
            _atomic_write_bytes(dest, data, mode=0o600)
            fd = os.open(self.path, os.O_RDONLY)
            try:
                with contextlib.suppress(OSError):  # some network file systems cannot do this for a folder
                    os.fsync(fd)
            finally:
                os.close(fd)
        problem = self._mount_check(self.path, self._own_dir)
        if problem:  # unplugged just now: do not leave the copy on the SD card
            with contextlib.suppress(OSError):
                dest.unlink()
            raise TargetError(problem)

    def fetch(self, name: str, sink: Any) -> None:
        self._require_mount()
        with self._errors("read from"):
            fd = os.open(self.path / _check_name(name), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as fh:
                if hasattr(os, "posix_fadvise"):  # read the drive, not the copy still in memory
                    with contextlib.suppress(OSError):
                        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                _copy_capped(fh.read, sink)

    def list(self) -> dict[str, int]:
        self._require_mount()
        with self._errors("read"):
            if not self.path.is_dir():
                return {}
            return {p.name: p.stat().st_size for p in self.path.iterdir()
                    if _SAFE_NAME_RE.fullmatch(p.name) and p.is_file() and not p.is_symlink()}

    def delete(self, name: str) -> None:
        self._require_mount()
        with self._errors("delete from"):
            (self.path / _check_name(name)).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# SFTP
# ---------------------------------------------------------------------------

def validate_remote_path(raw: str, what: str) -> str:
    path = str(raw or "").strip().rstrip("/") or ("/" if str(raw or "").strip().startswith("/") else "")
    if not _REMOTE_PATH_RE.fullmatch(path) or ".." in path.split("/") or path.startswith("-"):
        raise ValueError(f"{what} may only contain letters, digits and . _ - + @ /, without '..' (got {raw!r})")
    return path


def _private_tmp() -> tempfile.TemporaryDirectory:
    """A private folder, in memory if there is room, so that a copy does not wear the SD card."""
    shm = "/dev/shm"
    try:
        if os.access(shm, os.W_OK) and shutil.disk_usage(shm).free > 4 * MAX_OBJECT_BYTES:
            return tempfile.TemporaryDirectory(prefix="pc-offsite-", dir=shm)
    except OSError:
        pass
    return tempfile.TemporaryDirectory(prefix="pc-offsite-")


class SftpTarget:
    """The system `sftp` in batch mode. Needs no shell on the other side, so storage boxes work too."""

    def __init__(self, *, host: str, user: str = "", port: int = 22, path: str = "", key_file: str = "",
                 runner: Callable[..., Any] | None = None) -> None:
        self.host = validate_ssh_host(host)
        self.user = validate_ssh_user(user)
        self.port = validate_ssh_port(port)
        self.path = validate_remote_path(path, "The SFTP folder")
        self.key_file = key_file
        self._runner = runner or subprocess.run

    def _argv(self) -> list[str]:
        argv = [shutil.which("sftp") or "sftp", "-b", "-", "-P", str(self.port)]
        for opt in ("BatchMode=yes", "StrictHostKeyChecking=yes", "PasswordAuthentication=no",
                    "KbdInteractiveAuthentication=no", "ConnectTimeout=15", "ServerAliveInterval=15",
                    "ServerAliveCountMax=4"):
            argv += ["-o", opt]
        if self.key_file:
            try:
                key = _validate_private_config_file(Path(self.key_file).expanduser())
            except (ValueError, OSError) as exc:
                raise TargetError(f"The SSH key cannot be used: {exc}") from None
            argv += ["-i", str(key), "-o", "IdentitiesOnly=yes"]
        host = f"[{self.host}]" if ":" in self.host else self.host
        return argv + ["--", f"{self.user}@{host}" if self.user else host]

    def _run(self, lines: list[str], *, timeout: float = 120.0, cd: bool = True) -> str:
        batch = ([f'cd "{self.path}"'] if cd and self.path else []) + lines
        try:
            res = self._runner(self._argv(), input="\n".join(batch) + "\n", shell=False, capture_output=True,
                               text=True, errors="replace", timeout=timeout, env={**os.environ, "LC_ALL": "C"})
        except FileNotFoundError:
            raise TargetError("The 'sftp' program is missing. Install it: sudo apt install openssh-client") from None
        except subprocess.TimeoutExpired:
            raise TargetError(f"{self.host} took too long to answer") from None
        except OSError as exc:
            raise TargetError(f"Cannot start sftp: {exc.strerror or exc}") from None
        if res.returncode != 0:
            raise TargetError(self._explain(str(res.stderr or "")))
        return str(res.stdout or "")

    def _explain(self, stderr: str) -> str:
        low = stderr.lower()
        login = f"sftp -P {self.port} " + (f"{self.user}@" if self.user else "") + self.host
        known = self.host if self.port == 22 else f"[{self.host}]:{self.port}"
        if "identification has changed" in low:
            return (f"{self.host} shows another host key than before, so nothing was sent. This happens after a "
                    f"reinstall, but also when someone intercepts the connection. Ask the owner of the server first. "
                    f"Only then remove the old key with: ssh-keygen -R '{known}'")
        if "host key" in low and ("verification failed" in low or "is known for" in low):
            return (f"{self.host} is not known here yet. Run `{login}` once as the user that runs the dashboard, "
                    "compare the fingerprint with the one your provider shows, and answer 'yes' if they are the same")
        if "permission denied" in low and ("publickey" in low or "password" in low or "keyboard" in low):
            return (f"{self.host} refused the login. Only an SSH key without a passphrase works here: add its public "
                    "key (the .pub file) on the server")
        last = [ln.strip() for ln in stderr.splitlines() if ln.strip()]
        return f"SFTP to {self.host} failed: {_redact_text(last[-1], [])[:200] if last else 'no reason given'}"

    def prepare(self) -> None:
        parts = [p for p in self.path.split("/") if p]
        root = "/" if self.path.startswith("/") else ""
        self._run([f'-mkdir "{root}{"/".join(parts[:n])}"' for n in range(1, len(parts) + 1)] + ["pwd"], cd=False)

    def put(self, name: str, data: bytes) -> None:
        with _private_tmp() as td:
            self._run(self._upload(name, data, Path(td)), timeout=2 * 3600.0)

    def fetch(self, name: str, sink: Any) -> None:
        with _private_tmp() as td:
            local = Path(td) / "download"
            self._run([f'get "{_check_name(name)}" "{local}"'], timeout=2 * 3600.0)
            self._read(local, name, sink)

    def put_and_fetch(self, name: str, data: bytes, sink: Any) -> None:
        """Both with one login, which takes longer than sending a small backup. After an error the copy may be there."""
        with _private_tmp() as td:
            local = Path(td) / "download"
            self._run([*self._upload(name, data, Path(td)), f'get "{name}" "{local}"'], timeout=4 * 3600.0)
            self._read(local, name, sink)

    @staticmethod
    def _upload(name: str, data: bytes, folder: Path) -> list[str]:
        local = folder / "upload"
        _check_name(name)
        _atomic_write_bytes(local, data, mode=0o600)
        # Some servers refuse to rename onto a file. One with this name was never recorded as a copy.
        return [f'put -f "{local}" ".{name}.part"', f'-rm "{name}"', f'rename ".{name}.part" "{name}"']

    def _read(self, local: Path, name: str, sink: Any) -> None:
        try:
            with open(local, "rb") as fh:
                _copy_capped(fh.read, sink)
        except OSError as exc:
            raise TargetError(f"Cannot read {name} back from {self.host}: {exc.strerror or exc}") from None

    @staticmethod
    def _parse_listing(out: str) -> dict[str, int]:
        found: dict[str, int] = {}
        for line in out.splitlines():
            cols = line.split()
            if len(cols) >= 6 and cols[0].startswith("-") and cols[4].isdigit() and _SAFE_NAME_RE.fullmatch(cols[-1]):
                found[cols[-1]] = int(cols[4])
        return found

    def list(self) -> dict[str, int]:
        return self._parse_listing(self._run(["ls -ln"]))

    def delete(self, name: str) -> None:
        # rm also fails for a file that is already gone, so ask what is left.
        if name in self._parse_listing(self._run([f'-rm "{_check_name(name)}"', "ls -ln"])):
            raise TargetError(f"{self.host} did not delete {name}")


# ---------------------------------------------------------------------------
# S3-compatible storage
# ---------------------------------------------------------------------------

def _uri_encode(text: str, *, keep_slash: bool = False) -> str:
    """Percent-encoding exactly as Signature Version 4 wants it."""
    return urllib.parse.quote(text, safe="-_.~/" if keep_slash else "-_.~")


def canonical_query(query: dict[str, str]) -> str:
    pairs = sorted((_uri_encode(k), _uri_encode(v)) for k, v in query.items())
    return "&".join(f"{k}={v}" for k, v in pairs)


def sign_v4(*, method: str, path: str, query: dict[str, str], headers: dict[str, str], payload_sha256: str,
            access_key_id: str, secret_access_key: str, region: str, when: datetime) -> str:
    """The `Authorization` header of AWS Signature Version 4 for S3. `path` is not encoded yet."""
    stamp = when.strftime("%Y%m%dT%H%M%SZ")
    signed = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    names = ";".join(sorted(signed))
    request = "\n".join([
        method, _uri_encode(path, keep_slash=True), canonical_query(query),
        "".join(f"{k}:{signed[k]}\n" for k in sorted(signed)), names, payload_sha256,
    ])
    scope = f"{stamp[:8]}/{region}/s3/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(request.encode("utf-8")).hexdigest()])
    key = b"AWS4" + secret_access_key.encode("utf-8")
    for part in scope.split("/"):
        key = hmac.new(key, part.encode("utf-8"), hashlib.sha256).digest()
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"AWS4-HMAC-SHA256 Credential={access_key_id}/{scope},SignedHeaders={names},Signature={signature}"


def validate_s3_endpoint(raw: Any, *, allow_http: bool = False) -> tuple[str, str, int]:
    """`(scheme, host, port)` of a storage address like https://s3.eu-central-003.backblazeb2.com."""
    text = str(raw or "").strip().rstrip("/")
    try:
        url = urllib.parse.urlsplit(text)
        port = url.port
    except ValueError:
        raise ValueError("The S3 address is not a valid URL") from None
    if url.username is not None or url.password is not None or "@" in url.netloc:
        raise ValueError("The S3 address must not contain a login")
    if url.scheme not in ("http", "https") or not url.hostname or url.path or url.query or url.fragment:
        raise ValueError("The S3 address must look like https://s3.example.com, without a bucket or path")
    if is_webhook_target_unsafe(text, resolve_dns=False):
        raise ValueError("The S3 address points to a blocked address (link-local, metadata or multicast)")
    try:
        validate_ssh_host(url.hostname)  # the same characters are safe here
    except ValueError:
        raise ValueError("The S3 address has an invalid host name") from None
    if url.scheme == "http":
        if not allow_http:
            raise ValueError("The S3 address must start with https://. Only for storage in your own network you can "
                             "allow http (--allow-http)")
        try:
            public = not _is_non_public_ip(ipaddress.ip_address(url.hostname))
        except ValueError:
            public = False  # a name: its address is checked when connecting
        if public:
            raise ValueError("The S3 address is on the internet. Only https is allowed there")
    return url.scheme, url.hostname, port or (443 if url.scheme == "https" else 80)


class S3Target:
    def __init__(self, *, endpoint: str, bucket: str, access_key_id: str, secret_access_key: str,
                 region: str = "us-east-1", prefix: str = "", path_style: bool = True, allow_http: bool = False,
                 now_fn: Callable[[], float] | None = None, ssl_context: ssl.SSLContext | None = None) -> None:
        self.scheme, self.host, self.port = validate_s3_endpoint(endpoint, allow_http=allow_http)
        self.bucket = validate_bucket(bucket)
        self.region = region
        self.prefix = f"{prefix.strip('/')}/" if prefix.strip("/") else ""
        self.path_style = path_style
        self._access_key_id = access_key_id
        self._secret = secret_access_key
        self._now = now_fn or time.time
        self._ssl = ssl_context
        if not path_style:
            self.host = f"{self.bucket}.{self.host}"

    @contextlib.contextmanager
    def _request(self, method: str, name: str = "", query: dict[str, str] | None = None,
                 body: bytes = b"") -> Iterator[http.client.HTTPResponse]:
        path = (f"/{self.bucket}" if self.path_style else "") + (f"/{self.prefix}{name}" if name else "")
        path = path or "/"
        when = datetime.fromtimestamp(self._now(), tz=timezone.utc)
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port != (443 if self.scheme == "https" else 80):
            host += f":{self.port}"
        digest = hashlib.sha256(body).hexdigest()  # the storage refuses an upload that does not match it
        headers = {"Host": host, "x-amz-date": when.strftime("%Y%m%dT%H%M%SZ"), "x-amz-content-sha256": digest}
        headers["Authorization"] = sign_v4(
            method=method, path=path, query=query or {}, headers=headers, payload_sha256=digest,
            access_key_id=self._access_key_id, secret_access_key=self._secret, region=self.region, when=when)
        url = _uri_encode(path, keep_slash=True) + (f"?{canonical_query(query)}" if query else "")
        peers: list[str] = []
        conn: http.client.HTTPConnection
        if self.scheme == "https":
            conn = _SafeWebhookHTTPSConnection(self.host, self.port, timeout=60, _pc_peer_out=peers, blocksize=_SEND_BLOCK,
                                               context=self._ssl or ssl.create_default_context())
        else:
            conn = _SafeWebhookHTTPConnection(self.host, self.port, timeout=60, _pc_peer_out=peers, blocksize=_SEND_BLOCK)
        try:
            conn.connect()
            if self.scheme == "http" and not _is_non_public_ip(ipaddress.ip_address(peers[-1])):
                raise TargetError(f"{self.host} is on the internet. Only https is allowed there")
            if method == "PUT":
                headers["Content-Length"] = str(len(body))
            # A stream is sent in blocks, each with its own time limit. A slow line may need long for all of it.
            conn.request(method, url, body=io.BytesIO(body) if method == "PUT" else None, headers=headers)
            yield conn.getresponse()
        except ssl.SSLCertVerificationError:
            raise TargetError(f"The certificate of {self.host} is not valid, so nothing was sent") from None
        except (OSError, http.client.HTTPException) as exc:
            why = str(getattr(exc, "strerror", None) or exc or type(exc).__name__).replace("webhook ", "")
            raise TargetError(f"Cannot reach the storage at {self.host}: {why[:200]}") from None
        finally:
            conn.close()

    def _fail(self, resp: http.client.HTTPResponse, doing: str) -> TargetError:
        # Only the short code: the rest of an answer can repeat parts of the request.
        found = _S3_CODE_RE.search(resp.read(64 * 1024))
        code = found.group(1).decode("ascii") if found else ""
        hint = {
            "InvalidAccessKeyId": "The access key ID is wrong",
            "SignatureDoesNotMatch": "The secret access key is wrong, or the region",
            "AccessDenied": "The secret is wrong, or this access key may not list, read, write and delete here",
            "NoSuchBucket": f"There is no bucket '{self.bucket}'. Create it first",
            "NoSuchKey": "The copy is not there any more",
            "RequestTimeTooSkewed": "The clock of this Master is wrong. Set the time first",
            "AuthorizationHeaderMalformed": f"The region '{self.region}' is wrong",
        }.get(code)
        if hint is None and 300 <= resp.status < 400:
            hint = "The storage points to another address. Check the address and the region"
        return TargetError(f"{self.host} refused to {doing} (HTTP {resp.status}{f', {code}' if code else ''})"
                           + (f". {hint}" if hint else ""))

    def prepare(self) -> None:
        """Buckets are made by their owner."""

    def put(self, name: str, data: bytes) -> None:
        with self._request("PUT", _check_name(name), body=data) as resp:
            if resp.status not in (200, 201, 204):
                raise self._fail(resp, "store a copy")

    def fetch(self, name: str, sink: Any) -> None:
        with self._request("GET", _check_name(name)) as resp:
            if resp.status != 200:
                raise self._fail(resp, "send a copy")
            _copy_capped(resp.read, sink)

    def list(self) -> dict[str, int]:
        found: dict[str, int] = {}
        want = self.prefix + OBJECT_PREFIX
        token = ""
        for _page in range(200):
            query = {"list-type": "2", "prefix": want}
            if token:
                query["continuation-token"] = token
            with self._request("GET", query=query) as resp:
                if resp.status != 200:
                    raise self._fail(resp, "list the copies")
                page = io.BytesIO()
                _copy_capped(resp.read, page, 8 * 1024 * 1024)
            raw = page.getvalue()
            try:
                if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
                    raise ValueError("unexpected document type")
                root = ET.fromstring(raw)
                fields = {el: el.tag.rsplit("}", 1)[-1] for el in root.iter()}
                if fields[root] != "ListBucketResult":
                    raise ValueError("not a bucket listing")
                for item in (el for el in root if fields[el] == "Contents"):
                    row = {fields[el]: el.text or "" for el in item}
                    name = row["Key"][len(self.prefix):]
                    if row["Key"].startswith(want) and _SAFE_NAME_RE.fullmatch(name):
                        found[name] = int(row["Size"])
                top = {fields[el]: el.text or "" for el in root if fields[el] in ("IsTruncated", "NextContinuationToken")}
            except (ET.ParseError, KeyError, ValueError):
                raise TargetError(f"{self.host} sent a listing that cannot be read") from None
            token = top.get("NextContinuationToken", "")
            if top.get("IsTruncated") != "true":
                return found
            if not token:
                break
        raise TargetError(f"{self.host} did not finish its listing")

    def delete(self, name: str) -> None:
        with self._request("DELETE", _check_name(name)) as resp:
            if resp.status not in (200, 202, 204, 404):
                raise self._fail(resp, "delete an old copy")


def validate_bucket(raw: Any) -> str:
    bucket = str(raw or "").strip()
    if not _BUCKET_RE.fullmatch(bucket) or ".." in bucket:
        raise ValueError("The bucket name must be 3 to 63 letters, digits, dots or dashes")
    return bucket


def validate_region(raw: Any) -> str:
    region = str(raw or "us-east-1").strip()
    if not _REGION_RE.fullmatch(region):
        raise ValueError("The region may only contain letters, digits and dashes")
    return region


def validate_access_key_id(raw: Any) -> str:
    key_id = str(raw or "").strip()
    if not _ACCESS_KEY_RE.fullmatch(key_id):
        raise ValueError("The access key ID is missing or has invalid characters")
    return key_id
