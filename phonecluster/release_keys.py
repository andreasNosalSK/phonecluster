"""Trust the maintainer's release-signing key on a phone (`pc update trust-key`).

PhoneCluster releases are annotated ``vX.Y.Z`` tags signed with the maintainer's own SSH or GPG
key (``scripts/release.sh``). ``pc update`` and ``install.sh`` only count a signature as valid
when a key trusted on the phone verifies it. This module makes that one step:

* SSH public keys are written to ``~/.config/phonecluster/allowed_signers`` (0600, outside the
  checkout) and the checkout's own ``.git/config`` gets ``gpg.ssh.allowedSignersFile``. Nothing
  outside PhoneCluster changes, and the same file works for ``pc auto-update config --allowed-signers``.
* GPG keys are imported into the user's keyring and given ultimate owner trust, which is what
  ``git -c gpg.minTrustLevel=fully`` needs.

A key is trusted only after its fingerprint was confirmed: ``--fingerprint`` must match exactly,
or the user types ``yes`` at the prompt, or passes ``--yes``. A key read from a URL proves nothing
by itself (whoever controls that URL controls the key), so compare the fingerprint with one the
maintainer published elsewhere.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

MAX_KEY_BYTES = 64 * 1024
SIGNER_PRINCIPAL = "phonecluster-release"
SSH_KEY_TYPES = (
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
)
_PGP_BEGIN = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
_PGP_END = "-----END PGP PUBLIC KEY BLOCK-----"
_COMMENT_RE = re.compile(r"[^A-Za-z0-9 ._@+:-]")


class TrustKeyError(Exception):
    """The key could not be read, parsed, confirmed or stored."""


@dataclass(frozen=True)
class SshKey:
    key_type: str
    blob_b64: str
    comment: str = ""

    @property
    def fingerprint(self) -> str:
        """Same format as ``ssh-keygen -lf``: ``SHA256:<unpadded base64>``."""
        digest = hashlib.sha256(base64.b64decode(self.blob_b64)).digest()
        return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")

    def signer_line(self) -> str:
        comment = f" {self.comment}" if self.comment else ""
        return f'{SIGNER_PRINCIPAL} namespaces="git" {self.key_type} {self.blob_b64}{comment}\n'


@dataclass(frozen=True)
class GpgKey:
    armored: str
    fingerprints: tuple[str, ...]
    uids: tuple[str, ...] = ()


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to other https:// URLs, so a key URL can never fall back to plain http."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if not str(newurl).lower().startswith("https://"):
            raise urllib.error.URLError(f"refusing a redirect to a non-https URL: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_signers_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "phonecluster" / "allowed_signers"


def read_key_source(source: str, *, timeout: float = 15.0) -> str:
    """Read key text from a local file or an https:// URL (never plain http)."""
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", source):
        if not source.lower().startswith("https://"):
            raise TrustKeyError("Key URLs must use https://.")
        req = urllib.request.Request(source, headers={"User-Agent": "phonecluster-trust-key"})
        opener = urllib.request.build_opener(_HttpsOnlyRedirects())
        try:
            with opener.open(req, timeout=timeout) as resp:  # https only, checked above and on redirects
                data = resp.read(MAX_KEY_BYTES + 1)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise TrustKeyError(f"Could not download the key from {source}: {exc}") from exc
    else:
        path = Path(source).expanduser()
        try:
            with path.open("rb") as fh:
                data = fh.read(MAX_KEY_BYTES + 1)
        except OSError as exc:
            raise TrustKeyError(f"Could not read the key file {path}: {exc}") from exc
    if len(data) > MAX_KEY_BYTES:
        raise TrustKeyError(f"The key is larger than {MAX_KEY_BYTES // 1024} KB; that is not a public key.")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TrustKeyError("The key is not text (expected an SSH .pub line or an armored GPG public key).") from exc


def _parse_ssh_line(line: str) -> SshKey | None:
    fields = line.split()
    for idx, field_ in enumerate(fields):
        if field_ in SSH_KEY_TYPES and idx + 1 < len(fields):
            key_type, blob = field_, fields[idx + 1]
            try:
                raw = base64.b64decode(blob, validate=True)
            except (ValueError, TypeError):
                raise TrustKeyError(f"The {key_type} key is not valid base64.") from None
            # The blob starts with the length-prefixed key type; a mismatch means a broken or edited key.
            if len(raw) < 4:
                raise TrustKeyError(f"The {key_type} key is truncated.")
            name_len = int.from_bytes(raw[:4], "big")
            if raw[4:4 + name_len].decode("ascii", "replace") != key_type:
                raise TrustKeyError(f"The key data does not match its type {key_type}.")
            comment = _COMMENT_RE.sub("", " ".join(fields[idx + 2:]))[:80].strip()
            return SshKey(key_type, blob, comment)
    return None


def parse_ssh_keys(text: str) -> list[SshKey]:
    keys: list[SshKey] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key = _parse_ssh_line(line)
        if key is not None and all(k.blob_b64 != key.blob_b64 for k in keys):
            keys.append(key)
    return keys


def _gpg_binary() -> str:
    gpg = shutil.which("gpg") or shutil.which("gpg2")
    if not gpg:
        raise TrustKeyError("gpg is not installed (Termux: pkg install gnupg; Debian: apt install gnupg).")
    return gpg


def _run_gpg(args: list[str], *, input_text: str | None = None, home: str | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ, LC_ALL="C")
    if home:
        env["GNUPGHOME"] = home
    return subprocess.run(
        [_gpg_binary(), "--batch", "--no-tty", *args],
        input=input_text, capture_output=True, text=True, env=env, timeout=60,
    )


def parse_gpg_key(text: str) -> GpgKey | None:
    if _PGP_BEGIN not in text:
        return None
    start = text.index(_PGP_BEGIN)
    end = text.find(_PGP_END, start)
    if end < 0:
        raise TrustKeyError("The GPG key block is incomplete (no END line).")
    armored = text[start:end + len(_PGP_END)] + "\n"
    # List the key in a throwaway keyring so nothing is imported before the user confirmed it.
    with tempfile.TemporaryDirectory(prefix="pc-gpg-") as home:
        os.chmod(home, 0o700)
        proc = _run_gpg(["--with-colons", "--import-options", "show-only", "--import"], input_text=armored, home=home)
    if proc.returncode != 0:
        raise TrustKeyError(f"gpg could not read the key: {proc.stderr.strip()[:300]}")
    fprs: list[str] = []
    uids: list[str] = []
    expect_primary_fpr = False
    for row in proc.stdout.splitlines():
        cols = row.split(":")
        if cols[0] == "pub":
            expect_primary_fpr = True
        elif cols[0] == "fpr" and expect_primary_fpr and len(cols) > 9:
            fprs.append(cols[9].upper())
            expect_primary_fpr = False
        elif cols[0] == "sub":
            expect_primary_fpr = False
        elif cols[0] == "uid" and len(cols) > 9:
            uids.append(_COMMENT_RE.sub("", cols[9])[:80])
    if not fprs:
        raise TrustKeyError("The GPG block contains no public key.")
    return GpgKey(armored, tuple(fprs), tuple(uids))


def parse_key(text: str) -> SshKey | GpgKey:
    """Parse exactly one SSH public key or one armored GPG public key block."""
    gpg_key = parse_gpg_key(text)
    if gpg_key is not None:
        return gpg_key
    ssh_keys = parse_ssh_keys(text)
    if len(ssh_keys) > 1:
        raise TrustKeyError("The file holds several SSH keys; trust them one at a time.")
    if not ssh_keys:
        raise TrustKeyError(
            "No public key found. Expected an SSH public key (ssh-ed25519 AAAA...) or an armored GPG public key."
        )
    return ssh_keys[0]


def key_fingerprints(key: SshKey | GpgKey) -> list[str]:
    return [key.fingerprint] if isinstance(key, SshKey) else list(key.fingerprints)


def _normalize_fp(value: str) -> str:
    value = value.strip()
    if value.upper().startswith("SHA256:"):
        return "SHA256:" + value[7:].rstrip("=")
    return re.sub(r"[\s:]", "", value).upper()


def fingerprint_matches(key: SshKey | GpgKey, expected: str) -> bool:
    want = _normalize_fp(expected)
    if not want:
        return False
    for fp in key_fingerprints(key):
        have = _normalize_fp(fp)
        # GPG: accept the full fingerprint or its 16-hex long key ID; never shorter IDs.
        if have == want or (isinstance(key, GpgKey) and len(want) >= 16 and have.endswith(want)):
            return True
    return False


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    if path.is_symlink():
        raise TrustKeyError(f"{path} is a symlink; refusing to write through it.")
    fd, tmp = tempfile.mkstemp(prefix=".allowed_signers.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def trust_ssh_key(key: SshKey, repo: Path, *, signers_file: Path | None = None) -> Path:
    """Add ``key`` to the PhoneCluster allowed-signers file and point the checkout at it."""
    path = signers_file or default_signers_file()
    existing = path.read_text(encoding="utf-8") if path.is_file() else ""
    if any(key.blob_b64 in line.split() for line in existing.splitlines()):
        updated = existing
    else:
        updated = existing + ("" if not existing or existing.endswith("\n") else "\n") + key.signer_line()
    _write_private(path, updated)
    _git_config(repo, "gpg.ssh.allowedSignersFile", str(path))
    return path


def trust_gpg_key(key: GpgKey) -> None:
    proc = _run_gpg(["--import"], input_text=key.armored)
    if proc.returncode != 0:
        raise TrustKeyError(f"gpg --import failed: {proc.stderr.strip()[:300]}")
    ownertrust = "".join(f"{fp}:6:\n" for fp in key.fingerprints)
    proc = _run_gpg(["--import-ownertrust"], input_text=ownertrust)
    if proc.returncode != 0:
        raise TrustKeyError(f"gpg --import-ownertrust failed: {proc.stderr.strip()[:300]}")


def _git_config(repo: Path, key: str, value: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "config", key, value],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    if proc.returncode != 0:
        raise TrustKeyError(f"git config {key} failed: {proc.stderr.strip()[:300]}")


def trusted_ssh_keys(repo: Path) -> tuple[str, list[str]]:
    """(allowed-signers path or "", fingerprints in it) for ``pc update status``."""
    proc = subprocess.run(
        ["git", "-C", str(repo), "config", "--get", "gpg.ssh.allowedSignersFile"],
        capture_output=True, text=True, stdin=subprocess.DEVNULL,
    )
    raw = proc.stdout.strip() if proc.returncode == 0 else ""
    if not raw:
        return "", []
    path = Path(raw).expanduser()
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return str(path), []
    fps = []
    for line in text.splitlines():
        try:
            key = _parse_ssh_line(line.strip()) if line.strip() and not line.startswith("#") else None
        except TrustKeyError:
            key = None
        if key is not None:
            fps.append(key.fingerprint)
    return str(path), fps
