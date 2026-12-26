"""Choose, verify and check out the PhoneCluster release that a git checkout runs.

``pc update`` uses :func:`update_checkout`. ``install.sh`` applies the same rules
in bash, because a fresh ``curl | bash`` install has to verify its ref before any
repository code runs. ``tests/test_release_pinning.py`` runs both through the
same scenarios, so change their rules and messages together.

* ``ref`` (``--ref`` / ``PHONECLUSTER_REF``) names a tag, a commit id or a branch
  of ``origin``. Branches move, so they print a warning. A ref of 7 to 64 hex
  digits always means a commit id: a tag or branch with that name that points
  elsewhere makes the ref ambiguous and is refused, so it cannot redirect a pin.
* Without a ref the newest ``vMAJOR.MINOR.PATCH`` tag is used. While no release
  tag exists, the tip of ``origin/main`` is used with a warning.
* A signed tag must pass ``git tag -v`` and a signed commit ``git verify-commit``.
  An invalid signature is refused. One from an unknown key (such as GitHub's
  merge key) counts as unsigned, unless ``require_signed`` is set.
* An unsigned target must fast-forward the current checkout, and the incoming
  commits are printed first. ``require_signed`` refuses unsigned targets; it is also
  on when the checkout's git config has ``phonecluster.requireSigned=true``
  (``pc update require-signed on``).
* :func:`release_status` says, without fetching, whether the checkout runs a verified
  signed release or unsigned code (``pc update status``, ``pc doctor``).
* The checkout ends on a detached HEAD at the verified commit.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import IO, Iterator

REMOTE = "origin"
FALLBACK_BRANCH = "main"
LOG_LIMIT = 20

RELEASE_TAG_RE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,127}")
_COMMIT_ID_RE = re.compile(r"[0-9a-fA-F]{7,64}")
_SIGNATURE_RE = re.compile(
    r"^-----BEGIN (?:PGP SIGNATURE|SSH SIGNATURE|SIGNED MESSAGE)-----$", re.MULTILINE
)
# Terminal controls (C0 except tab and newline, DEL, C1) and bidi overrides.
_UNSAFE_TEXT_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩]")
_TRUE_VALUES = {"1", "true", "yes", "on"}


class UpdateError(Exception):
    """The update was refused or failed; the checkout was left as it was."""


@dataclass(frozen=True)
class Target:
    name: str  # tag, commit id or branch name
    kind: str  # "tag", "commit" or "branch"
    commit: str  # full commit id
    explicit: bool  # named by the user rather than picked by default
    verified: bool = False  # a trusted key verified its signature (set by update_checkout)


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


# Stored in the checkout's own .git/config by `pc update require-signed on`; install.sh reads it too.
REQUIRE_SIGNED_CONFIG_KEY = "phonecluster.requireSigned"


def config_requires_signed(repo: Path) -> bool:
    """Whether this checkout was told to accept only verified signed releases."""
    proc = _git(Path(repo), "config", "--bool", REQUIRE_SIGNED_CONFIG_KEY, check=False)
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def set_config_requires_signed(repo: Path, enabled: bool) -> None:
    if enabled:
        _git(Path(repo), "config", "--bool", REQUIRE_SIGNED_CONFIG_KEY, "true")
    else:
        _git(Path(repo), "config", "--unset-all", REQUIRE_SIGNED_CONFIG_KEY, check=False)


def validate_ref(ref: str) -> str:
    """Return ``ref`` if it is a plain tag, commit or branch name; raise ``ValueError`` otherwise."""
    if (
        not _REF_RE.fullmatch(ref)
        or any(part in ref for part in ("..", "//", "/."))
        or ref.endswith(("/", ".", ".lock"))
    ):
        raise ValueError(
            f"Invalid ref {ref!r}: use a release tag such as v1.2.3, a commit id or a branch name."
        )
    return ref


def clean(text: str) -> str:
    """Make untrusted text (commit messages, git output) safe to print to a terminal."""
    return _UNSAFE_TEXT_RE.sub("?", text)


def _indented(text: str) -> str:
    return "\n".join(f"  {clean(line)}" for line in text.strip().splitlines())


def _warn(message: str) -> None:
    print(f"WARNING: {message}", file=sys.stderr)


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    env = dict(os.environ, LC_ALL="C", GIT_TERMINAL_PROMPT="0")
    hardened_flags = (
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "protocol.ext.allow=never",
        "-c", "transfer.fsckObjects=true",
    )
    try:
        proc = subprocess.run(
            ["git", *hardened_flags, "-C", str(repo), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
    except FileNotFoundError as exc:
        raise UpdateError("git is not installed.") from exc
    if check and proc.returncode != 0:
        raise UpdateError(f"git {args[0]} failed.\n{_indented(proc.stderr or proc.stdout)}")
    return proc


def _commit_of(repo: Path, rev: str) -> str | None:
    proc = _git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}", check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def _is_ancestor(repo: Path, ancestor: str, descendant: str) -> bool:
    proc = _git(repo, "merge-base", "--is-ancestor", ancestor, descendant, check=False)
    if proc.returncode not in (0, 1):
        raise UpdateError(f"git merge-base failed.\n{_indented(proc.stderr)}")
    return proc.returncode == 0


def fetch(repo: Path) -> None:
    """Fetch branches and tags from origin, refusing a moved tag as tampering."""
    proc = _git(repo, "fetch", "--tags", REMOTE, check=False)
    if proc.returncode == 0:
        return
    if "would clobber existing tag" in proc.stderr:
        raise UpdateError(
            f"{REMOTE} moved a release tag that this checkout already has; refusing to update.\n"
            "  A published tag should never change. Ask the maintainer what happened; once you trust the new tag,\n"
            f"  delete the local copy (git -C {shlex.quote(str(repo))} tag -d <tag>) and run the update again.\n"
            + _indented(proc.stderr)
        )
    raise UpdateError(f"could not fetch from {REMOTE}.\n{_indented(proc.stderr or proc.stdout)}")


def release_tags(repo: Path) -> list[str]:
    """Release tags (``vMAJOR.MINOR.PATCH``), newest first. Pre-release and other tags are ignored."""
    versions = []
    for name in _git(repo, "tag", "--list", "v*").stdout.split():
        match = RELEASE_TAG_RE.fullmatch(name)
        if match:
            versions.append((tuple(int(part) for part in match.groups()), name))
    return [name for _, name in sorted(versions, reverse=True)]


def _commit_by_id(repo: Path, commit_id: str) -> str | None:
    """Resolve a full or abbreviated commit id as an object name only, never as a tag or branch name.

    `git rev-parse <hex>` prefers a ref of that name over an abbreviated object id, so a tag named
    like a pinned commit would win; `--disambiguate` only lists objects.
    """
    prefix = commit_id.lower()
    listed = _git(repo, "rev-parse", f"--disambiguate={prefix}", check=False).stdout.split()
    commits = [
        oid for oid in listed
        if oid.startswith(prefix) and _git(repo, "cat-file", "-t", oid, check=False).stdout.strip() == "commit"
    ]
    if len(commits) > 1:
        raise UpdateError(f"commit id '{commit_id}' matches {len(commits)} commits; use more digits.")
    return commits[0] if commits else None


def _select_commit(repo: Path, ref: str) -> Target:
    commit = _commit_by_id(repo, ref)
    if not commit:
        raise UpdateError(
            f"unknown PhoneCluster commit '{ref}': no commit has that id"
            " (a ref of 7 to 64 hex digits always names a commit)."
        )
    checked_names = [ref]
    if ref.lower() != ref:
        checked_names.append(ref.lower())
    for cand in checked_names:
        for other in (f"refs/tags/{cand}", f"refs/remotes/{REMOTE}/{cand}"):
            other_commit = _commit_of(repo, other)
            if other_commit and other_commit != commit:
                raise UpdateError(
                    f"'{ref}' is commit {commit[:12]}, but {other} points to {other_commit[:12]};"
                    " refusing the ambiguous ref.\n"
                    "  A tag or branch named like a commit id could redirect a pinned install."
                    " Ask the maintainer why it exists."
                )
    return Target(ref, "commit", commit, explicit=True)


def select_target(repo: Path, ref: str | None = None) -> Target:
    """Resolve ``ref`` (commit id if it is 7-64 hex digits, else tag, then origin branch), or pick the default release."""
    if ref:
        validate_ref(ref)
        if _COMMIT_ID_RE.fullmatch(ref):
            return _select_commit(repo, ref)
        commit = _commit_of(repo, f"refs/tags/{ref}")
        if commit:
            return Target(ref, "tag", commit, explicit=True)
        commit = _commit_of(repo, f"refs/remotes/{REMOTE}/{ref}")
        if commit:
            return Target(ref, "branch", commit, explicit=True)
        raise UpdateError(
            f"unknown PhoneCluster ref '{ref}': no tag, commit or {REMOTE} branch has that name."
        )
    tags = release_tags(repo)
    if tags:
        commit = _commit_of(repo, f"refs/tags/{tags[0]}")
        if not commit:
            raise UpdateError(f"release tag {tags[0]} does not point to a commit.")
        return Target(tags[0], "tag", commit, explicit=False)
    commit = _commit_of(repo, f"refs/remotes/{REMOTE}/{FALLBACK_BRANCH}")
    if not commit:
        raise UpdateError(f"{REMOTE} has no release tags and no '{FALLBACK_BRANCH}' branch; pass --ref.")
    return Target(FALLBACK_BRANCH, "branch", commit, explicit=False)


def _commit_has_signature(repo: Path, commit: str) -> bool:
    header = _git(repo, "cat-file", "commit", commit).stdout.split("\n\n", 1)[0]
    return any(line.startswith(("gpgsig ", "gpgsig-sha256 ")) for line in header.splitlines())


def is_signed(repo: Path, target: Target) -> bool:
    """Whether the tag object (for tags) or the commit (otherwise) carries a signature."""
    if target.kind == "tag":
        ref = f"refs/tags/{target.name}"
        if _git(repo, "cat-file", "-t", ref).stdout.strip() != "tag":
            return False  # lightweight tags cannot be signed
        return bool(_SIGNATURE_RE.search(_git(repo, "cat-file", "tag", ref).stdout))
    return _commit_has_signature(repo, target.commit)


# Output of a signature that exists but does not match the content (gpg, ssh-keygen).
_BAD_SIGNATURE_MARKERS = ("BAD signature", "incorrect signature")


def _untrusted_error(target: Target) -> UpdateError:
    return UpdateError(
        f"the signature on {target.name} could not be verified against a trusted key; refusing to switch.\n"
        "  Trust the maintainer's release key with `pc update trust-key <file|url>`"
        " (see docs/release-keys/README.md) and retry."
    )


def _verify_signature(
    repo: Path, target: Target, *, verify_commit_only: bool = False, quiet: bool = False
) -> bool:
    """True when a trusted key verifies the signature, False when its key is unknown or untrusted.

    Raises :class:`UpdateError` for a signature that does not match the content or whose key was revoked.
    """
    commit_only = verify_commit_only or target.kind != "tag"
    if not commit_only:
        # The signature covers the name inside the tag, not the name it was fetched as: a server could offer a
        # genuine but old release under a newer version number.
        header = _git(repo, "cat-file", "tag", f"refs/tags/{target.name}").stdout.split("\n\n", 1)[0]
        signed_name = next((line[4:] for line in header.splitlines() if line.startswith("tag ")), "")
        if signed_name != target.name:
            raise UpdateError(f"{target.name} was signed as '{clean(signed_name)[:120]}'; refusing a renamed release.")
    if commit_only:
        proc = _git(repo, "-c", "gpg.minTrustLevel=fully", "verify-commit", target.commit, check=False)
    else:
        proc = _git(repo, "-c", "gpg.minTrustLevel=fully", "tag", "-v", target.name, check=False)
    if proc.stderr.strip() and not quiet:
        print(_indented(proc.stderr))
    if proc.returncode == 0:
        return True
    bad = any(marker in proc.stderr for marker in _BAD_SIGNATURE_MARKERS)
    if commit_only:
        bad = bad or _git(repo, "log", "-1", "--format=%G?", target.commit, check=False).stdout.strip() in ("B", "R")
    if bad:
        raise UpdateError(
            f"the signature on {target.name} is invalid (it does not match the content, or its key was revoked);"
            " refusing to switch."
        )
    return False


def _warn_untrusted(target: Target) -> None:
    _warn(
        f"{target.name} is signed by a key this machine does not trust (commits merged on github.com carry"
        " GitHub's own key). Treating it as unsigned: it must fast-forward the current checkout."
    )
    _warn("Use pc update --require-signed (or PHONECLUSTER_REQUIRE_SIGNED=1) to refuse such updates instead.")


def _print_incoming(repo: Path, base: str, tip: str) -> None:
    count = int(_git(repo, "rev-list", "--count", f"{base}..{tip}").stdout.strip() or "0")
    print(f"Incoming commits {base[:12]}..{tip[:12]} ({count}):")
    log = _git(
        repo, "log", f"--max-count={LOG_LIMIT}", "--no-decorate", "--date=short",
        "--format=  %h %ad %s (%an)", f"{base}..{tip}",
    ).stdout
    for line in log.splitlines():
        print(clean(line))
    if count > LOG_LIMIT:
        print(f"  ... and {count - LOG_LIMIT} more: git -C {shlex.quote(str(repo))} log {base[:12]}..{tip[:12]}")
    stat = _git(repo, "diff", "--shortstat", base, tip).stdout.rstrip("\n")
    if stat:
        print(clean(stat))


@contextlib.contextmanager
def _switch_note(repo: Path) -> Iterator[IO[str]]:
    """The file that says which switch is under way. Only one `pc update` at a time may hold it."""
    import fcntl

    path = repo / _git(repo, "rev-parse", "--git-path", "phonecluster-switch").stdout.strip()
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise UpdateError(f"cannot write in this folder: {exc}") from exc
    with open(fd, "r+", encoding="utf-8") as note:
        try:
            fcntl.flock(note, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise UpdateError("another pc update is running in this folder; try again when it is done.") from None
        yield note


def _finish_interrupted_switch(repo: Path, note: IO[str], head: str) -> None:
    """Undo what a power cut left of an earlier `pc update`, so that the files match `head` again.

    Only files that hold what that switch wrote are replaced: the new version, whole or cut off. Anything else is
    the owner's work, and the check for local changes speaks up about it.
    """
    try:
        switch = json.loads(note.read() or "{}")
        old, new = str(switch.get("from")), str(switch.get("to"))
    except (ValueError, AttributeError):
        return
    if head not in (old, new):
        return  # none was interrupted, or somebody chose another version since then

    def blob(rev: str, name: str) -> bytes | None:
        res = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{rev}:{name}"], stdin=subprocess.DEVNULL, capture_output=True)
        return res.stdout if res.returncode == 0 else None

    names = [n for n in _git(repo, "diff", "--name-only", "--no-renames", "-z", old, new).stdout.split("\0") if n]
    (repo / _git(repo, "rev-parse", "--git-path", "index.lock").stdout.strip()).unlink(missing_ok=True)
    restore = []
    for name in names:
        path, wanted, written = repo / name, blob(head, name), blob(new, name)
        there = path.read_bytes() if path.is_file() and not path.is_symlink() else None
        if there == wanted or (there is None and (path.exists() or path.is_symlink())):
            continue
        if there is not None and not (written or b"").startswith(there):
            continue
        if wanted is None:
            path.unlink()
        else:
            restore.append(name)
    _git(repo, "reset", "--quiet", check=False)
    for start in range(0, len(restore), 200):
        _git(repo, "--literal-pathspecs", "checkout", "--quiet", head, "--", *restore[start:start + 200])
    _rewrite(note, "")
    print("An earlier update was interrupted; its files are repaired.")


def _rewrite(note: IO[str], text: str) -> None:
    note.seek(0)
    note.truncate()
    note.write(text)
    note.flush()
    os.fsync(note.fileno())


def _switch(repo: Path, note: IO[str], old: str, new: str) -> None:
    _rewrite(note, json.dumps({"from": old, "to": new}))
    done = _git(repo, "checkout", "--quiet", "--detach", new, check=False)
    if done.returncode == 0:
        os.sync()  # git leaves the files it wrote in memory: a power cut soon after would leave them empty
    _rewrite(note, "")
    if done.returncode != 0:
        raise UpdateError(f"git checkout failed.\n{_indented(done.stderr or done.stdout)}")


def update_checkout(
    repo: Path,
    ref: str | None = None,
    *,
    require_signed: bool = False,
    dry_run: bool = False,
) -> Target:
    """Fetch, select, verify and check out a PhoneCluster ref in ``repo``.

    Raises ``ValueError`` for a malformed ``ref`` and :class:`UpdateError` when the
    update is refused or fails. In both cases the checkout is unchanged.
    """
    repo = Path(repo)
    if ref:
        validate_ref(ref)
    if not require_signed and config_requires_signed(repo):
        print(f"Signed releases are required on this phone ({REQUIRE_SIGNED_CONFIG_KEY}=true).")
        require_signed = True
    print(f"Fetching PhoneCluster releases from {REMOTE}...")
    fetch(repo)
    head = _commit_of(repo, "HEAD")
    if head is None:
        raise UpdateError(f"{repo} has no checked-out commit.")
    target = select_target(repo, ref)
    print(f"Selected {target.kind} {target.name} (commit {target.commit[:12]}).")
    if target.kind == "branch":
        if target.explicit:
            _warn(f"'{target.name}' is a branch: you get whatever was pushed to it last, not a reviewed release.")
        else:
            _warn(f"No PhoneCluster release tags (vX.Y.Z) exist yet; using the unreviewed tip of '{FALLBACK_BRANCH}'.")
        _warn("Pin a reviewed commit with PHONECLUSTER_REF=<commit> or pc update --ref <commit>.")

    # Only a signature from a trusted key counts. One from an unknown key (such as GitHub's merge key)
    # proves nothing a missing signature would not, so it is treated like no signature, unless signed
    # releases are required.
    signed = False
    if is_signed(repo, target):
        print(f"Verifying the signature on {target.name}...")
        signed = _verify_signature(repo, target)
        if not signed:
            if require_signed:
                raise _untrusted_error(target)
            _warn_untrusted(target)
    elif require_signed:
        raise UpdateError(
            f"{target.name} is not signed, and signed releases are required"
            " (--require-signed / PHONECLUSTER_REQUIRE_SIGNED)."
        )
    elif target.kind == "tag" and _commit_has_signature(repo, target.commit):
        print(f"Verifying the commit signature referenced by unsigned tag {target.name}...")
        if not _verify_signature(repo, target, verify_commit_only=True):
            _warn_untrusted(target)

    quoted_repo = shlex.quote(str(repo))
    if not dry_run:
        with _switch_note(repo) as note:
            _finish_interrupted_switch(repo, note, head)
    if head == target.commit:
        print(f"Already at {target.name} ({head[:12]}).")
        if not dry_run:
            if _git(repo, "status", "--porcelain", "--untracked-files=no").stdout.strip():
                raise UpdateError(f"{repo} has local changes to tracked files; commit or stash them first.")
            _git(repo, "checkout", "--quiet", "--detach", head)
        return replace(target, verified=signed)
    if _is_ancestor(repo, head, target.commit):
        _print_incoming(repo, head, target.commit)
    elif signed and target.explicit:
        print(f"Note: {target.name} is not a fast-forward of {head[:12]}; switching because its signature verified.")
        _print_incoming(repo, head, target.commit)
    elif not target.explicit and _is_ancestor(repo, target.commit, head):
        ahead = _git(repo, "rev-list", "--count", f"{target.commit}..{head}").stdout.strip()
        print(
            f"This checkout ({head[:12]}) already contains {target.name} and is {ahead} commit(s)"
            " ahead of it; leaving it as is."
        )
        print(f"To switch to the release anyway, review it and run: git -C {quoted_repo} checkout --detach {target.name}")
        return replace(target, verified=signed)
    else:
        raise UpdateError(
            f"{target.name} ({target.commit[:12]}) is not a fast-forward of the current checkout"
            f" ({head[:12]}); refusing to switch.\n"
            "  This happens when origin's history was rewritten, or when going back to an older unsigned release.\n"
            "  If that is intended, review the commit and switch by hand:"
            f" git -C {quoted_repo} checkout --detach {target.commit[:12]}"
        )

    if _git(repo, "status", "--porcelain", "--untracked-files=no").stdout.strip():
        raise UpdateError(f"{repo} has local changes to tracked files; commit or stash them first.")
    if dry_run:
        print("Dry run: the checkout was not changed.")
        return replace(target, verified=signed)
    with _switch_note(repo) as note:
        _switch(repo, note, head, target.commit)
    print(f"PhoneCluster is now at {target.name} ({target.commit[:12]}).")
    return replace(target, verified=signed)


# --- What is this checkout running? (pc update status, pc doctor, after pc update) ---------

STATE_SIGNED = "signed-release"  # newest-style release tag whose signature a trusted key verified
STATE_UNTRUSTED = "untrusted-release"  # signed release tag, but no trusted key for it here
STATE_UNSIGNED_RELEASE = "unsigned-release"  # release tag without a signature
STATE_UNRELEASED = "unreleased"  # a commit that is not a release (e.g. the tip of main)
STATE_INVALID = "invalid-signature"  # the release tag's signature does not match: tampering
STATE_NOT_GIT = "not-git"  # installed from a package; the package manager updates it


@dataclass(frozen=True)
class ReleaseStatus:
    state: str
    commit: str = ""
    tag: str = ""
    require_signed: bool = False
    detail: str = ""
    fix: str = ""

    @property
    def is_signed_release(self) -> bool:
        return self.state == STATE_SIGNED

    @property
    def headline(self) -> str:
        short = self.commit[:12]
        return {
            STATE_SIGNED: f"SIGNED release {self.tag} (signature verified with a trusted key)",
            STATE_UNTRUSTED: f"release {self.tag}, signed by a key this phone does not trust yet",
            STATE_UNSIGNED_RELEASE: f"UNSIGNED release {self.tag}",
            STATE_UNRELEASED: f"UNSIGNED commit {short}, not a release (unreviewed code from a branch such as main)",
            STATE_INVALID: f"release {self.tag} with an INVALID signature",
            STATE_NOT_GIT: "installed from a package (not a git checkout)",
        }.get(self.state, self.state)

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state,
            "signed_release": self.is_signed_release,
            "commit": self.commit,
            "tag": self.tag,
            "require_signed": self.require_signed,
            "headline": self.headline,
            "detail": self.detail,
            "fix": self.fix,
        }


TRUST_KEY_HINT = (
    "pc update trust-key https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/docs/release-keys/maintainer.pub"
)


def release_status(repo: Path) -> ReleaseStatus:
    """Describe the checked-out commit without fetching: signed release, unsigned release or unreleased."""
    repo = Path(repo)
    if not (repo / ".git").exists():
        return ReleaseStatus(STATE_NOT_GIT, detail="Update it with the package manager that installed it.")
    head = _commit_of(repo, "HEAD")
    if head is None:
        raise UpdateError(f"{repo} has no checked-out commit.")
    require = config_requires_signed(repo) or env_flag("PHONECLUSTER_REQUIRE_SIGNED")
    points_at = _git(repo, "tag", "--points-at", head, "--list", "v*").stdout.split()
    versions = sorted(
        ((tuple(int(p) for p in m.groups()), name) for name in points_at if (m := RELEASE_TAG_RE.fullmatch(name))),
        reverse=True,
    )
    if not versions:
        described = _git(
            repo, "describe", "--tags", "--abbrev=12", "--match", "v[0-9]*.[0-9]*.[0-9]*", head, check=False
        ).stdout.strip()
        detail = f"{clean(described)} (commits after that release)" if described else "No release tag is reachable from it."
        fix = (
            "Run `pc update` to move to the newest signed release once one is published,"
            " then `pc update require-signed on` so this phone never takes unsigned code again."
        )
        return ReleaseStatus(STATE_UNRELEASED, head, "", require, detail, fix)
    tag = versions[0][1]
    target = Target(tag, "tag", head, explicit=False)
    if not is_signed(repo, target):
        return ReleaseStatus(
            STATE_UNSIGNED_RELEASE, head, tag, require,
            "The release tag has no signature, so nothing proves the maintainer published it.",
            "Ask the maintainer for a signed release (scripts/release.sh), then `pc update`.",
        )
    try:
        verified = _verify_signature(repo, target, quiet=True)
    except UpdateError as exc:
        return ReleaseStatus(
            STATE_INVALID, head, tag, require, str(exc),
            "Do not run this code. Reinstall from a trusted source and tell the maintainer.",
        )
    if verified:
        return ReleaseStatus(STATE_SIGNED, head, tag, require, "", "" if require else (
            "Optional: `pc update require-signed on` refuses every update that is not a verified signed release."
        ))
    return ReleaseStatus(
        STATE_UNTRUSTED, head, tag, require,
        "The tag is signed, but no key trusted on this phone verifies it.",
        f"Trust the maintainer's key and check its fingerprint: {TRUST_KEY_HINT}",
    )
