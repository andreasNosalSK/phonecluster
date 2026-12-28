"""Release pinning in install.sh and `pc update`: ref selection and verification failures.

Every scenario in ``_UpdateScenarios`` runs twice, once through
``phonecluster.updater`` (what ``pc update`` uses) and once through ``install.sh``
updating an existing checkout, so the two implementations cannot drift apart.
"""

from __future__ import annotations

import contextlib
import fcntl
import functools
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from unittest import mock

import phonecluster
from phonecluster import cli
from phonecluster.updater import UpdateError, update_checkout, validate_ref

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO / "install.sh"

# Variables that would leak the developer's own setup into the fixture repositories.
_SCRUBBED_ENV = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
    "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
    "PHONECLUSTER_REF", "PHONECLUSTER_REQUIRE_SIGNED", "PHONECLUSTER_DIR", "PHONECLUSTER_REPO_URL",
    "PHONECLUSTER_CONFIG", "UBUNTU_TOUCH", "LOMIRI_SESSION",
)


def _isolated_env(home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _SCRUBBED_ENV}
    env.update(
        HOME=str(home),
        XDG_CONFIG_HOME=str(home / ".config"),
        GNUPGHOME=str(home / ".gnupg"),
        GIT_CONFIG_NOSYSTEM="1",
        TERMUX_VERSION="",
        PREFIX="",
    )
    home.mkdir(parents=True, exist_ok=True)
    (home / ".gitconfig").write_text(
        "[user]\n\tname = Release Tester\n\temail = tester@example.invalid\n"
        "[commit]\n\tgpgSign = false\n[tag]\n\tgpgSign = false\n",
        encoding="utf-8",
    )
    return env


def _run(cmd: list[str], env: dict[str, str], cwd: Path | None = None) -> str:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if proc.returncode != 0:
        raise AssertionError(f"{cmd} failed ({proc.returncode}): {proc.stderr}{proc.stdout}")
    return proc.stdout.strip()


def _make_ssh_key(path: Path, comment: str, env: dict[str, str]) -> Path:
    # -f and -N keep ssh-keygen from prompting or touching ~/.ssh.
    _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], env)
    return path


def _allowed_signer_line(principal: str, key: Path) -> str:
    key_type, key_data = Path(f"{key}.pub").read_text(encoding="utf-8").split()[:2]
    return f"{principal} {key_type} {key_data}\n"


@functools.lru_cache(maxsize=None)
def _ssh_signing_works() -> bool:
    """git >= 2.34 with an ssh-keygen that can sign and verify (OpenSSH >= 8.2)."""
    if not shutil.which("ssh-keygen"):
        return False
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = _isolated_env(root / "home")
        repo = root / "repo"
        try:
            key = _make_ssh_key(root / "key", "probe@example.invalid", env)
            _run(["git", "init", "-q", str(repo)], env)
            _run(["git", "-C", str(repo), "commit", "-q", "--allow-empty", "-m", "probe"], env)
            _run(["git", "-C", str(repo), "-c", "gpg.format=ssh", "-c", f"user.signingkey={key}",
                  "tag", "-s", "-m", "probe", "probe"], env)
            signers = root / "allowed_signers"
            signers.write_text(_allowed_signer_line("probe@example.invalid", key), encoding="utf-8")
            _run(["git", "-C", str(repo), "-c", f"gpg.ssh.allowedSignersFile={signers}", "tag", "-v", "probe"], env)
        except (AssertionError, OSError):
            return False
    return True


class GitFixture:
    """An upstream working repo, its bare ``origin`` and isolated git/ssh/gpg config."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.env = _isolated_env(root / "home")
        self.upstream = root / "upstream"
        self.origin = root / "origin.git"
        self._revision = 0
        _run(["git", "init", "-q", str(self.upstream)], self.env)
        self.git(self.upstream, "symbolic-ref", "HEAD", "refs/heads/main")
        _run(["git", "init", "-q", "--bare", str(self.origin)], self.env)
        self.git(self.origin, "symbolic-ref", "HEAD", "refs/heads/main")
        self.git(self.upstream, "remote", "add", "origin", str(self.origin))

    def git(self, repo: Path, *args: str) -> str:
        return _run(["git", "-C", str(repo), *args], self.env)

    def commit(self, message: str, *, sign_key: Path | None = None) -> str:
        self._revision += 1
        (self.upstream / "phonecluster_cli.py").write_text(f"# revision {self._revision}\n", encoding="utf-8")
        # `pc update` only manages checkouts that ship install.sh.
        (self.upstream / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        self.git(self.upstream, "add", "-A")
        signing = ["-c", "gpg.format=ssh", "-c", f"user.signingkey={sign_key}"] if sign_key else []
        self.git(self.upstream, *signing, "commit", "-q", *(["-S"] if sign_key else []), "-m", message)
        return self.git(self.upstream, "rev-parse", "HEAD")

    def tag(self, name: str, commit: str, *, annotated: bool = False, sign_key: Path | None = None,
            force: bool = False) -> None:
        signing = ["-c", "gpg.format=ssh", "-c", f"user.signingkey={sign_key}"] if sign_key else []
        mode = ["-s", "-m", name] if sign_key else (["-a", "-m", name] if annotated else [])
        self.git(self.upstream, *signing, "tag", *(["-f"] if force else []), *mode, name, commit)

    def push(self, *, force: bool = False) -> None:
        flags = ["--force"] if force else []
        self.git(self.upstream, "push", "-q", *flags, "origin", "main")
        self.git(self.upstream, "push", "-q", *flags, "origin", "--tags")

    def clone(self, name: str = "phone", at: str | None = None) -> Path:
        dest = self.root / name
        _run(["git", "clone", "-q", str(self.origin), str(dest)], self.env)
        if at:
            self.git(dest, "checkout", "-q", "--detach", at)
        return dest

    def head(self, checkout: Path) -> str:
        return self.git(checkout, "rev-parse", "HEAD")

    def trust(self, checkout: Path | None, *keys: Path) -> Path:
        """Write an allowed-signers file for ``keys`` and point ``checkout`` (or the global config) at it."""
        signers = self.root / "allowed_signers"
        signers.write_text("".join(_allowed_signer_line("release@example.invalid", key) for key in keys),
                           encoding="utf-8")
        if checkout is None:
            _run(["git", "config", "--global", "gpg.ssh.allowedSignersFile", str(signers)], self.env)
        else:
            self.git(checkout, "config", "gpg.ssh.allowedSignersFile", str(signers))
        return signers

    def ssh_key(self, name: str) -> Path:
        return _make_ssh_key(self.root / name, f"{name}@example.invalid", self.env)


@dataclass
class Outcome:
    ok: bool
    output: str
    returncode: int = 0


def _run_python_updater(fx: GitFixture, checkout: Path, ref: str | None = None, *,
                        require_signed: bool = False, dry_run: bool = False) -> Outcome:
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, fx.env, clear=True), contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        try:
            update_checkout(checkout, ref, require_signed=require_signed, dry_run=dry_run)
            ok = True
        except UpdateError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            ok = False
    return Outcome(ok, out.getvalue() + err.getvalue(), 0 if ok else 1)


def _run_installer(fx: GitFixture, install_dir: Path, ref: str | None = None, *,
                   require_signed: bool = False) -> subprocess.CompletedProcess:
    env = dict(fx.env)
    if ref is not None:
        env["PHONECLUSTER_REF"] = ref
    if require_signed:
        env["PHONECLUSTER_REQUIRE_SIGNED"] = "1"
    # start_new_session detaches /dev/tty, so the installer never prompts.
    return subprocess.run(
        ["bash", str(INSTALL_SH), "--non-interactive", "--dir", str(install_dir)],
        env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL,
        start_new_session=True, timeout=180,
    )


class _UpdateScenarios:
    """Scenarios shared by both implementations; subclasses provide ``update``."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fx = GitFixture(Path(tmp.name))

    def update(self, checkout: Path, ref: str | None = None, *, require_signed: bool = False) -> Outcome:
        raise NotImplementedError

    def assertRefused(self, outcome: Outcome, phrase: str) -> None:
        self.assertFalse(outcome.ok, outcome.output)
        self.assertIn(phrase, outcome.output)

    def requireSshSigning(self) -> None:
        if not _ssh_signing_works():
            self.skipTest("git >= 2.34 with ssh-keygen signing is required for signature scenarios")

    # --- ref selection -------------------------------------------------

    def test_default_picks_newest_release_tag_and_lists_incoming_commits(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        c3 = fx.commit("third")
        c4 = fx.commit("fourth")
        fx.tag("v0.2.0", c1, annotated=True)
        fx.tag("v0.9.0", c2)
        fx.tag("v0.10.0", c3)  # version order, not string order: 10 > 9
        for not_a_release in ("v1.0.0-rc.1", "v2", "v01.2.3", "nightly"):
            fx.tag(not_a_release, c4)
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone)

        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c3)
        self.assertEqual(fx.git(phone, "rev-parse", "--abbrev-ref", "HEAD"), "HEAD")  # detached
        self.assertIn("Selected tag v0.10.0", outcome.output)
        self.assertIn(f"Incoming commits {c1[:12]}..{c3[:12]} (2):", outcome.output)
        self.assertIn("second", outcome.output)
        self.assertIn("third", outcome.output)
        self.assertNotIn("fourth", outcome.output)
        self.assertNotIn("WARNING", outcome.output)

    def test_without_release_tags_falls_back_to_main_with_a_warning(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone)

        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c2)
        self.assertIn("WARNING: No PhoneCluster release tags (vX.Y.Z) exist yet", outcome.output)
        self.assertIn("PHONECLUSTER_REF=<commit>", outcome.output)

    def test_explicit_tag_and_commit_refs(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        c3 = fx.commit("third")
        fx.tag("v0.2.0", c2, annotated=True)
        fx.tag("v0.3.0", c3)
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone, "v0.2.0")
        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c2)
        self.assertIn("Selected tag v0.2.0", outcome.output)

        outcome = self.update(phone, c3[:10].upper())
        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c3)
        self.assertIn("Selected commit", outcome.output)

        outcome = self.update(phone, c3)
        self.assertTrue(outcome.ok, outcome.output)
        self.assertIn("Already at", outcome.output)

    def test_explicit_branch_ref_warns_that_it_is_unpinned(self):
        fx = self.fx
        c1 = fx.commit("first")
        fx.tag("v0.1.0", c1)
        fx.push()
        fx.git(fx.upstream, "checkout", "-q", "-b", "edge")
        c2 = fx.commit("edge work")
        fx.git(fx.upstream, "push", "-q", "origin", "edge")
        phone = fx.clone(at=c1)

        outcome = self.update(phone, "edge")

        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c2)
        self.assertIn("WARNING: 'edge' is a branch", outcome.output)

    def test_tag_named_like_a_pinned_commit_cannot_redirect_it(self):
        fx = self.fx
        c1 = fx.commit("first")
        reviewed = fx.commit("reviewed")
        tampered = fx.commit("tampered")
        fx.tag(reviewed[:12], tampered)  # pushed by whoever controls origin
        fx.tag(tampered[:12], tampered)  # a same-named tag on the same commit is harmless
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone, reviewed[:12])

        self.assertRefused(
            outcome,
            f"'{reviewed[:12]}' is commit {reviewed[:12]}, but refs/tags/{reviewed[:12]} points to {tampered[:12]};"
            " refusing the ambiguous ref",
        )
        self.assertEqual(fx.head(phone), c1)

        outcome = self.update(phone, tampered[:12])
        self.assertTrue(outcome.ok, outcome.output)
        self.assertIn(f"Selected commit {tampered[:12]}", outcome.output)
        self.assertEqual(fx.head(phone), tampered)

    def test_hex_ref_never_falls_back_to_a_tag(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("0badc0de", c2)
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone, "0badc0de")

        self.assertRefused(outcome, "unknown PhoneCluster commit '0badc0de'")
        self.assertEqual(fx.head(phone), c1)

    def test_checkout_already_ahead_of_newest_release_is_left_alone(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.1.0", c1)
        fx.push()
        phone = fx.clone()  # on main, one commit past the release

        outcome = self.update(phone)

        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c2)
        self.assertIn("already contains v0.1.0 and is 1 commit(s) ahead", outcome.output)

    # --- verification failures ----------------------------------------

    def test_unknown_ref_is_refused(self):
        fx = self.fx
        c1 = fx.commit("first")
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone, "v9.9.9")

        self.assertRefused(outcome, "unknown PhoneCluster ref 'v9.9.9'")
        self.assertEqual(fx.head(phone), c1)

    def test_rewritten_history_is_not_a_fast_forward_and_is_refused(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.push()
        phone = fx.clone()
        fx.git(fx.upstream, "reset", "-q", "--hard", c1)
        rewritten = fx.commit("rewritten second")
        fx.push(force=True)

        for ref in (None, "main", rewritten[:12]):
            outcome = self.update(phone, ref)
            self.assertRefused(outcome, "is not a fast-forward of the current checkout")
            self.assertIn("refusing to switch", outcome.output)
            self.assertEqual(fx.head(phone), c2)

    def test_going_back_to_an_older_unsigned_release_is_refused(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.1.0", c1, annotated=True)
        fx.tag("v0.2.0", c2, annotated=True)
        fx.push()
        phone = fx.clone(at=c2)

        outcome = self.update(phone, "v0.1.0")

        self.assertRefused(outcome, "is not a fast-forward of the current checkout")
        self.assertEqual(fx.head(phone), c2)

    def test_moved_release_tag_is_refused(self):
        fx = self.fx
        c1 = fx.commit("first")
        fx.tag("v0.1.0", c1)
        fx.push()
        phone = fx.clone(at=c1)
        c2 = fx.commit("retagged")
        fx.tag("v0.1.0", c2, force=True)
        fx.push(force=True)

        outcome = self.update(phone)

        self.assertRefused(outcome, "origin moved a release tag that this checkout already has")
        self.assertIn("would clobber existing tag", outcome.output)
        self.assertEqual(fx.head(phone), c1)
        self.assertEqual(fx.git(phone, "rev-parse", "refs/tags/v0.1.0"), c1)

    def test_local_changes_block_the_switch(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.2.0", c2)
        fx.push()
        phone = fx.clone(at=c1)
        (phone / "phonecluster_cli.py").write_text("# local edit\n", encoding="utf-8")

        outcome = self.update(phone)

        self.assertRefused(outcome, "has local changes to tracked files")
        self.assertEqual(fx.head(phone), c1)
        self.assertEqual((phone / "phonecluster_cli.py").read_text(encoding="utf-8"), "# local edit\n")

    def test_require_signed_refuses_an_unsigned_release(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.2.0", c2, annotated=True)
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone, require_signed=True)

        self.assertRefused(outcome, "v0.2.0 is not signed, and signed releases are required")
        self.assertEqual(fx.head(phone), c1)

    def test_tag_signed_by_an_untrusted_key_counts_as_unsigned(self):
        self.requireSshSigning()
        fx = self.fx
        release_key, other_key = fx.ssh_key("release"), fx.ssh_key("other")
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.2.0", c2, sign_key=other_key)
        fx.push()
        no_trust = fx.clone("phone-without-trust", at=c1)
        trusting = fx.clone("phone-trusting-release-key", at=c1)
        fx.trust(trusting, release_key)

        for phone in (no_trust, trusting):
            outcome = self.update(phone, require_signed=True)
            self.assertRefused(outcome, "the signature on v0.2.0 could not be verified against a trusted key")
            self.assertEqual(fx.head(phone), c1)
            # Without --require-signed it is a fast-forward like any unsigned release, with a warning.
            outcome = self.update(phone)
            self.assertTrue(outcome.ok, outcome.output)
            self.assertIn("signed by a key this machine does not trust", outcome.output)
            self.assertEqual(fx.head(phone), c2)

    def test_commit_signed_by_an_untrusted_key_counts_as_unsigned(self):
        # GitHub signs the merge commits it creates with its own web-flow key.
        self.requireSshSigning()
        fx = self.fx
        release_key, github_key = fx.ssh_key("release"), fx.ssh_key("github")
        c1 = fx.commit("first")
        c2 = fx.commit("Merge pull request #3", sign_key=github_key)
        fx.push()
        phone = fx.clone(at=c1)
        fx.trust(phone, release_key)

        outcome = self.update(phone, c2[:12], require_signed=True)
        self.assertRefused(outcome, "could not be verified against a trusted key")
        self.assertEqual(fx.head(phone), c1)
        outcome = self.update(phone)
        self.assertTrue(outcome.ok, outcome.output)
        self.assertIn("GitHub's own key", outcome.output)
        self.assertEqual(fx.head(phone), c2)

    def test_untrusted_signature_does_not_allow_going_back(self):
        self.requireSshSigning()
        fx = self.fx
        c1 = fx.commit("first", sign_key=fx.ssh_key("other"))
        c2 = fx.commit("second")
        fx.push()
        phone = fx.clone(at=c2)

        outcome = self.update(phone, c1[:12])
        self.assertRefused(outcome, "is not a fast-forward")
        self.assertEqual(fx.head(phone), c2)

    def test_tampered_signature_is_refused_even_without_require_signed(self):
        self.requireSshSigning()
        fx = self.fx
        release_key = fx.ssh_key("release")
        c1 = fx.commit("first")
        signed = fx.commit("reviewed change", sign_key=release_key)
        # Same signature, different content: what an attacker gets by editing a signed commit.
        body = fx.git(fx.upstream, "cat-file", "commit", signed).replace("reviewed change", "evil change")
        forged = subprocess.run(
            ["git", "-C", str(fx.upstream), "hash-object", "-t", "commit", "-w", "--stdin"],
            input=body + "\n", capture_output=True, text=True, check=True, env=fx.env,
        ).stdout.strip()
        fx.git(fx.upstream, "update-ref", "refs/heads/main", forged)
        fx.push(force=True)
        phone = fx.clone(at=c1)
        fx.trust(phone, release_key)

        outcome = self.update(phone)
        self.assertRefused(outcome, "is invalid")
        self.assertEqual(fx.head(phone), c1)

    def test_trusted_signed_tag_verifies_and_may_roll_back(self):
        self.requireSshSigning()
        fx = self.fx
        release_key = fx.ssh_key("release")
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.1.0", c1, sign_key=release_key)
        fx.tag("v0.2.0", c2, sign_key=release_key)
        fx.push()
        phone = fx.clone(at=c1)
        fx.trust(phone, release_key)

        outcome = self.update(phone, require_signed=True)
        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c2)
        self.assertIn('Good "git" signature for release@example.invalid', outcome.output)

        outcome = self.update(phone, "v0.1.0", require_signed=True)
        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c1)
        self.assertIn("switching because its signature verified", outcome.output)

    def test_terminal_escapes_in_incoming_commit_subjects_are_neutralised(self):
        fx = self.fx
        c1 = fx.commit("first")
        fx.commit("evil \x1b[2J\x1b]0;owned\x07 ‮gnp.exe subject")
        fx.push()
        phone = fx.clone(at=c1)

        outcome = self.update(phone)

        self.assertTrue(outcome.ok, outcome.output)
        self.assertIn("evil ?[2J?]0;owned? ?gnp.exe subject", outcome.output)
        self.assertNotIn("\x1b", outcome.output)
        self.assertNotIn("‮", outcome.output)


class PythonUpdaterTests(_UpdateScenarios, unittest.TestCase):
    """The scenarios through phonecluster.updater, which `pc update` uses."""

    def update(self, checkout, ref=None, *, require_signed=False):
        return _run_python_updater(self.fx, checkout, ref, require_signed=require_signed)

    def test_an_old_signed_release_under_a_newer_name_is_refused(self):
        self.requireSshSigning()
        fx = self.fx
        key = fx.ssh_key("release-key")
        fx.tag("v1.0.0", fx.commit("old release with a known hole"), sign_key=key)
        fx.push()
        phone = fx.clone(at="v1.0.0")
        fx.trust(phone, key)
        fx.git(fx.origin, "update-ref", "refs/tags/v9.9.9", "refs/tags/v1.0.0")  # needs no key
        self.assertRefused(self.update(phone, "v9.9.9", require_signed=True), "v9.9.9 was signed as 'v1.0.0'")

    def interrupted(self) -> tuple[Path, str, str]:
        """A phone whose switch from the first to the second version stopped before git recorded it."""
        fx = self.fx
        (fx.upstream / "kept.py").write_text("# kept\n", encoding="utf-8")
        c1 = fx.commit("first")
        (fx.upstream / "added.py").write_text("# a new file\n", encoding="utf-8")
        c2 = fx.commit("second")
        fx.tag("v0.2.0", c2)
        fx.push()
        phone = fx.clone(at=c1)
        (phone / ".git" / "phonecluster-switch").write_text(json.dumps({"from": c1, "to": c2}), encoding="utf-8")
        (phone / ".git" / "index.lock").touch()
        (phone / "phonecluster_cli.py").write_text("", encoding="utf-8")  # git leaves empty and half files
        (phone / "added.py").write_text("# a n", encoding="utf-8")
        return phone, c1, c2

    def test_an_update_that_a_power_cut_stopped_is_repaired_and_finished(self):
        phone, _c1, c2 = self.interrupted()
        outcome = self.update(phone)
        self.assertTrue(outcome.ok, outcome.output)
        self.assertIn("its files are repaired", outcome.output)
        self.assertEqual(self.fx.head(phone), c2)
        self.assertEqual(self.fx.git(phone, "status", "--porcelain"), "")
        self.assertEqual((phone / "added.py").read_text(encoding="utf-8"), "# a new file\n")
        self.assertNotIn("repaired", self.update(phone).output)

    def test_the_repair_leaves_the_owners_changes_alone(self):
        for name in ("phonecluster_cli.py", "kept.py"):
            with self.subTest(name):
                self.setUp()
                phone, c1, _c2 = self.interrupted()
                (phone / name).write_text("# my own work\n", encoding="utf-8")
                self.assertRefused(self.update(phone), "has local changes")
                self.assertEqual(self.fx.head(phone), c1)
                self.assertEqual((phone / name).read_text(encoding="utf-8"), "# my own work\n")

    def test_two_updates_at_once_do_not_mix(self):
        phone, c1, _c2 = self.interrupted()
        with open(phone / ".git" / "phonecluster-switch", "r+", encoding="utf-8") as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            self.assertRefused(self.update(phone), "another pc update is running")
        self.assertEqual(self.fx.head(phone), c1)

    def test_dry_run_verifies_and_lists_commits_without_switching(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.2.0", c2)
        fx.push()
        phone = fx.clone(at=c1)

        outcome = _run_python_updater(fx, phone, dry_run=True)

        self.assertTrue(outcome.ok, outcome.output)
        self.assertEqual(fx.head(phone), c1)
        self.assertIn("Incoming commits", outcome.output)
        self.assertIn("Dry run: the checkout was not changed.", outcome.output)

    def test_malformed_refs_are_rejected(self):
        for bad in ("", "-x", "--upload-pack=touch /tmp/owned", "a..b", "v1.0.0^", "HEAD~1", "x.lock",
                    "x/", "x/.hidden", "a//b", "main:evil", "v1 0", "x" * 129, "@{-1}"):
            with self.subTest(ref=bad):
                with self.assertRaises(ValueError):
                    validate_ref(bad)
        for good in ("v1.2.3", "main", "feature/usb-hub", "0123abc", "release-2026.11"):
            self.assertEqual(validate_ref(good), good)

    def test_pc_update_passes_flags_and_environment_to_the_updater(self):
        checkout = Path(self.fx.root) / "pc-root"
        (checkout / ".git").mkdir(parents=True)
        (checkout / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        calls = []

        def fake_update(repo, ref=None, *, require_signed=False, dry_run=False):
            calls.append((repo, ref, require_signed, dry_run))

        quiet = contextlib.redirect_stdout(io.StringIO())
        with mock.patch.object(cli, "REPO_ROOT", checkout), mock.patch.object(cli, "update_checkout", fake_update), \
                mock.patch.dict(os.environ, {}, clear=False), quiet:
            os.environ.pop("PHONECLUSTER_REF", None)
            os.environ.pop("PHONECLUSTER_REQUIRE_SIGNED", None)
            self.assertEqual(cli.main(["update"]), 0)
            self.assertEqual(cli.main(["update", "--ref", "v1.2.3", "--require-signed", "--dry-run"]), 0)
            os.environ["PHONECLUSTER_REF"] = "v2.0.0"
            os.environ["PHONECLUSTER_REQUIRE_SIGNED"] = "yes"
            self.assertEqual(cli.main(["update"]), 0)
            self.assertEqual(cli.main(["update", "--ref", "v3.0.0"]), 0)
        self.assertEqual(calls, [
            (checkout, None, False, False),
            (checkout, "v1.2.3", True, True),
            (checkout, "v2.0.0", True, False),
            (checkout, "v3.0.0", True, False),
        ])

    def test_pc_update_exit_codes_for_refusals_and_bad_refs(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.tag("v0.2.0", c2)
        fx.push()
        phone = fx.clone(at=c1)
        err = io.StringIO()
        with mock.patch.object(cli, "REPO_ROOT", phone), mock.patch.dict(os.environ, fx.env, clear=True), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["update", "--ref=--upload-pack=x"]), 2)
            self.assertEqual(cli.main(["update", "--ref", "v9.9.9"]), 1)
            self.assertEqual(fx.head(phone), c1)
            self.assertEqual(cli.main(["update"]), 0)
        self.assertEqual(fx.head(phone), c2)
        self.assertIn("Invalid ref", err.getvalue())
        self.assertIn("unknown PhoneCluster ref 'v9.9.9'", err.getvalue())


class InstallerUpdateTests(_UpdateScenarios, unittest.TestCase):
    """The same scenarios through install.sh re-run on an existing checkout."""

    def update(self, checkout, ref=None, *, require_signed=False):
        proc = _run_installer(self.fx, checkout, ref, require_signed=require_signed)
        output = proc.stdout + proc.stderr
        explicit = ref is not None or require_signed
        if explicit:
            # A ref the user asked for either lands or stops the installer.
            ok = proc.returncode == 0
        else:
            # Without one, a refused update keeps the current checkout and the install goes on.
            self.assertEqual(proc.returncode, 0, output)
            ok = "Warning: update skipped" not in proc.stderr
        if ok:
            self.assertIn("PhoneCluster Installed!", proc.stdout)
        return Outcome(ok, output, proc.returncode)

    def test_explicit_ref_failure_stops_the_installer(self):
        fx = self.fx
        c1 = fx.commit("first")
        fx.push()
        phone = fx.clone(at=c1)

        proc = _run_installer(fx, phone, "v9.9.9")

        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("the requested PhoneCluster release was not installed", proc.stderr)
        self.assertNotIn("PhoneCluster Installed!", proc.stdout)

    def test_malformed_ref_is_rejected_before_anything_runs(self):
        fx = self.fx
        target = fx.root / "never-created"
        for bad in ("--upload-pack=touch owned", "a..b", "main:evil"):
            with self.subTest(ref=bad):
                proc = _run_installer(fx, target, bad)
                self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
                self.assertIn("Invalid PHONECLUSTER_REF/--ref", proc.stderr)
        self.assertFalse(target.exists())
        missing = subprocess.run(["bash", str(INSTALL_SH), "--ref"], env=fx.env, capture_output=True, text=True,
                                 stdin=subprocess.DEVNULL, start_new_session=True, timeout=180)
        self.assertEqual(missing.returncode, 2)

    def test_fresh_install_checks_out_the_newest_release_detached(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.commit("unreleased")
        fx.tag("v0.1.0", c1)
        fx.tag("v0.2.0", c2, annotated=True)
        fx.push()
        fx.env["PHONECLUSTER_REPO_URL"] = str(fx.origin)
        target = fx.root / "fresh phone"

        proc = _run_installer(fx, target)

        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(fx.head(target), c2)
        self.assertEqual(fx.git(target, "rev-parse", "--abbrev-ref", "HEAD"), "HEAD")
        self.assertEqual(fx.git(target, "status", "--porcelain"), "")
        self.assertIn("Selected tag v0.2.0", proc.stdout)
        self.assertIn("v0.2.0 is unsigned", proc.stdout)
        self.assertNotIn("WARNING", proc.stderr)

    def test_fresh_install_pinned_to_a_commit_or_falling_back_to_main(self):
        fx = self.fx
        c1 = fx.commit("first")
        c2 = fx.commit("second")
        fx.push()
        fx.env["PHONECLUSTER_REPO_URL"] = str(fx.origin)

        pinned = _run_installer(fx, fx.root / "pinned", c1[:9])
        self.assertEqual(pinned.returncode, 0, pinned.stdout + pinned.stderr)
        self.assertEqual(fx.head(fx.root / "pinned"), c1)
        self.assertNotIn("WARNING", pinned.stderr)

        tracking = _run_installer(fx, fx.root / "tracking")
        self.assertEqual(tracking.returncode, 0, tracking.stdout + tracking.stderr)
        self.assertEqual(fx.head(fx.root / "tracking"), c2)
        self.assertIn("WARNING: No PhoneCluster release tags (vX.Y.Z) exist yet", tracking.stderr)

    def test_fresh_install_pin_is_not_redirected_by_a_same_named_tag(self):
        fx = self.fx
        reviewed = fx.commit("reviewed")
        tampered = fx.commit("tampered")
        fx.tag(reviewed[:10], tampered)
        fx.push()
        fx.env["PHONECLUSTER_REPO_URL"] = str(fx.origin)
        target = fx.root / "phone"

        proc = _run_installer(fx, target, reviewed[:10])

        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn(f"but refs/tags/{reviewed[:10]} points to {tampered[:12]}; refusing the ambiguous ref", proc.stderr)
        self.assertFalse(target.exists())

    def test_failed_fresh_install_leaves_no_unverified_code_behind(self):
        fx = self.fx
        fx.commit("first")
        fx.push()
        fx.env["PHONECLUSTER_REPO_URL"] = str(fx.origin)
        missing_dir = fx.root / "phone"
        empty_dir = fx.root / "empty phone"
        empty_dir.mkdir()

        for target in (missing_dir, empty_dir):
            proc = _run_installer(fx, target, "v9.9.9")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("nothing was installed", proc.stderr)
        self.assertFalse(missing_dir.exists())
        self.assertEqual(list(empty_dir.iterdir()), [])
        self.assertFalse((Path(fx.env["HOME"]) / ".local" / "bin" / "pc").exists())

    def test_an_install_cut_off_halfway_can_be_run_again(self):
        fx = self.fx
        fx.tag("v1.0.0", fx.commit("release"))
        fx.push()

        def cloned(target: Path) -> None:
            _run(["git", "clone", "-q", "--no-checkout", str(fx.origin), str(target)], fx.env)

        def writing_files(target: Path) -> None:
            cloned(target)
            (target / "phonecluster_cli.py").write_text("# hal", encoding="utf-8")
            (target / ".git" / "index.lock").write_text("", encoding="utf-8")

        def downloading(target: Path) -> None:
            _run(["git", "init", "-q", str(target)], fx.env)
            fx.git(target, "remote", "add", "origin", str(fx.origin))

        for stopped_while in (cloned, writing_files, downloading):
            with self.subTest(stopped_while.__name__):
                target = fx.root / stopped_while.__name__
                stopped_while(target)
                (target / "mine.txt").write_text("keep", encoding="utf-8")
                proc = _run_installer(fx, target)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(fx.git(target, "describe", "--tags", "HEAD"), "v1.0.0")
                self.assertIn("# revision 1", (target / "phonecluster_cli.py").read_text(encoding="utf-8"))
                self.assertEqual(fx.git(target, "status", "--porcelain"), "?? mine.txt")

    def test_an_old_signed_release_under_a_newer_name_is_refused(self):
        self.requireSshSigning()
        fx = self.fx
        key = fx.ssh_key("release-key")
        old = fx.commit("old release with a known hole")
        fx.tag("v1.0.0", old, sign_key=key)
        fx.commit("current release")
        fx.tag("v2.0.0", "HEAD", sign_key=key)
        fx.push()
        fx.trust(None, key)
        fx.git(fx.origin, "update-ref", "refs/tags/v9.9.9", "refs/tags/v1.0.0")  # needs no key
        target = fx.root / "fresh"
        with mock.patch.dict(fx.env, {"PHONECLUSTER_REPO_URL": str(fx.origin)}):
            proc = _run_installer(fx, target)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("v9.9.9 was signed as 'v1.0.0'", proc.stderr)
        self.assertFalse(target.exists())
        with mock.patch.dict(fx.env, {"PHONECLUSTER_REPO_URL": str(fx.origin)}):
            pinned = _run_installer(fx, target, "v2.0.0", require_signed=True)
        self.assertEqual(pinned.returncode, 0, pinned.stderr)

    def test_fresh_install_requiring_signatures_refuses_an_untrusted_key(self):
        self.requireSshSigning()
        fx = self.fx
        c1 = fx.commit("first")
        fx.tag("v0.1.0", c1, sign_key=fx.ssh_key("attacker"))
        fx.push()
        fx.trust(None, fx.ssh_key("release"))  # global config: there is no checkout yet
        fx.env["PHONECLUSTER_REPO_URL"] = str(fx.origin)
        fx.env["PHONECLUSTER_REQUIRE_SIGNED"] = "1"
        target = fx.root / "phone"

        proc = _run_installer(fx, target)

        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("the signature on v0.1.0 could not be verified against a trusted key", proc.stderr)
        self.assertFalse(target.exists())


class ReleaseMetadataTests(unittest.TestCase):
    def test_pyproject_version_matches_the_package_and_is_taggable(self):
        pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        project = pyproject.split("[project]", 1)[1].split("\n[", 1)[0]
        version = re.search(r'^version\s*=\s*"([^"]+)"', project, re.MULTILINE).group(1)
        self.assertEqual(version, phonecluster.__version__,
                         "Bump pyproject.toml and phonecluster/__init__.py together")
        self.assertRegex(version, r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")

    def test_release_workflow_runs_the_ci_suite_before_publishing(self):
        ci = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        release = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_call:", ci)
        self.assertIn("uses: ./.github/workflows/ci.yml", release)
        containers = (REPO / ".github" / "workflows" / "container-tests.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_call:", containers)
        self.assertIn("uses: ./.github/workflows/container-tests.yml", release)
        browsers = (REPO / ".github" / "workflows" / "dashboard-browser.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_call:", browsers)
        self.assertIn("browser: [chromium, firefox, webkit]", browsers)
        self.assertIn("uses: ./.github/workflows/dashboard-browser.yml", release)
        self.assertIn("needs: [plan, test, containers, browsers]", release)


if __name__ == "__main__":
    unittest.main()
