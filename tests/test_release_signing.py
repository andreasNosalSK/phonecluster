"""Signed releases: scripts/release.sh, `pc update trust-key`, require-signed, and the release status.

Every key here is a throwaway SSH key made in a temporary HOME; nothing touches the developer's
own keys, keyring or git config, and nothing is pushed anywhere.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_release_pinning as pinning  # noqa: E402  (shared git fixtures)

from phonecluster import cli  # noqa: E402
from phonecluster import doctor  # noqa: E402
from phonecluster.release_keys import (  # noqa: E402
    SshKey,
    TrustKeyError,
    fingerprint_matches,
    parse_key,
    parse_ssh_keys,
)
from phonecluster.updater import (  # noqa: E402
    STATE_SIGNED,
    STATE_UNRELEASED,
    STATE_UNSIGNED_RELEASE,
    STATE_UNTRUSTED,
    UpdateError,
    config_requires_signed,
    release_status,
    set_config_requires_signed,
    update_checkout,
)

REPO = Path(__file__).resolve().parents[1]
RELEASE_SH = REPO / "scripts" / "release.sh"


def _ssh_fingerprint(pub: Path, env: dict[str, str]) -> str:
    return pinning._run(["ssh-keygen", "-lf", str(pub)], env).split()[1]


class _Fixture(unittest.TestCase):
    def setUp(self) -> None:
        if not pinning._ssh_signing_works():
            self.skipTest("git >= 2.34 with ssh-keygen signing is required")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.fx = pinning.GitFixture(Path(tmp.name))
        self.env_patch = mock.patch.dict(os.environ, self.fx.env, clear=True)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def run_cli(self, checkout: Path, *argv: str, stdin_tty: bool = False) -> tuple[int, str]:
        out = io.StringIO()
        with mock.patch.object(cli, "REPO_ROOT", checkout), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out), mock.patch.object(sys.stdin, "isatty", return_value=stdin_tty):
            rc = cli.main(list(argv))
        return rc, out.getvalue()


class KeyParsingTests(unittest.TestCase):
    def test_fingerprint_matches_ssh_keygen(self):
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen missing")
        with tempfile.TemporaryDirectory() as tmp:
            env = pinning._isolated_env(Path(tmp) / "home")
            key = pinning._make_ssh_key(Path(tmp) / "k", "maint@example.invalid", env)
            parsed = parse_key(Path(f"{key}.pub").read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, SshKey)
            self.assertEqual(parsed.fingerprint, _ssh_fingerprint(Path(f"{key}.pub"), env))
            self.assertTrue(fingerprint_matches(parsed, parsed.fingerprint))
            self.assertFalse(fingerprint_matches(parsed, "SHA256:" + "A" * 43))
            self.assertFalse(fingerprint_matches(parsed, ""))

    def test_key_urls_never_fall_back_to_plain_http(self):
        import urllib.request

        from phonecluster.release_keys import _HttpsOnlyRedirects, read_key_source

        with self.assertRaisesRegex(TrustKeyError, "https://"):
            read_key_source("http://example.invalid/maintainer.pub")
        req = urllib.request.Request("https://example.invalid/maintainer.pub")
        with self.assertRaises(OSError):
            _HttpsOnlyRedirects().redirect_request(req, None, 302, "Found", {}, "http://example.invalid/k.pub")

    def test_allowed_signers_lines_and_bad_input(self):
        blob = "AAAAC3NzaC1lZDI1NTE5AAAAIOv9C5zOSl1nzEb9EHn2l7AFmKrAsMoF3aZcVjS3nCgK"
        keys = parse_ssh_keys(f'# comment\nrelease@x namespaces="git" ssh-ed25519 {blob} me\n')
        self.assertEqual([k.key_type for k in keys], ["ssh-ed25519"])
        with self.assertRaises(TrustKeyError):
            parse_key("not a key")
        with self.assertRaises(TrustKeyError):  # blob of another key type
            parse_key(f"ssh-rsa {blob}")
        with self.assertRaises(TrustKeyError):
            parse_key(f"ssh-ed25519 {blob}\nssh-ed25519 {blob[:-4]}AAAA\n")


class TrustKeyTests(_Fixture):
    def _signed_release(self) -> tuple[Path, Path]:
        key = self.fx.ssh_key("maintainer")
        base = self.fx.commit("base")
        self.fx.tag("v0.1.0", base, annotated=True)  # an old unsigned release
        self.fx.push()
        phone = self.fx.clone()
        self.fx.commit("feature")
        self.fx.tag("v0.2.0", self.fx.git(self.fx.upstream, "rev-parse", "HEAD"), sign_key=key)
        self.fx.push()
        return key, phone

    def test_trust_key_with_fingerprint_then_update_lands_on_a_signed_release(self):
        key, phone = self._signed_release()
        fp = _ssh_fingerprint(Path(f"{key}.pub"), self.fx.env)

        rc, out = self.run_cli(phone, "update", "status")
        self.assertEqual(rc, 0, out)
        self.assertIn("UNSIGNED release v0.1.0", out)

        rc, out = self.run_cli(phone, "update", "trust-key", f"{key}.pub", "--fingerprint", fp, "--require-signed")
        self.assertEqual(rc, 0, out)
        self.assertIn(fp, out)
        signers = Path(self.fx.env["XDG_CONFIG_HOME"]) / "phonecluster" / "allowed_signers"
        self.assertEqual(stat.S_IMODE(signers.stat().st_mode), 0o600)
        self.assertIn('phonecluster-release namespaces="git" ssh-ed25519 ', signers.read_text(encoding="utf-8"))
        self.assertEqual(self.fx.git(phone, "config", "gpg.ssh.allowedSignersFile"), str(signers))
        self.assertTrue(config_requires_signed(phone))

        # Trusting the same key again does not duplicate it.
        rc, _ = self.run_cli(phone, "update", "trust-key", f"{key}.pub", "--fingerprint", fp)
        self.assertEqual(rc, 0)
        self.assertEqual(signers.read_text(encoding="utf-8").count("ssh-ed25519"), 1)

        rc, out = self.run_cli(phone, "update")
        self.assertEqual(rc, 0, out)
        self.assertIn("SIGNED release v0.2.0", out)
        self.assertIn("Signed releases required on this phone: yes", out)
        status = release_status(phone)
        self.assertEqual(status.state, STATE_SIGNED)
        self.assertTrue(status.require_signed)

        rc, out = self.run_cli(phone, "update", "status", "--json")
        self.assertEqual(rc, 0, out)
        self.assertIn('"signed_release": true', out)
        self.assertIn(fp, out)

    def test_wrong_fingerprint_or_no_confirmation_trusts_nothing(self):
        key, phone = self._signed_release()
        rc, out = self.run_cli(phone, "update", "trust-key", f"{key}.pub", "--fingerprint", "SHA256:" + "B" * 43)
        self.assertEqual(rc, 1)
        self.assertIn("does not match", out)
        rc, out = self.run_cli(phone, "update", "trust-key", f"{key}.pub")  # no tty, no --yes
        self.assertEqual(rc, 1)
        self.assertIn("--fingerprint", out)
        with mock.patch("builtins.input", return_value="no"):
            rc, out = self.run_cli(phone, "update", "trust-key", f"{key}.pub", stdin_tty=True)
        self.assertEqual(rc, 1)
        self.assertFalse((Path(self.fx.env["XDG_CONFIG_HOME"]) / "phonecluster" / "allowed_signers").exists())
        unset = subprocess.run(["git", "-C", str(phone), "config", "--get", "gpg.ssh.allowedSignersFile"],
                               env=self.fx.env, capture_output=True, text=True)
        self.assertEqual(unset.returncode, 1, unset.stdout)
        rc, out = self.run_cli(phone, "update", "trust-key", "http://example.invalid/key.pub", "--yes")
        self.assertEqual(rc, 1)
        self.assertIn("https://", out)

    def test_release_status_states(self):
        key, phone = self._signed_release()
        self.assertEqual(release_status(phone).state, STATE_UNSIGNED_RELEASE)  # clone sits on v0.1.0's commit
        self.fx.git(phone, "fetch", "-q", "--tags", "origin")
        self.fx.git(phone, "checkout", "-q", "--detach", "v0.2.0")
        self.assertEqual(release_status(phone).state, STATE_UNTRUSTED)
        self.fx.trust(phone, key)
        self.assertEqual(release_status(phone).state, STATE_SIGNED)
        self.fx.git(phone, "checkout", "-q", "--detach", "origin/main")
        self.fx.commit("unreleased work")
        self.fx.push()
        self.fx.git(phone, "fetch", "-q", "origin")
        self.fx.git(phone, "checkout", "-q", "--detach", "origin/main")
        status = release_status(phone)
        self.assertEqual(status.state, STATE_UNRELEASED)
        self.assertIn("v0.2.0-1-g", status.detail)

        check = doctor._release_check(phone)
        self.assertEqual((check.name, check.status), ("PhoneCluster Release", "warn"))
        self.assertIn("UNSIGNED commit", check.detail)
        self.fx.git(phone, "checkout", "-q", "--detach", "v0.2.0")
        self.assertEqual(doctor._release_check(phone).status, "ok")
        self.assertEqual(doctor._release_check(Path(self.fx.root / "not-a-checkout")).status, "info")

    def test_stored_require_signed_refuses_unsigned_main_in_updater_and_installer(self):
        self.fx.commit("base")
        self.fx.push()
        phone = self.fx.clone()
        self.fx.commit("unreviewed")
        self.fx.push()
        set_config_requires_signed(phone, True)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(UpdateError, "not signed"):
                update_checkout(phone)
        proc = pinning._run_installer(self.fx, phone)
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("not signed", proc.stderr)
        rc, out = self.run_cli(phone, "update", "require-signed", "off")
        self.assertEqual(rc, 0, out)
        self.assertFalse(config_requires_signed(phone))


class ReleaseScriptTests(_Fixture):
    def setUp(self) -> None:
        super().setUp()
        up = self.fx.upstream
        (up / "phonecluster").mkdir()
        (up / "pyproject.toml").write_text('[project]\nname = "phonecluster"\nversion = "0.1.0"\n', encoding="utf-8")
        (up / "phonecluster" / "__init__.py").write_text('__version__ = "0.1.0"\n', encoding="utf-8")
        (up / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n\n### Added\n- Things.\n", encoding="utf-8")
        (up / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")  # `pc update` manages checkouts with it
        self.fx.git(up, "add", "-A")
        self.fx.git(up, "commit", "-q", "-m", "init")
        self.fx.git(up, "push", "-q", "origin", "main")
        self.key = self.fx.ssh_key("maintainer")
        self.fx.git(up, "config", "gpg.format", "ssh")
        self.fx.git(up, "config", "user.signingkey", f"{self.key}.pub")

    def release(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(self.fx.env, PHONECLUSTER_RELEASE_TEST_CMD="echo tests-ran")
        return subprocess.run(["bash", str(RELEASE_SH), *args], cwd=self.fx.upstream, env=env,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)

    def test_release_bumps_tests_commits_and_creates_a_verified_signed_tag_without_pushing(self):
        proc = self.release("0.2.0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        up = self.fx.upstream
        self.assertIn("tests-ran", proc.stdout)
        self.assertIn('version = "0.2.0"', (up / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn('__version__ = "0.2.0"', (up / "phonecluster" / "__init__.py").read_text(encoding="utf-8"))
        changelog = (up / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"## \[Unreleased\]\n\n## \[0\.2\.0\] - \d{4}-\d{2}-\d{2}\n\n### Added")
        pub = (up / "docs" / "release-keys" / "maintainer.pub").read_text(encoding="utf-8")
        self.assertEqual(pub.split()[1], Path(f"{self.key}.pub").read_text(encoding="utf-8").split()[1])
        self.assertEqual(self.fx.git(up, "cat-file", "-t", "v0.2.0"), "tag")
        self.assertIn("-----BEGIN SSH SIGNATURE-----", self.fx.git(up, "cat-file", "tag", "v0.2.0"))
        self.assertIn("Release v0.2.0", self.fx.git(up, "log", "-1", "--format=%s"))
        self.assertIn("git push origin main", proc.stdout)
        self.assertIn("git push origin v0.2.0", proc.stdout)
        self.assertEqual(self.fx.git(self.fx.origin, "tag", "--list"), "")  # nothing was pushed

        # A phone trusting docs/release-keys/maintainer.pub installs exactly this release.
        self.fx.git(up, "push", "-q", "origin", "main", "v0.2.0")
        phone = self.fx.clone()
        self.fx.git(phone, "checkout", "-q", "--detach", "HEAD~1")
        fp = _ssh_fingerprint(up / "docs" / "release-keys" / "maintainer.pub", self.fx.env)
        self.assertIn(fp, proc.stdout)
        rc, out = self.run_cli(phone, "update", "trust-key", str(up / "docs" / "release-keys" / "maintainer.pub"),
                               "--fingerprint", fp, "--require-signed")
        self.assertEqual(rc, 0, out)
        with contextlib.redirect_stdout(io.StringIO()):
            target = update_checkout(phone)
        self.assertEqual((target.name, target.verified), ("v0.2.0", True))

    def test_refusals(self):
        (self.fx.upstream / "pyproject.toml").write_text("dirty\n", encoding="utf-8")
        proc = self.release("0.2.0")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("uncommitted changes", proc.stderr)
        self.fx.git(self.fx.upstream, "checkout", "--", "pyproject.toml")

        proc = self.release("0.0.9")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("not newer", proc.stderr)

        proc = self.release("1.2")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("MAJOR.MINOR.PATCH", proc.stderr)

        failing = dict(self.fx.env, PHONECLUSTER_RELEASE_TEST_CMD="exit 3")
        proc = subprocess.run(["bash", str(RELEASE_SH), "0.2.0"], cwd=self.fx.upstream, env=failing,
                              capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("tests failed", proc.stderr)
        self.assertEqual(self.fx.git(self.fx.upstream, "tag", "--list"), "")

        self.fx.git(self.fx.upstream, "reset", "-q", "--hard", "HEAD")
        self.fx.git(self.fx.upstream, "clean", "-qfd")
        self.fx.git(self.fx.upstream, "config", "--unset", "user.signingkey")
        proc = self.release("0.2.0")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("user.signingkey", proc.stderr)

    def test_prepare_then_tag_after_merge(self):
        proc = self.release("0.3.0", "--prepare")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        up = self.fx.upstream
        self.assertEqual(self.fx.git(up, "rev-parse", "--abbrev-ref", "HEAD"), "release/v0.3.0")
        self.assertEqual(self.fx.git(up, "tag", "--list"), "")
        self.assertIn("never squash", proc.stdout)
        # "Merge" with a fast-forward, as the instructions say, then tag on main.
        self.fx.git(up, "checkout", "-q", "main")
        self.fx.git(up, "merge", "-q", "--ff-only", "release/v0.3.0")
        self.fx.git(up, "push", "-q", "origin", "main")
        proc = self.release("0.3.0")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertNotIn("git push origin main", proc.stdout)  # already on origin/main
        self.assertIn("git push origin v0.3.0", proc.stdout)
        self.assertEqual(self.fx.git(up, "cat-file", "-t", "v0.3.0"), "tag")

        proc = self.release("0.3.0")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("already exists", proc.stderr)

    def test_bumping_off_main_is_refused(self):
        self.fx.git(self.fx.upstream, "checkout", "-q", "-b", "topic")
        proc = self.release("0.2.0")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("--prepare", proc.stderr)


class ReleaseWorkflowTests(unittest.TestCase):
    def test_only_signed_tags_publish_and_ci_holds_no_key(self):
        wf = (REPO / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        on_block = wf.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertNotIn("branches", on_block)
        self.assertIn('tags: ["v[0-9]+.[0-9]+.[0-9]+"]', on_block)
        self.assertIn("gpg.minTrustLevel=fully tag -v", wf)
        self.assertIn("git archive origin/main docs/release-keys", wf)
        self.assertIn("--verify-tag", wf)
        self.assertNotIn("--target", wf)
        self.assertIsNone(re.search(r"secrets\.\w*(KEY|SIGN|GPG|SSH)", wf, re.I))
        for asset in ("phonecluster_${VERSION}_all.deb", "dist/SHA256SUMS"):
            self.assertIn(asset, wf)

    def test_release_keys_readme_documents_trust_key(self):
        readme = (REPO / "docs" / "release-keys" / "README.md").read_text(encoding="utf-8")
        self.assertIn("pc update trust-key", readme)
        self.assertIn("--fingerprint", readme)


if __name__ == "__main__":
    unittest.main()
