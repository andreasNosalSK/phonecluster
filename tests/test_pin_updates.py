"""Tests for the report-only upstream version check (`pc apps check-updates`); no network access."""

from __future__ import annotations

import email.message
import io
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Union
from unittest import mock

from phonecluster import pin_updates
from phonecluster.cli import main as cli_main
from phonecluster.pin_updates import (
    HttpClient,
    HttpResponse,
    SourceError,
    check_pin_updates,
    discover_image_pins,
    discover_installer_pins,
    list_registry_tags,
    list_release_tags,
    newest_version,
    parse_image_reference,
    parse_version,
    render_markdown,
    render_text,
    scan_installer,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

Route = Union[HttpResponse, Callable[[str, Mapping[str, str], Optional[str]], HttpResponse]]


def _resp(payload: Any = None, status: int = 200, headers: Optional[Mapping[str, str]] = None) -> HttpResponse:
    body = b"" if payload is None else json.dumps(payload).encode("utf-8")
    return HttpResponse(status, {k.lower(): v for k, v in (headers or {}).items()}, body)


class FakeHttp:
    """Scripted stand-in for HttpClient: URL -> response (or callable); records every call."""

    def __init__(self, routes: Mapping[str, Route]) -> None:
        self.routes = dict(routes)
        self.calls: list[tuple[str, dict[str, str], Optional[str]]] = []
        self._lock = threading.Lock()

    def get(self, url: str, headers: Optional[Mapping[str, str]] = None, *, auth: Optional[str] = None) -> HttpResponse:
        with self._lock:
            self.calls.append((url, dict(headers or {}), auth))
        if url not in self.routes:
            raise AssertionError(f"unexpected request {url}")
        route = self.routes[url]
        return route(url, dict(headers or {}), auth) if callable(route) else route

    def urls(self) -> list[str]:
        return [call[0] for call in self.calls]


def _hub_token_url(repo: str) -> str:
    query = urllib.parse.urlencode({"service": "registry.docker.io", "scope": f"repository:{repo}:pull"})
    return f"https://auth.docker.io/token?{query}"


def _docker_hub_routes(repo: str, tags: list[str], *, token: str = "hub-token") -> dict[str, Route]:
    """Docker Hub: 401 + Bearer challenge without a token, the tag list with it."""
    challenge = (
        f'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",'
        f'scope="repository:{repo}:pull"'
    )

    def tags_list(url: str, headers: Mapping[str, str], auth: Optional[str]) -> HttpResponse:
        if auth != f"Bearer {token}":
            return _resp({"errors": [{"code": "UNAUTHORIZED"}]}, 401, {"WWW-Authenticate": challenge})
        return _resp({"name": repo, "tags": tags})

    return {
        f"https://registry-1.docker.io/v2/{repo}/tags/list?n=1000": tags_list,
        _hub_token_url(repo): _resp({"token": token}),
    }


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _profile(name: str, *, image: Optional[str] = None, install_script: Optional[str] = None) -> str:
    adapters: dict[str, Any] = {}
    if image is not None:
        adapters["tier3_docker"] = {"image": image}
    if install_script is not None:
        adapters["tier2_debian"] = {"install_script": install_script}
    return json.dumps({"name": name, "type": "app", "adapters": adapters})


class VersionParsingTests(unittest.TestCase):
    def test_plain_and_prefixed_versions(self) -> None:
        v = parse_version("v0.107.55")
        self.assertIsNotNone(v)
        assert v is not None
        self.assertEqual((v.prefix, v.nums, v.family, v.prerelease), ("v", (0, 107, 55), "", False))
        self.assertEqual(parse_version("9").nums, (9,))  # type: ignore[union-attr]

    def test_prerelease_markers_are_detected(self) -> None:
        for tag in (
            "1.0.0-rc1", "1.0.0-rc.2", "1.0.0-beta", "1.0.0-beta.2", "2.0.0-alpha", "2.0.0-alpha.1",
            "1.2.3-dev", "1.2.3.dev0", "2.0.0-nightly", "v0.108.0-b.91", "3.14.0a1", "3.14.0b2",
            "3.14.0rc1", "19beta1-alpine", "19rc2-alpine3.24", "2.9.0-beta.3-windowsservercore",
        ):
            with self.subTest(tag=tag):
                parsed = parse_version(tag)
                self.assertIsNotNone(parsed)
                self.assertTrue(parsed.prerelease)  # type: ignore[union-attr]

    def test_variant_suffix_families(self) -> None:
        cases = {
            "2.8.4-alpine": ("-alpine", ()),
            "3.12-slim": ("-slim", ()),
            "16-alpine3.20": ("-alpine#.#", (3, 20)),
            "4.96.4-ls250": ("-ls#", (250,)),
            "3.7.0-1": ("-#", (1,)),
        }
        for tag, (family, suffix_nums) in cases.items():
            with self.subTest(tag=tag):
                parsed = parse_version(tag)
                assert parsed is not None
                self.assertEqual((parsed.family, parsed.suffix_nums, parsed.prerelease), (family, suffix_nums, False))

    def test_bare_trailing_letter_is_a_revision(self) -> None:
        parsed = parse_version("v2024.6.2c")
        assert parsed is not None
        self.assertEqual((parsed.nums, parsed.revision, parsed.family), ((2024, 6, 2), 3, ""))
        self.assertGreater(parsed.key, parse_version("v2024.6.2").key)  # type: ignore[union-attr]

    def test_a_name_before_the_version_and_plain_build_numbers(self) -> None:
        cases = {
            "tshock-1.4.5.8-6.2.1": ("tshock--#.#.#", (1, 4, 5, 8), (6, 2, 1)),
            "server-b13728": ("server-b#", (0,), (13728,)),
            "latest-ls92": ("latest-ls#", (0,), (92,)),
            "alpine-xfce-16a5146e-ls9": ("alpine-xfce-ls#", (0,), (9,)),  # the hexadecimal part has no order
        }
        for tag, expected in cases.items():
            with self.subTest(tag=tag):
                parsed = parse_version(tag)
                assert parsed is not None
                self.assertEqual((parsed.family, parsed.nums, parsed.suffix_nums), expected)
        self.assertTrue(parse_version("server-1.0.0-rc1").prerelease)  # type: ignore[union-attr]

    def test_non_version_tags(self) -> None:
        for tag in ("latest", "stable", "main", "java21", "jazzy-ros-base", "alpine-xfce", "sha256-abc",
                    "", "1.0 bad", "../1.0", "1.0|x", "1.0\n", "x" * 200):
            with self.subTest(tag=tag):
                self.assertIsNone(parse_version(tag))


class NewestVersionTests(unittest.TestCase):
    def _newest(self, pin: str, tags: list[str], *, same_precision: bool = True) -> tuple[Optional[str], bool]:
        version = parse_version(pin)
        assert version is not None
        newest, listed = newest_version(version, tags, same_precision=same_precision)
        return (newest.tag if newest else None), listed

    def test_ignores_prereleases_variants_and_other_precisions(self) -> None:
        tags = ["1.2.3", "1.9.9", "1.10.0", "1.11.0-rc1", "1.11.0-alpine", "1.11", "2", "latest", "v1.11.0-beta.1"]
        self.assertEqual(self._newest("1.2.3", tags), ("1.10.0", True))

    def test_numeric_not_lexicographic_order(self) -> None:
        self.assertEqual(self._newest("0.9.0", ["0.9.0", "0.10.0", "0.9.10"])[0], "0.10.0")

    def test_v_prefix_is_insignificant_but_preferred_on_ties(self) -> None:
        self.assertEqual(self._newest("v1.0.0", ["1.1.0", "v1.1.0"])[0], "v1.1.0")
        self.assertEqual(self._newest("1.0.0", ["v1.1.0", "1.1.0"])[0], "1.1.0")
        self.assertEqual(self._newest("5.0.4", ["v13.3.0", "v5.0.4"]), ("v13.3.0", True))

    def test_same_variant_family_only(self) -> None:
        tags = ["2.8.4-alpine", "2.10.1-alpine", "2.11.0", "2.11.0-alpine3.20", "2.12.0-beta.1-alpine", "2.10-alpine"]
        self.assertEqual(self._newest("2.8.4-alpine", tags)[0], "2.10.1-alpine")
        self.assertEqual(self._newest("16-alpine", ["16-alpine", "17-alpine", "17.2-alpine", "18beta1-alpine"])[0],
                         "17-alpine")

    def test_build_numbers_stay_in_their_own_line(self) -> None:
        tags = ["server-b9999", "server-b13728", "server-cuda-b13999", "full-b14000", "server-v1.0.0-b12359-b1b770d", "server"]
        self.assertEqual(self._newest("server-b9999", tags), ("server-b13728", True))
        tags = ["alpine-xfce-ddee7bf4-ls9", "alpine-xfce-16a5146e-ls10", "ubuntu-xfce-16a5146e-ls300", "alpine-xfce-version-16a5146e"]
        self.assertEqual(self._newest("alpine-xfce-ddee7bf4-ls9", tags)[0], "alpine-xfce-16a5146e-ls10")
        self.assertEqual(self._newest("tshock-1.4.4.9-5.2.4", ["tshock-1.4.5.8-6.2.1", "vanilla-1.4.6.2", "tshock-latest"])[0],
                         "tshock-1.4.5.8-6.2.1")

    def test_release_lists_compare_across_precision(self) -> None:
        self.assertEqual(self._newest("v2.0.1", ["v2.1", "v2.0.1"], same_precision=False)[0], "v2.1")
        self.assertEqual(self._newest("v2.0.1", ["v2.1", "v2.0.1"], same_precision=True)[0], "v2.0.1")
        self.assertEqual(self._newest("v2.1.0", ["v2.1", "v2.1.0"], same_precision=False)[0], "v2.1.0")

    def test_revision_letters(self) -> None:
        self.assertEqual(self._newest("v2024.6.2c", ["v2024.6.2", "v2024.6.2c", "v2024.6.2d"],
                                      same_precision=False)[0], "v2024.6.2d")
        self.assertEqual(self._newest("v2024.6.2c", ["v2024.6.2c", "v2025.1.0"], same_precision=False)[0],
                         "v2025.1.0")

    def test_prerelease_pin_is_compared_with_stable_releases(self) -> None:
        pin = parse_version("1.0.0-rc1")
        assert pin is not None
        newest, _ = newest_version(pin, ["0.9.0", "1.0.0", "1.0.1-rc1"], same_precision=True)
        assert newest is not None
        self.assertEqual(newest.tag, "1.0.0")
        self.assertGreater(newest.key, pin.key)

    def test_pin_listed_flag(self) -> None:
        self.assertEqual(self._newest("1.2.3", ["v1.2.3"]), ("v1.2.3", True))
        self.assertEqual(self._newest("1.2.3", ["1.2.4"]), ("1.2.4", False))
        self.assertEqual(self._newest("1.2.3", ["1.3-alpine", "nightly"]), (None, False))


class ImageReferenceTests(unittest.TestCase):
    def test_parses_registries_and_defaults(self) -> None:
        cases = {
            "python:3.12-slim": ("docker.io", "library/python", "3.12-slim", ""),
            "adguard/adguardhome:v0.107.55": ("docker.io", "adguard/adguardhome", "v0.107.55", ""),
            "index.docker.io/library/redis:7": ("docker.io", "library/redis", "7", ""),
            "docker.io/redis": ("docker.io", "library/redis", "", ""),
            "lscr.io/linuxserver/code-server:latest": ("lscr.io", "linuxserver/code-server", "latest", ""),
            "ghcr.io/ggml-org/llama.cpp:server": ("ghcr.io", "ggml-org/llama.cpp", "server", ""),
            "localhost:5000/team/app:1.0": ("localhost:5000", "team/app", "1.0", ""),
            "ghcr.io/org/app:1.2.3@sha256:" + "a" * 64: ("ghcr.io", "org/app", "1.2.3", "sha256:" + "a" * 64),
        }
        for image, expected in cases.items():
            with self.subTest(image=image):
                ref = parse_image_reference(image)
                self.assertEqual((ref.registry, ref.repository, ref.tag, ref.digest), expected)

    def test_rejects_malformed_references(self) -> None:
        for image in ("UPPER/case:1.0", "ghcr.io/org/app:bad tag", "ghcr.io/org/app@sha256:short",
                      "https://evil.example/x:1", "ghcr.io/../x:1", ""):
            with self.subTest(image=image):
                with self.assertRaises(ValueError):
                    parse_image_reference(image)


class InstallerScanTests(unittest.TestCase):
    def test_direct_and_derived_urls(self) -> None:
        text = (
            "#!/bin/sh\n"
            'FOO_VERSION="${FOO_VERSION:-v1.2.3}"\n'
            'RUNNER_VERSION="${RUNNER_VERSION:-5.0.4}"\n'
            'WEB_VERSION=${WEB_VERSION:-v2024.6.2c}\n'
            'PAPER_VERSION="${PAPER_VERSION:-latest}"\n'
            'LONELY_VERSION="${LONELY_VERSION:-1.0.0}"\n'
            "# https://github.com/decoy/project/releases/download/${LONELY_VERSION}/x.tgz\n"
            'BASE_URL="https://github.com/acme/foo/releases/download/${FOO_VERSION}"\n'
            'VER_NUM="${RUNNER_VERSION#v}"\n'
            'RUNNER_URL="https://code.forgejo.org/forgejo/runner/releases/download/v${VER_NUM}"\n'
            'WEB_ASSET="bw_web_${WEB_VERSION}.tar.gz"\n'
            'curl -fsSL -o "/tmp/${WEB_ASSET}" "https://github.com/acme/web.git/archive/refs/tags/${WEB_ASSET}"\n'
        )
        self.assertEqual(
            scan_installer(text),
            [
                ("FOO_VERSION", "v1.2.3", ("github.com", "acme", "foo")),
                ("RUNNER_VERSION", "5.0.4", ("code.forgejo.org", "forgejo", "runner")),
                ("WEB_VERSION", "v2024.6.2c", ("github.com", "acme", "web")),
                ("PAPER_VERSION", "latest", None),
                ("LONELY_VERSION", "1.0.0", None),
            ],
        )

    def test_reassigned_helper_variable_follows_the_latest_assignment(self) -> None:
        text = (
            'A_VERSION="${A_VERSION:-1.0.0}"\n'
            'B_VERSION="${B_VERSION:-2.0.0}"\n'
            'ASSET="a-${A_VERSION}.tgz"\n'
            'ASSET="b-${B_VERSION}.tgz"\n'
            'curl -o x "https://github.com/acme/b/releases/download/${ASSET}"\n'
        )
        self.assertEqual(scan_installer(text), [("A_VERSION", "1.0.0", None),
                                                ("B_VERSION", "2.0.0", ("github.com", "acme", "b"))])

    def test_real_installers_all_map_to_a_release_source(self) -> None:
        pins = discover_installer_pins(REPO_ROOT / "scripts" / "apps", REPO_ROOT, REPO_ROOT / "apps")
        self.assertTrue(pins)
        for pin in pins:
            with self.subTest(file=pin.file, ref=pin.reference):
                self.assertEqual(pin.error, "")
                self.assertTrue(pin.skip_reason or pin.source_kind == "releases")
        by_ref = {pin.reference.split("=", 1)[0]: pin for pin in pins}
        self.assertEqual(by_ref["VAULTWARDEN_VERSION"].source, "github.com/dani-garcia/vaultwarden (install_vaultwarden.sh)")
        self.assertEqual(by_ref["VAULTWARDEN_WEB_VERSION"].source_repo, "dani-garcia/bw_web_builds")
        self.assertEqual(by_ref["VAULTWARDEN_VERSION"].app, "vaultwarden")
        self.assertEqual(by_ref["FORGEJO_RUNNER_VERSION"].source_host, "code.forgejo.org")
        self.assertEqual(by_ref["ADGUARD_VERSION"].source_repo, "AdguardTeam/AdGuardHome")
        self.assertEqual(by_ref["NTFY_VERSION"].app, "ntfy-alerts")
        self.assertTrue(by_ref["PAPER_VERSION"].skip_reason)

    def test_real_catalog_images_parse(self) -> None:
        pins = discover_image_pins(REPO_ROOT / "apps", REPO_ROOT)
        self.assertGreater(len(pins), 20)
        self.assertEqual([p.app for p in pins if p.error], [])
        self.assertTrue(any(not p.skip_reason for p in pins))


class RegistryClientTests(unittest.TestCase):
    def test_docker_hub_anonymous_token_and_pagination(self) -> None:
        repo = "library/redis"
        challenge = ('Bearer realm="https://auth.docker.io/token",service="registry.docker.io",'
                     f'scope="repository:{repo}:pull"')
        page1 = "https://registry-1.docker.io/v2/library/redis/tags/list?n=1000"
        page2 = "https://registry-1.docker.io/v2/library/redis/tags/list?n=1000&last=7-alpine"

        def first(url: str, headers: Mapping[str, str], auth: Optional[str]) -> HttpResponse:
            if auth is None:
                return _resp(None, 401, {"WWW-Authenticate": challenge})
            self.assertEqual(auth, "Bearer t0k.en")
            # A server-sent absolute URL is never followed; only its `last` marker is used.
            return _resp({"tags": ["7-alpine", "bad tag", "../x", 5, "x" * 200]},
                         headers={"Link": '<https://evil.example/v2/x/tags/list?last=7-alpine&n=0>; rel="next"'})

        def second(url: str, headers: Mapping[str, str], auth: Optional[str]) -> HttpResponse:
            self.assertEqual(auth, "Bearer t0k.en")
            return _resp({"tags": ["8-alpine", "latest"]})

        fake = FakeHttp({page1: first, page2: second, _hub_token_url(repo): _resp({"token": "t0k.en"})})
        self.assertEqual(list_registry_tags(fake, "docker.io", repo), ["7-alpine", "8-alpine", "latest"])
        self.assertEqual(fake.urls(), [page1, _hub_token_url(repo), page1, page2])
        self.assertIsNone(fake.calls[1][2], "the token request is anonymous")

    def test_registry_without_auth_and_null_tags(self) -> None:
        url = "https://quay.io/v2/acme/app/tags/list?n=1000"
        self.assertEqual(list_registry_tags(FakeHttp({url: _resp({"tags": None})}), "quay.io", "acme/app"), [])

    def test_ghcr_style_challenge_and_access_token_field(self) -> None:
        url = "https://ghcr.io/v2/acme/app/tags/list?n=1000"
        token_url = "https://ghcr.io/token?" + urllib.parse.urlencode({"service": "ghcr.io", "scope": "repository:acme/app:pull"})

        def tags(url: str, headers: Mapping[str, str], auth: Optional[str]) -> HttpResponse:
            if auth != "Bearer abc":
                return _resp(None, 401, {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'})
            return _resp({"tags": ["1.0.0"]})

        fake = FakeHttp({url: tags, token_url: _resp({"access_token": "abc"})})
        self.assertEqual(list_registry_tags(fake, "ghcr.io", "acme/app"), ["1.0.0"])

    def test_registry_failures_raise_source_error(self) -> None:
        url = "https://ghcr.io/v2/acme/app/tags/list?n=1000"
        cases = {
            "not found": _resp({"errors": []}, 404),
            "no anonymous token": _resp(None, 401, {"WWW-Authenticate": 'Basic realm="registry"'}),
            "not HTTPS": _resp(None, 401, {"WWW-Authenticate": 'Bearer realm="http://ghcr.io/token",service="x"'}),
            "invalid JSON": HttpResponse(200, {}, b"<html>"),
            "unexpected tag list": _resp({"tags": "1.0.0"}),
        }
        for expected, response in cases.items():
            with self.subTest(expected=expected):
                with self.assertRaises(SourceError) as ctx:
                    list_registry_tags(FakeHttp({url: response}), "ghcr.io", "acme/app")
                self.assertIn(expected, str(ctx.exception))

    def test_token_endpoint_errors(self) -> None:
        url = "https://ghcr.io/v2/acme/app/tags/list?n=1000"
        challenge = {"WWW-Authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:acme/app:pull"'}
        token_url = "https://ghcr.io/token?" + urllib.parse.urlencode({"service": "ghcr.io", "scope": "repository:acme/app:pull"})
        for token_resp, expected in ((_resp({"token": "bad token\r\nX: y"}), "no usable anonymous token"),
                                     (_resp({}, 500), "HTTP 500 from ghcr.io")):
            with self.subTest(expected=expected):
                fake = FakeHttp({url: _resp(None, 401, challenge), token_url: token_resp})
                with self.assertRaises(SourceError) as ctx:
                    list_registry_tags(fake, "ghcr.io", "acme/app")
                self.assertIn(expected, str(ctx.exception))

    def test_pagination_guards(self) -> None:
        url = "https://quay.io/v2/acme/app/tags/list?n=1000"
        stuck = "https://quay.io/v2/acme/app/tags/list?n=1000&last=a"
        link = {"Link": '</v2/acme/app/tags/list?last=a&n=1000>; rel="next"'}
        fake = FakeHttp({url: _resp({"tags": ["a"]}, headers=link), stuck: _resp({"tags": ["a"]}, headers=link)})
        with self.assertRaisesRegex(SourceError, "does not advance"):
            list_registry_tags(fake, "quay.io", "acme/app")

        counter = {"n": 0}

        def endless(url: str, headers: Mapping[str, str], auth: Optional[str]) -> HttpResponse:
            counter["n"] += 1
            return _resp({"tags": [f"t{counter['n']}"]}, headers={"Link": f'<?last=t{counter["n"]}>; rel="next"'})

        routes = {url: endless}
        routes.update({f"https://quay.io/v2/acme/app/tags/list?n=1000&last=t{i}": endless for i in range(1, 5)})
        with mock.patch.object(pin_updates, "MAX_REGISTRY_PAGES", 3):
            with self.assertRaisesRegex(SourceError, "more than"):
                list_registry_tags(FakeHttp(routes), "quay.io", "acme/app")

        no_marker = FakeHttp({url: _resp({"tags": ["a"]}, headers={"Link": '</v2/acme/app/tags/list?page=2>; rel="next"'})})
        with self.assertRaisesRegex(SourceError, "last"):
            list_registry_tags(no_marker, "quay.io", "acme/app")


class ReleaseClientTests(unittest.TestCase):
    GH_URL = "https://api.github.com/repos/acme/zeta/releases?per_page=30"

    def test_github_releases_skip_prereleases_and_drafts(self) -> None:
        payload = [
            {"tag_name": "v1.1.0-rc.1", "prerelease": True, "draft": False},
            {"tag_name": "v2.0.0", "prerelease": False, "draft": True},
            {"tag_name": "v1.0.1", "prerelease": False, "draft": False},
            {"tag_name": "bad tag", "prerelease": False, "draft": False},
            {"tag_name": None},
            "junk",
        ]
        fake = FakeHttp({self.GH_URL: _resp(payload)})
        self.assertEqual(list_release_tags(fake, "github.com", "acme", "zeta", github_token="ghs_abc"), ["v1.0.1"])
        url, headers, auth = fake.calls[0]
        self.assertEqual(auth, "Bearer ghs_abc")
        self.assertEqual(headers["Accept"], "application/vnd.github+json")

    def test_github_without_token_is_anonymous(self) -> None:
        fake = FakeHttp({self.GH_URL: _resp([])})
        self.assertEqual(list_release_tags(fake, "github.com", "acme", "zeta"), [])
        self.assertIsNone(fake.calls[0][2])

    def test_github_rate_limit_message(self) -> None:
        fake = FakeHttp({self.GH_URL: _resp({"message": "API rate limit exceeded for 203.0.113.9"}, 403,
                                            {"X-RateLimit-Remaining": "0"})})
        with self.assertRaises(SourceError) as ctx:
            list_release_tags(fake, "github.com", "acme", "zeta")
        self.assertIn("rate limit reached; set GITHUB_TOKEN", str(ctx.exception))
        self.assertNotIn("203.0.113.9", str(ctx.exception), "server text is not echoed")

    def test_forgejo_host_never_gets_the_github_token(self) -> None:
        url = "https://code.forgejo.org/api/v1/repos/forgejo/runner/releases?limit=30"
        fake = FakeHttp({url: _resp([{"tag_name": "v13.3.0", "prerelease": False, "draft": False}])})
        self.assertEqual(list_release_tags(fake, "code.forgejo.org", "forgejo", "runner", github_token="ghs_abc"),
                         ["v13.3.0"])
        self.assertIsNone(fake.calls[0][2])

    def test_unknown_host_and_bad_payload(self) -> None:
        with self.assertRaisesRegex(SourceError, "no releases API known"):
            list_release_tags(FakeHttp({}), "git.example.com", "acme", "zeta")
        with self.assertRaisesRegex(SourceError, "unexpected releases response"):
            list_release_tags(FakeHttp({self.GH_URL: _resp({"message": "Moved"})}), "github.com", "acme", "zeta")


class _FakeHttpResponse(io.BytesIO):
    def __init__(self, body: bytes, status: int = 200, headers: Optional[Mapping[str, str]] = None) -> None:
        super().__init__(body)
        self.status = status
        self.headers = _message(headers)


def _message(headers: Optional[Mapping[str, str]]) -> email.message.Message:
    msg = email.message.Message()
    for key, value in (headers or {}).items():
        msg[key] = value
    return msg


class _FakeOpener:
    def __init__(self, handler: Callable[[Any], Any]) -> None:
        self.handler = handler
        self.requests: list[Any] = []

    def open(self, req: Any, timeout: Optional[float] = None) -> Any:
        self.requests.append(req)
        result = self.handler(req)
        if isinstance(result, BaseException):
            raise result
        return result


def _http_error(url: str, code: int, headers: Optional[Mapping[str, str]] = None, body: bytes = b"") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, code, "status", _message(headers), io.BytesIO(body))


class HttpClientTests(unittest.TestCase):
    def test_ok_response_and_user_agent(self) -> None:
        opener = _FakeOpener(lambda req: _FakeHttpResponse(b'{"ok": true}', headers={"X-Thing": "1"}))
        resp = HttpClient(opener=opener).get("https://ghcr.io/v2/", {"Accept": "application/json"})  # type: ignore[arg-type]
        self.assertEqual((resp.status, resp.header("x-thing"), resp.body), (200, "1", b'{"ok": true}'))
        self.assertEqual(opener.requests[0].get_header("User-agent"), pin_updates.USER_AGENT)

    def test_http_error_becomes_a_response(self) -> None:
        opener = _FakeOpener(lambda req: _http_error(req.full_url, 401, {"WWW-Authenticate": 'Bearer realm="x"'}, b"no"))
        resp = HttpClient(opener=opener).get("https://ghcr.io/v2/x/tags/list")  # type: ignore[arg-type]
        self.assertEqual((resp.status, resp.header("www-authenticate"), resp.body), (401, 'Bearer realm="x"', b"no"))

    def test_auth_kept_on_same_host_redirect_and_dropped_across_hosts(self) -> None:
        hops = {
            "https://api.github.com/repos/a/b/releases": _http_error(
                "", 301, {"Location": "/repositories/1/releases"}),
            "https://api.github.com/repositories/1/releases": _http_error(
                "", 302, {"Location": "https://objects.example.com/blob"}),
            "https://objects.example.com/blob": _FakeHttpResponse(b"[]"),
        }
        opener = _FakeOpener(lambda req: hops[req.full_url])
        resp = HttpClient(opener=opener).get("https://api.github.com/repos/a/b/releases", auth="Bearer s3cret")  # type: ignore[arg-type]
        self.assertEqual(resp.body, b"[]")
        auths = [req.get_header("Authorization") for req in opener.requests]
        self.assertEqual(auths, ["Bearer s3cret", "Bearer s3cret", None])
        self.assertFalse(any(req.headers.get("Authorization") for req in opener.requests),
                         "auth is sent as an unredirected header only")

    def test_refuses_plain_http_and_redirect_loops(self) -> None:
        opener = _FakeOpener(lambda req: _http_error(req.full_url, 302, {"Location": "http://ghcr.io/x"}))
        with self.assertRaisesRegex(SourceError, "non-HTTPS"):
            HttpClient(opener=opener).get("https://ghcr.io/x")  # type: ignore[arg-type]
        with self.assertRaisesRegex(SourceError, "non-HTTPS"):
            HttpClient(opener=_FakeOpener(lambda req: self.fail("no request"))).get("http://ghcr.io/x")  # type: ignore[arg-type]
        looping = _FakeOpener(lambda req: _http_error(req.full_url, 307, {"Location": "https://ghcr.io/x"}))
        with self.assertRaisesRegex(SourceError, "too many redirects"):
            HttpClient(opener=looping).get("https://ghcr.io/x")  # type: ignore[arg-type]

    def test_size_cap_and_network_errors(self) -> None:
        big = _FakeOpener(lambda req: _FakeHttpResponse(b"x" * 11))
        with self.assertRaisesRegex(SourceError, "larger than"):
            HttpClient(opener=big, max_bytes=10).get("https://ghcr.io/x")  # type: ignore[arg-type]
        down = _FakeOpener(lambda req: urllib.error.URLError("Name or service not known"))
        with self.assertRaisesRegex(SourceError, "network error for ghcr.io: Name or service not known"):
            HttpClient(opener=down).get("https://ghcr.io/x")  # type: ignore[arg-type]
        slow = _FakeOpener(lambda req: TimeoutError("timed out"))
        with self.assertRaisesRegex(SourceError, "timed out"):
            HttpClient(opener=slow).get("https://ghcr.io/x")  # type: ignore[arg-type]


class CheckPinUpdatesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        apps = self.root / "apps"
        scripts = self.root / "scripts" / "apps"
        _write(apps / "alpha.json", _profile("alpha", image="example/alpha:1.2.3"))
        _write(apps / "alpha-twin.json", _profile("alpha-twin", image="docker.io/example/alpha:1.2.4"))
        _write(apps / "beta.json", _profile("beta", image="ghcr.io/acme/beta:v2.0.0@sha256:" + "b" * 64))
        _write(apps / "gamma.json", _profile("gamma", image="quay.io/acme/gamma:3.1.0"))
        _write(apps / "delta.json", _profile("delta", image="redis:7-alpine"))
        _write(apps / "epsilon.json", _profile("epsilon", image="example/epsilon:latest"))
        _write(apps / "kappa.json", _profile("kappa", image="quay.io/acme/kappa:1.0"))
        _write(apps / "stack.json", json.dumps({"name": "stack", "type": "stack", "services": []}))
        _write(apps / "broken.json", "{not json")
        _write(apps / "zeta.json", _profile("zeta", install_script="scripts/apps/install_zeta.sh"))
        _write(scripts / "install_zeta.sh", (
            "#!/bin/sh\n"
            'ZETA_VERSION="${ZETA_VERSION:-v1.0.0}"\n'
            'VER_NUM="${ZETA_VERSION#v}"\n'
            'BASE_URL="https://github.com/acme/zeta/releases/download/v${VER_NUM}"\n'
        ))
        _write(scripts / "install_eta.sh", 'ETA_VERSION="${ETA_VERSION:-latest}"\n')
        _write(scripts / "install_theta.sh", (
            'THETA_VERSION="${THETA_VERSION:-2.0.0}"\n'
            'curl -o t.tgz "https://codeberg.org/acme/theta/archive/${THETA_VERSION}.tar.gz"\n'
        ))
        _write(scripts / "install_iota.sh", 'IOTA_VERSION="${IOTA_VERSION:-1.0.0}"\ncurl -o x "${MIRROR}/x"\n')

        self.routes: dict[str, Route] = {}
        self.routes.update(_docker_hub_routes("example/alpha", ["1.2.3", "1.2.4", "1.3.0-rc1", "1.3.0-alpine", "1.3", "latest"]))
        self.routes.update(_docker_hub_routes("library/redis", ["7-alpine", "8-alpine", "8-alpine3.20", "8.0-alpine", "9-rc-alpine"]))
        self.routes["https://ghcr.io/v2/acme/beta/tags/list?n=1000"] = _resp({"tags": ["v1.9.9", "v2.0.0"]})
        self.routes["https://quay.io/v2/acme/gamma/tags/list?n=1000"] = _resp(None, 503)
        self.routes["https://quay.io/v2/acme/kappa/tags/list?n=1000"] = _resp({"tags": ["1.0.0", "1.1.0"]})
        self.routes["https://api.github.com/repos/acme/zeta/releases?per_page=30"] = _resp([
            {"tag_name": "v1.1.0-rc.1", "prerelease": True, "draft": False},
            {"tag_name": "v1.0.1", "prerelease": False, "draft": False},
            {"tag_name": "v1.0.0", "prerelease": False, "draft": False},
        ])
        self.routes["https://codeberg.org/api/v1/repos/acme/theta/releases?limit=30"] = _resp([])

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run(self, **kwargs: Any) -> tuple[dict[str, Any], FakeHttp]:
        fake = FakeHttp(self.routes)
        report = check_pin_updates(self.root / "apps", self.root / "scripts" / "apps", http=fake, **kwargs)
        return report, fake

    def test_report_statuses_and_summary(self) -> None:
        report, fake = self._run(github_token="ghs_secret")
        rows = {(r["app"], r["kind"]): r for r in report["results"]}
        expected = {
            ("alpha", "image"): ("outdated", "1.2.3", "1.2.4"),
            ("alpha-twin", "image"): ("current", "1.2.4", "1.2.4"),
            ("beta", "image"): ("current", "v2.0.0", "v2.0.0"),
            ("gamma", "image"): ("error", "3.1.0", None),
            ("delta", "image"): ("outdated", "7-alpine", "8-alpine"),
            ("kappa", "image"): ("unknown", "1.0", None),
            ("epsilon", "image"): ("skipped", "latest", None),
            ("broken", "image"): ("error", "-", None),
            ("zeta", "installer"): ("outdated", "v1.0.0", "v1.0.1"),
            ("eta", "installer"): ("skipped", "latest", None),
            ("theta", "installer"): ("unknown", "2.0.0", None),
            ("iota", "installer"): ("error", "1.0.0", None),
        }
        self.assertEqual({key: (r["status"], r["pinned"], r["newest"]) for key, r in rows.items()}, expected)
        self.assertEqual(report["summary"], {"total": 12, "outdated": 3, "error": 3, "unknown": 2, "current": 2, "skipped": 2})
        self.assertEqual(report["exit_code"], 0)

        self.assertEqual(rows[("gamma", "image")]["note"], "HTTP 503 from quay.io")
        self.assertIn("no release download URL", rows[("iota", "installer")]["note"])
        self.assertEqual(rows[("theta", "installer")]["note"], "no stable release among the newest 30")
        self.assertIn("pinned tag is not listed upstream", rows[("kappa", "image")]["note"])
        self.assertEqual(rows[("zeta", "installer")]["source"], "github.com/acme/zeta (install_zeta.sh)")
        self.assertEqual(rows[("zeta", "installer")]["file"], "scripts/apps/install_zeta.sh")
        self.assertEqual(rows[("alpha", "image")]["file"], "apps/alpha.json")
        self.assertIs(rows[("alpha", "image")]["pin_listed"], True)
        self.assertIsNone(rows[("zeta", "installer")]["pin_listed"])
        self.assertEqual([r["status"] for r in report["results"]],
                         sorted((r["status"] for r in report["results"]), key=pin_updates.STATUSES.index))
        json.dumps(report)

        # One fetch per upstream source, and the GitHub token only ever goes to api.github.com.
        self.assertEqual(fake.urls().count(_hub_token_url("example/alpha")), 1)
        for url, _headers, auth in fake.calls:
            if auth and "ghs_secret" in auth:
                self.assertTrue(url.startswith("https://api.github.com/"), url)
        self.assertIn(("https://api.github.com/repos/acme/zeta/releases?per_page=30", "Bearer ghs_secret"),
                      [(url, auth) for url, _h, auth in fake.calls])

    def test_strict_mode_and_crashing_source(self) -> None:
        def boom(url: str, headers: Mapping[str, str], auth: Optional[str]) -> HttpResponse:
            raise RuntimeError("kaput")

        self.routes["https://ghcr.io/v2/acme/beta/tags/list?n=1000"] = boom
        report, _ = self._run(strict=True, max_workers=1)
        rows = {(r["app"], r["kind"]): r for r in report["results"]}
        self.assertEqual(rows[("beta", "image")]["status"], "error")
        self.assertEqual(rows[("beta", "image")]["note"], "unexpected RuntimeError: kaput")
        self.assertEqual(rows[("alpha", "image")]["status"], "outdated", "other sources still checked")
        self.assertEqual(report["exit_code"], 1)

    def test_strict_mode_passes_when_everything_is_current(self) -> None:
        for name in ("alpha.json", "gamma.json", "delta.json", "kappa.json", "broken.json"):
            (self.root / "apps" / name).unlink()
        for name in ("install_zeta.sh", "install_theta.sh", "install_iota.sh"):
            (self.root / "scripts" / "apps" / name).unlink()
        report, _ = self._run(strict=True)
        self.assertEqual(report["summary"]["outdated"] + report["summary"]["error"], 0)
        self.assertEqual(report["exit_code"], 0)

    def test_renderers(self) -> None:
        report, _ = self._run()
        text = render_text(report)
        self.assertIn("12 pin(s): 3 outdated, 2 current, 2 unknown, 3 failed, 2 skipped", text)
        self.assertRegex(text, r"APP\s+PINNED\s+NEWEST\s+STATUS\s+SOURCE")
        self.assertRegex(text, r"alpha\s+1\.2\.3\s+1\.2\.4\s+outdated\s+docker\.io/example/alpha")
        table_statuses = re.findall(r"^\S+\s+\S+\s+\S+\s+(outdated|error|unknown|current)\s", text, re.MULTILINE)
        self.assertEqual(table_statuses, ["outdated"] * 3 + ["error"] * 3 + ["unknown"] * 2 + ["current"] * 2)
        self.assertIn("gamma (quay.io/acme/gamma): HTTP 503 from quay.io", text)
        self.assertIn("Skipped, nothing to compare: epsilon (floating tag :latest)", text)

        markdown = render_markdown(report)
        self.assertIn("| App | Pinned | Newest | Status | Source |", markdown)
        self.assertIn("| `alpha` | `1.2.3` | `1.2.4` | **outdated** | docker.io/example/alpha |", markdown)
        self.assertIn("github.com/acme/zeta (install\\_zeta.sh)", markdown)
        self.assertIn("<details><summary>2 pin(s) skipped", markdown)

    def test_markdown_escapes_untrusted_text(self) -> None:
        report = {
            "summary": {"total": 1, "outdated": 0, "current": 0, "unknown": 0, "error": 1, "skipped": 0},
            "results": [{
                "app": "a|b`c", "kind": "image", "file": "apps/x.json", "reference": "x", "pinned": "1.0",
                "newest": None, "status": "error", "source": "ghcr.io/x", "pin_listed": None,
                "note": "bad | <img src=x>\n**bold** [link](http://x)",
            }],
        }
        markdown = render_markdown(report)
        self.assertIn("| `a/b'c` |", markdown)
        self.assertIn("bad \\| \\<img src=x\\> \\*\\*bold\\*\\* \\[link\\](http://x)", markdown)
        self.assertNotRegex(markdown, r"(?<!\\)<img")


class CheckUpdatesCliTests(unittest.TestCase):
    REPORT = {
        "apps_dir": "apps",
        "scripts_dir": "scripts/apps",
        "summary": {"total": 1, "outdated": 1, "current": 0, "unknown": 0, "error": 0, "skipped": 0},
        "results": [{
            "app": "navidrome", "kind": "image", "file": "apps/navidrome.json", "reference": "deluan/navidrome:0.53.3",
            "pinned": "0.53.3", "newest": "0.65.0", "status": "outdated", "source": "docker.io/deluan/navidrome",
            "pin_listed": True, "note": "",
        }],
        "exit_code": 0,
    }

    def _cli(self, argv: list[str], *, env: Optional[dict[str, str]] = None, report: Optional[dict[str, Any]] = None):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "cluster.json"
            out = io.StringIO()
            err = io.StringIO()
            environ = {k: v for k, v in os.environ.items() if k != "GITHUB_TOKEN"}
            environ.update(env or {})
            with mock.patch.dict(os.environ, environ, clear=True), \
                    mock.patch.object(pin_updates, "check_pin_updates", return_value=report or self.REPORT) as fake, \
                    mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                rc = cli_main(["--config", str(cfg), "apps", "check-updates", *argv])
            self.assertFalse(cfg.exists(), "check-updates needs no cluster config")
        return rc, out.getvalue(), err.getvalue(), fake

    def test_json_output_and_token_from_environment(self) -> None:
        rc, out, _err, fake = self._cli(["--json"], env={"GITHUB_TOKEN": "  ghs_from_env \n"})
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), self.REPORT)
        kwargs = fake.call_args.kwargs
        self.assertEqual((kwargs["github_token"], kwargs["timeout"], kwargs["strict"]), ("ghs_from_env", 20.0, False))

    def test_text_and_markdown_output(self) -> None:
        rc, out, _err, fake = self._cli(["--timeout", "5"])
        self.assertEqual(rc, 0)
        self.assertRegex(out, r"navidrome\s+0\.53\.3\s+0\.65\.0\s+outdated")
        self.assertIsNone(fake.call_args.kwargs["github_token"])
        self.assertEqual(fake.call_args.kwargs["timeout"], 5.0)
        rc, out, _err, _fake = self._cli(["--markdown"])
        self.assertTrue(out.startswith("## Upstream Version Check (report only)"))

    def test_strict_exit_code_and_bad_timeout(self) -> None:
        rc, _out, _err, fake = self._cli(["--strict"], report={**self.REPORT, "exit_code": 1})
        self.assertEqual(rc, 1)
        self.assertTrue(fake.call_args.kwargs["strict"])
        rc, _out, err, fake = self._cli(["--timeout", "0"])
        self.assertEqual(rc, 2)
        self.assertIn("--timeout", err)
        fake.assert_not_called()


class WeeklyDriftWorkflowTests(unittest.TestCase):
    def test_update_check_step_is_report_only(self) -> None:
        text = (REPO_ROOT / ".github" / "workflows" / "weekly-drift.yml").read_text(encoding="utf-8")
        start = text.index("- name: Upstream version check of pinned apps (report only)")
        step = text[start:]
        nxt = step.find("\n      - name:", 1)
        step = step if nxt == -1 else step[:nxt]
        self.assertIn("apps check-updates --markdown", step)
        self.assertIn("continue-on-error: true", step)
        self.assertIn('>> "$GITHUB_STEP_SUMMARY"', step)
        self.assertIn("if: ${{ !cancelled() }}", step)
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", step)
        self.assertNotIn("--strict", step)
        self.assertIn("permissions:\n  contents: read", text)


if __name__ == "__main__":
    unittest.main()
