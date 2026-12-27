"""Report-only check of pinned app versions against upstream (``pc apps check-updates``).

Two kinds of pins are read:

* the Tier 3 Docker image of every ``apps/*.json`` profile
  (``adapters.tier3_docker.image``).  Its registry's tags are listed through the
  Docker Registry v2 API with the anonymous bearer token the registry hands out
  (Docker Hub, ghcr.io, lscr.io, quay.io, Forgejo registries, ...);
* the default release version of every native ``scripts/apps/install_*.sh``
  installer (``FOO_VERSION="${FOO_VERSION:-v1.2.3}"``).  It is compared with the
  releases of the project the installer downloads from: GitHub, or the
  Forgejo/Gitea releases API for hosts such as code.forgejo.org.

Only stable versions count.  Pre-releases (rc, beta, alpha, dev, nightly, ...)
are ignored, and so are tags whose variant suffix differs from the pin's
(``-alpine``, ``-rootless``, ``-ls123``, ...).  Registry tags must also have as
many version parts as the pin, because registries mix exact tags with floating
ones (``2``, ``2.8``, ``2.8.4``).  Tags that only count builds (``server-b13728``,
``latest-ls92``) are compared by that number.

The check never edits a pin; bumps go together with a real-container re-test.
A source that fails is reported and the run goes on.  Standard library only
(Python 3.9+).
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import re
import textwrap
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Protocol, Union

DEFAULT_TIMEOUT = 20.0
DEFAULT_WORKERS = 8
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_ERROR_BODY_BYTES = 64 * 1024
MAX_REDIRECTS = 5
REGISTRY_PAGE_SIZE = 1000  # ghcr.io caps a page at 1000 tags
MAX_REGISTRY_PAGES = 50
RELEASES_PER_PAGE = 30  # newest first; GitHub release objects are large
USER_AGENT = "phonecluster-check-updates"

STATUSES = ("outdated", "error", "unknown", "current", "skipped")

_DOCKER_HUB = "docker.io"
_DOCKER_HUB_ALIASES = frozenset({"docker.io", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com"})
_REGISTRY_API_HOSTS = {_DOCKER_HUB: "registry-1.docker.io"}
_GITHUB = "github.com"
_FORGEJO_HOSTS = frozenset({"codeberg.org", "code.forgejo.org", "gitea.com"})

# Docker tag grammar; release tags must fit it too, which keeps output free of markup and control bytes.
_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_REGISTRY_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?")
_REPOSITORY_RE = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*")
_OWNER_REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}")
_DIGEST_RE = re.compile(r"sha256:[0-9a-fA-F]{64}")
_TOKEN_RE = re.compile(r"[A-Za-z0-9._~+/=-]{1,16384}")

_VERSION_RE = re.compile(r"(?P<prefix>[vV]?)(?P<nums>[0-9]+(?:\.[0-9]+){0,4})(?P<rest>.*)")
# Tags with a name before the version: tshock-1.4.5.8-6.2.1. Or with only a build number: server-b13728, latest-ls92,
# alpine-xfce-16a5146e-ls9 (the hexadecimal part names the source code and has no order).
_NAMED_VERSION_RE = re.compile(r"(?P<name>[a-z]+(?:-[a-z]+)*-)(?P<version>[0-9]+(?:\.[0-9]+)+.*)")
_BUILD_RE = re.compile(r"(?P<name>[a-z]+(?:-[a-z]+)*-)(?:[0-9a-f]{7,12}-)?(?P<kind>b|ls)(?P<build>[0-9]{1,9})")
_PRERELEASE_WORDS = frozenset({
    "alpha", "beta", "rc", "dev", "nightly",
    "a", "b", "pre", "preview", "snapshot", "canary", "edge", "next", "unstable", "test", "testing",
    "develop", "experimental",
})
_MAX_PARTS = 5

_VERSION_DEFAULT_RE = re.compile(
    r"""^\s*(?:export\s+|readonly\s+)?(?P<var>[A-Z][A-Z0-9_]*_VERSION)=(?P<q>["']?)"""
    r"""\$\{(?P=var):?-(?P<default>[^}"'\s]*)\}(?P=q)\s*(?:\#.*)?$"""
)
_ASSIGN_RE = re.compile(r"^\s*(?:export\s+|readonly\s+|local\s+)?(?P<var>[A-Za-z_][A-Za-z0-9_]*)=(?P<value>.*)$")
_VAR_REF_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
_RELEASE_URL_RE = re.compile(
    r"https://(?P<host>[A-Za-z0-9.-]+)/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)"
    r"/(?:releases/download|releases/tag|archive/refs/tags|archive)/"
)
_LINK_NEXT_RE = re.compile(r"<([^>]*)>\s*;[^,]*\brel=\"?next\"?", re.IGNORECASE)
_CHALLENGE_PARAM_RE = re.compile(r"([A-Za-z_]+)\s*=\s*\"([^\"]*)\"")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


class SourceError(Exception):
    """An upstream source could not be read; reported per pin, never fatal for the run."""


# --------------------------------------------------------------------------- HTTP


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: Mapping[str, str]  # lower-case names
    body: bytes = b""

    def header(self, name: str) -> str:
        return str(self.headers.get(name.lower(), "") or "")


class HttpGetter(Protocol):
    def get(self, url: str, headers: Optional[Mapping[str, str]] = None, *, auth: Optional[str] = None) -> HttpResponse:
        ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Hand 3xx responses back to HttpClient, which follows them itself."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _https_origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    netloc = parts.netloc.lower()
    if parts.scheme != "https" or not netloc or "@" in netloc:
        raise SourceError(f"refusing to fetch non-HTTPS URL {_clean(url, 80)}")
    return netloc


def _lower_headers(msg: Any) -> dict[str, str]:
    if msg is None:
        return {}
    return {str(k).lower(): str(v) for k, v in msg.items()}


class HttpClient:
    """GET-only HTTPS client with a size cap and manual redirects.

    ``auth`` (an ``Authorization`` value) is sent only to the host of the first
    URL: it is attached as an unredirected header and dropped when a redirect
    leads to another host.  Redirects to plain HTTP are refused.
    """

    def __init__(
        self,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_bytes: int = MAX_RESPONSE_BYTES,
        opener: Optional[urllib.request.OpenerDirector] = None,
    ) -> None:
        self.timeout = float(timeout)
        self.max_bytes = int(max_bytes)
        self._opener = opener if opener is not None else urllib.request.build_opener(_NoRedirect())

    def get(self, url: str, headers: Optional[Mapping[str, str]] = None, *, auth: Optional[str] = None) -> HttpResponse:
        origin = _https_origin(url)
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            host = _https_origin(current)
            req = urllib.request.Request(current, headers={"User-Agent": USER_AGENT, **dict(headers or {})})
            if auth and host == origin:
                req.add_unredirected_header("Authorization", auth)
            resp = self._open(req)
            location = resp.header("location")
            if resp.status in (301, 302, 303, 307, 308) and location:
                current = urllib.parse.urljoin(current, location)
                continue
            return resp
        raise SourceError(f"too many redirects from {origin}")

    def _open(self, req: urllib.request.Request) -> HttpResponse:
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return HttpResponse(int(resp.status), _lower_headers(resp.headers), self._read(resp, self.max_bytes))
        except urllib.error.HTTPError as exc:
            try:
                body = self._read(exc, MAX_ERROR_BODY_BYTES, truncate=True) if exc.fp is not None else b""
                return HttpResponse(int(exc.code), _lower_headers(exc.headers), body)
            finally:
                exc.close()
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
            reason = getattr(exc, "reason", None) or exc
            host = urllib.parse.urlsplit(req.full_url).netloc
            raise SourceError(f"network error for {host}: {_clean(str(reason), 120)}") from None

    @staticmethod
    def _read(fp: Any, limit: int, *, truncate: bool = False) -> bytes:
        try:
            data = fp.read(limit + 1)
        except (http.client.HTTPException, OSError, ValueError) as exc:
            if truncate:
                return b""
            raise SourceError(f"reading response failed: {_clean(str(exc), 120)}") from None
        if len(data) > limit:
            if truncate:
                return data[:limit]
            size = f"{limit // (1024 * 1024)} MiB" if limit >= 1024 * 1024 else f"{limit} bytes"
            raise SourceError(f"response larger than {size}")
        return data


def _json_body(resp: HttpResponse, host: str) -> Any:
    try:
        return json.loads(resp.body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SourceError(f"invalid JSON from {host}") from None


def _status_error(resp: HttpResponse, host: str) -> str:
    code = resp.status
    if code in (403, 429) and resp.header("x-ratelimit-remaining") == "0":
        hint = "rate limit reached; set GITHUB_TOKEN" if host == "api.github.com" else "rate limit reached"
        return f"HTTP {code} from {host} ({hint})"
    hints = {401: "anonymous access refused", 403: "access refused", 404: "not found", 429: "rate limited"}
    hint = hints.get(code)
    return f"HTTP {code} from {host}" + (f" ({hint})" if hint else "")


# --------------------------------------------------------------------------- versions


@dataclass(frozen=True)
class Version:
    tag: str
    prefix: str
    nums: tuple[int, ...]
    revision: int  # a bare trailing letter such as the "c" in v2024.6.2c; 0 without one
    family: str  # the variant suffix with digits replaced by "#"; "" for a plain release
    suffix_nums: tuple[int, ...]
    prerelease: bool

    @property
    def precision(self) -> int:
        return len(self.nums)

    @property
    def key(self) -> tuple[Any, ...]:
        padded = self.nums + (0,) * (_MAX_PARTS - len(self.nums))
        return (padded, -1 if self.prerelease else self.revision, () if self.prerelease else self.suffix_nums)

    @property
    def identity(self) -> tuple[Any, ...]:
        """Equal for the same version written with or without a ``v`` prefix."""
        return (self.nums, self.revision, self.family, self.suffix_nums, self.prerelease)


def parse_version(tag: str) -> Optional[Version]:
    """Parse a version-like tag (``1.2.3``, ``v0.107.55``, ``3.12-slim``); None for ``latest``, ``main`` ..."""
    if not isinstance(tag, str) or not _TAG_RE.fullmatch(tag):
        return None
    m = _VERSION_RE.fullmatch(tag)
    if m is None:
        build = _BUILD_RE.fullmatch(tag)
        if build is not None:
            return Version(tag, "", (0,), 0, f"{build['name']}{build['kind']}#", (int(build["build"]),), False)
        named = _NAMED_VERSION_RE.fullmatch(tag)
        inner = parse_version(named["version"]) if named is not None else None
        return replace(inner, tag=tag, family=named["name"] + inner.family) if named is not None and inner is not None else None
    nums = tuple(int(part) for part in m.group("nums").split("."))
    rest = m.group("rest")
    if re.fullmatch(r"[a-z]", rest):
        return Version(tag, m.group("prefix"), nums, ord(rest) - ord("a") + 1, "", (), False)
    lowered = rest.lower()
    prerelease = any(word in _PRERELEASE_WORDS for word in re.findall(r"[a-z]+", lowered))
    family = re.sub(r"[0-9]+", "#", lowered)
    suffix_nums = tuple(int(n) for n in re.findall(r"[0-9]+", rest))
    return Version(tag, m.group("prefix"), nums, 0, family, suffix_nums, prerelease)


def newest_version(
    pin: Version, tags: Iterable[str], *, same_precision: bool
) -> tuple[Optional[Version], bool]:
    """Return the newest stable tag comparable with ``pin`` and whether the pin itself is listed.

    Comparable means: not a pre-release, the same variant family as the pin and,
    with ``same_precision``, the same number of version parts.  A pre-release pin
    is compared with plain releases.
    """
    family = "" if pin.prerelease else pin.family
    best: Optional[Version] = None
    best_rank: tuple[Any, ...] = ()
    listed = False
    for tag in tags:
        cand = parse_version(tag)
        if cand is None:
            continue
        if cand.identity == pin.identity:
            listed = True
        if cand.prerelease or cand.family != family:
            continue
        if same_precision and cand.precision != pin.precision:
            continue
        # Ties (1.2.3 vs v1.2.3, 2.1 vs 2.1.0) go to the pin's prefix style, then the more specific tag.
        rank = (cand.key, cand.prefix.lower() == pin.prefix.lower(), cand.precision)
        if best is None or rank > best_rank:
            best, best_rank = cand, rank
    return best, listed


def newest_in_line(pin: Version, tags: Iterable[str], *, same_precision: bool) -> Optional[Version]:
    """The newest stable tag in the pin's own release line: the same major version, or below 1.0 the
    same minor one, so moving to it is never a major upgrade (``pc apps update-pins`` uses it when a
    new major is out)."""
    line = pin.nums[:2] if pin.nums[:1] == (0,) else pin.nums[:1]

    def in_line(tag: str) -> bool:
        cand = parse_version(tag)
        return cand is not None and cand.nums[: len(line)] == line

    best, _ = newest_version(pin, (t for t in tags if in_line(t)), same_precision=same_precision)
    return best


# --------------------------------------------------------------------------- pins


@dataclass(frozen=True)
class ImageRef:
    registry: str
    repository: str
    tag: str
    digest: str


def parse_image_reference(image: str) -> ImageRef:
    """Split ``[registry/]repo[:tag][@sha256:...]``; Docker Hub names get ``docker.io`` and ``library/``."""
    ref = str(image or "").strip()
    digest = ""
    if "@" in ref:
        ref, digest = ref.split("@", 1)
        if not _DIGEST_RE.fullmatch(digest):
            raise ValueError(f"invalid digest in image reference {_clean(image, 80)!r}")
    name, tag = ref, ""
    colon = ref.find(":", ref.rfind("/") + 1)
    if colon != -1:
        name, tag = ref[:colon], ref[colon + 1 :]
        if not _TAG_RE.fullmatch(tag):
            raise ValueError(f"invalid tag in image reference {_clean(image, 80)!r}")
    first, sep, remainder = name.partition("/")
    if sep and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first.lower(), remainder
    else:
        registry, repository = _DOCKER_HUB, name
    if registry in _DOCKER_HUB_ALIASES:
        registry = _DOCKER_HUB
        if "/" not in repository:
            repository = f"library/{repository}"
    if not _REGISTRY_HOST_RE.fullmatch(registry) or not _REPOSITORY_RE.fullmatch(repository):
        raise ValueError(f"invalid image reference {_clean(image, 80)!r}")
    return ImageRef(registry, repository, tag, digest)


@dataclass(frozen=True)
class Pin:
    app: str
    kind: str  # "image" or "installer"
    file: str  # where the pin lives, relative to the project root
    reference: str  # the image reference, or VAR=default for an installer
    pinned: str
    source_kind: str = ""  # "registry" or "releases"
    source_host: str = ""
    source_repo: str = ""
    skip_reason: str = ""  # nothing to compare (latest, channel tag, digest only ...)
    error: str = ""  # the pin itself could not be read

    @property
    def source(self) -> str:
        if not self.source_host:
            return Path(self.file).name if self.kind == "installer" else "-"
        label = f"{self.source_host}/{self.source_repo}"
        return f"{label} ({Path(self.file).name})" if self.kind == "installer" else label

    @property
    def source_key(self) -> tuple[str, str, str]:
        return (self.source_kind, self.source_host, self.source_repo)


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _image_pin(app: str, rel: str, image: str) -> Pin:
    try:
        ref = parse_image_reference(image)
    except ValueError as exc:
        return Pin(app, "image", rel, image, image, error=str(exc))
    pinned = ref.tag or (f"@{ref.digest[:19]}..." if ref.digest else "(none)")
    skip = ""
    if not ref.tag:
        skip = "digest-only pin, no tag to compare" if ref.digest else "no tag (implicit :latest)"
    elif parse_version(ref.tag) is None:
        skip = f"floating tag :{ref.tag}"
    return Pin(app, "image", rel, image, pinned, "registry", ref.registry, ref.repository, skip_reason=skip)


def discover_image_pins(apps_dir: Path, root: Path) -> list[Pin]:
    pins: list[Pin] = []
    if not apps_dir.is_dir() or apps_dir.is_symlink():
        return pins
    for path in sorted(apps_dir.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = _display_path(path, root)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            pins.append(Pin(path.stem, "image", rel, "", "-", error=f"cannot read profile: {_clean(str(exc), 120)}"))
            continue
        adapters = data.get("adapters") if isinstance(data, dict) else None
        tier3 = adapters.get("tier3_docker") if isinstance(adapters, dict) else None
        image = tier3.get("image") if isinstance(tier3, dict) else None
        if not isinstance(image, str) or not image.strip():
            continue
        pins.append(_image_pin(_clean(str(data.get("name") or path.stem), 64), rel, image.strip()))
    return pins


def _installer_apps(apps_dir: Path) -> dict[str, str]:
    """Map installer file names to the profile that runs them (Tier 2 adapter first)."""
    owners: dict[str, tuple[int, str]] = {}
    if not apps_dir.is_dir():
        return {}
    for path in sorted(apps_dir.glob("*.json")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        adapters = data.get("adapters") if isinstance(data, dict) else None
        if not isinstance(adapters, dict):
            continue
        for adapter_name, adapter in adapters.items():
            script = adapter.get("install_script") if isinstance(adapter, dict) else None
            if not isinstance(script, str) or not script.strip():
                continue
            rank = 0 if adapter_name == "tier2_debian" else 1
            name = Path(script.strip()).name
            app = _clean(str(data.get("name") or path.stem), 64)
            if name not in owners or rank < owners[name][0]:
                owners[name] = (rank, app)
    return {name: app for name, (_, app) in owners.items()}


def scan_installer(text: str) -> list[tuple[str, str, Optional[tuple[str, str, str]]]]:
    """Find ``*_VERSION`` defaults in a shell installer and the release URL each one feeds.

    Returns ``(variable, default, (host, owner, repo) or None)`` in file order.  A
    variable feeds a URL when the URL's line references it directly or through
    variables assigned from it (``VER_NUM="${FOO_VERSION#v}"``).
    """
    defaults: dict[str, str] = {}
    sources: dict[str, tuple[str, str, str]] = {}
    derived: dict[str, set[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m_default = _VERSION_DEFAULT_RE.match(raw)
        if m_default:
            defaults.setdefault(m_default.group("var"), m_default.group("default"))
            continue
        feeds: set[str] = set()
        for ref in _VAR_REF_RE.findall(line):
            if ref in defaults:
                feeds.add(ref)
            else:
                feeds |= derived.get(ref, set())
        m_assign = _ASSIGN_RE.match(raw)
        if m_assign and m_assign.group("var") not in defaults:
            derived[m_assign.group("var")] = set(feeds)
        m_url = _RELEASE_URL_RE.search(line)
        if m_url and feeds:
            repo = m_url.group("repo")
            if repo.endswith(".git"):
                repo = repo[: -len(".git")]
            for var in feeds:
                sources.setdefault(var, (m_url.group("host").lower(), m_url.group("owner"), repo))
    return [(var, default, sources.get(var)) for var, default in defaults.items()]


def discover_installer_pins(scripts_dir: Path, root: Path, apps_dir: Path) -> list[Pin]:
    pins: list[Pin] = []
    if not scripts_dir.is_dir() or scripts_dir.is_symlink():
        return pins
    owners = _installer_apps(apps_dir)
    for path in sorted(scripts_dir.glob("install_*.sh")):
        if path.is_symlink() or not path.is_file():
            continue
        rel = _display_path(path, root)
        app = owners.get(path.name) or path.stem[len("install_") :]
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            pins.append(Pin(app, "installer", rel, "", "-", error=f"cannot read installer: {_clean(str(exc), 120)}"))
            continue
        for var, default, source in scan_installer(text):
            reference = f"{var}={default}"
            pinned = default or "(empty)"
            if not default or default.lower() == "latest":
                pins.append(Pin(app, "installer", rel, reference, pinned,
                                skip_reason="no default version (resolved at install time)"))
                continue
            if parse_version(default) is None:
                pins.append(Pin(app, "installer", rel, reference, _clean(pinned, 40),
                                skip_reason=f"default {_clean(default, 40)!r} is not a version"))
                continue
            if source is None:
                pins.append(Pin(app, "installer", rel, reference, pinned,
                                error=f"no release download URL found for {var}"))
                continue
            host, owner, repo = source
            if not (_OWNER_REPO_RE.fullmatch(owner) and _OWNER_REPO_RE.fullmatch(repo)):
                pins.append(Pin(app, "installer", rel, reference, pinned,
                                error=f"invalid release repository for {var}"))
                continue
            pins.append(Pin(app, "installer", rel, reference, pinned, "releases", host, f"{owner}/{repo}"))
    return pins


# --------------------------------------------------------------------------- upstream sources


def _registry_token(http: HttpGetter, challenge: str, registry: str, repository: str) -> str:
    scheme, _, rest = (challenge or "").strip().partition(" ")
    if scheme.lower() != "bearer":
        raise SourceError(f"{registry} offers no anonymous token for {repository}")
    params = {key.lower(): value for key, value in _CHALLENGE_PARAM_RE.findall(rest)}
    realm = params.get("realm", "")
    if not realm.lower().startswith("https://"):
        raise SourceError(f"{registry} token endpoint is not HTTPS")
    query = {"service": params["service"]} if params.get("service") else {}
    query["scope"] = params.get("scope") or f"repository:{repository}:pull"
    url = realm + ("&" if "?" in realm else "?") + urllib.parse.urlencode(query)
    token_host = urllib.parse.urlsplit(realm).netloc
    resp = http.get(url)
    if resp.status != 200:
        raise SourceError(f"anonymous token: {_status_error(resp, token_host)}")
    payload = _json_body(resp, token_host)
    token = (payload.get("token") or payload.get("access_token")) if isinstance(payload, dict) else None
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise SourceError(f"{token_host} returned no usable anonymous token")
    return token


def _next_page_marker(link: str) -> Optional[str]:
    m = _LINK_NEXT_RE.search(link or "")
    if m is None:
        return None
    values = urllib.parse.parse_qs(urllib.parse.urlsplit(m.group(1)).query).get("last")
    if not values or not values[0]:
        raise SourceError("registry paginates without a 'last' marker")
    return values[0]


def list_registry_tags(http: HttpGetter, registry: str, repository: str) -> list[str]:
    """All tags of ``registry/repository`` via ``GET /v2/<repo>/tags/list`` (anonymous token, paginated)."""
    api_host = _REGISTRY_API_HOSTS.get(registry, registry)
    base = f"https://{api_host}/v2/{repository}/tags/list"
    auth: Optional[str] = None
    tags: list[str] = []
    last: Optional[str] = None
    seen: set[str] = set()
    for _ in range(MAX_REGISTRY_PAGES):
        query = {"n": str(REGISTRY_PAGE_SIZE)}
        if last is not None:
            query["last"] = last  # built here, never by following a URL the server sent
        url = f"{base}?{urllib.parse.urlencode(query)}"
        resp = http.get(url, auth=auth)
        if resp.status == 401 and auth is None:
            auth = "Bearer " + _registry_token(http, resp.header("www-authenticate"), registry, repository)
            resp = http.get(url, auth=auth)
        if resp.status != 200:
            raise SourceError(_status_error(resp, api_host))
        payload = _json_body(resp, api_host)
        page = payload.get("tags") if isinstance(payload, dict) else None
        if page is None:
            page = []
        if not isinstance(page, list):
            raise SourceError(f"unexpected tag list from {api_host}")
        tags.extend(tag for tag in page if isinstance(tag, str) and _TAG_RE.fullmatch(tag))
        marker = _next_page_marker(resp.header("link"))
        if marker is None or not page:
            return tags
        if marker in seen:
            raise SourceError(f"tag pagination from {api_host} does not advance")
        seen.add(marker)
        last = marker
    raise SourceError(f"{registry}/{repository} lists more than {MAX_REGISTRY_PAGES * REGISTRY_PAGE_SIZE} tags")


def list_release_tags(
    http: HttpGetter, host: str, owner: str, repo: str, *, github_token: Optional[str] = None
) -> list[str]:
    """Tags of the newest stable (non-draft, non-prerelease) releases of ``host/owner/repo``."""
    if host == _GITHUB:
        api_host = "api.github.com"
        url = f"https://{api_host}/repos/{owner}/{repo}/releases?per_page={RELEASES_PER_PAGE}"
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        auth = f"Bearer {github_token}" if github_token else None
    elif host in _FORGEJO_HOSTS:
        api_host = host
        url = f"https://{api_host}/api/v1/repos/{owner}/{repo}/releases?limit={RELEASES_PER_PAGE}"
        headers = {"Accept": "application/json"}
        auth = None
    else:
        raise SourceError(f"no releases API known for {host}")
    resp = http.get(url, headers, auth=auth)
    if resp.status != 200:
        raise SourceError(_status_error(resp, api_host))
    payload = _json_body(resp, api_host)
    if not isinstance(payload, list):
        raise SourceError(f"unexpected releases response from {api_host}")
    tags: list[str] = []
    for release in payload:
        if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
            continue
        tag = release.get("tag_name")
        if isinstance(tag, str) and _TAG_RE.fullmatch(tag):
            tags.append(tag)
    return tags


def _fetch(http: HttpGetter, key: tuple[str, str, str], github_token: Optional[str]) -> Union[list[str], SourceError]:
    kind, host, repo = key
    try:
        if kind == "registry":
            return list_registry_tags(http, host, repo)
        owner, name = repo.split("/", 1)
        return list_release_tags(http, host, owner, name, github_token=github_token)
    except SourceError as exc:
        return exc
    except Exception as exc:  # noqa: BLE001 - one broken source must not abort the whole report
        return SourceError(f"unexpected {type(exc).__name__}: {_clean(str(exc), 120)}")


# --------------------------------------------------------------------------- report


def _evaluate(pin: Pin, fetched: Union[list[str], SourceError, None]) -> dict[str, Any]:
    result: dict[str, Any] = {
        "app": pin.app,
        "kind": pin.kind,
        "file": pin.file,
        "reference": pin.reference,
        "pinned": pin.pinned,
        "newest": None,
        "newest_in_line": None,  # newest release with the pin's major version, when that is newer than the pin
        "status": "skipped",
        "source": pin.source,
        "pin_listed": None,
        "note": "",
    }
    if pin.error:
        result.update(status="error", note=_clean(pin.error, 200))
        return result
    if pin.skip_reason:
        result["note"] = pin.skip_reason
        return result
    if not isinstance(fetched, list):
        result.update(status="error", note=_clean(str(fetched or "source was not checked"), 200))
        return result
    version = parse_version(pin.pinned)
    if version is None:  # pragma: no cover - discovery only lets version-like pins through
        result["note"] = "pin is not a version"
        return result
    is_registry = pin.source_kind == "registry"
    newest, listed = newest_version(version, fetched, same_precision=is_registry)
    notes: list[str] = []
    if is_registry:
        result["pin_listed"] = listed
        if not listed:
            notes.append("pinned tag is not listed upstream")
    if newest is None:
        result["status"] = "unknown"
        if fetched:
            notes.insert(0, "no stable upstream version in the same format as the pin")
        else:
            notes.insert(0, "registry lists no tags" if is_registry
                         else f"no stable release among the newest {RELEASES_PER_PAGE}")
    else:
        result["newest"] = newest.tag
        if newest.key > version.key:
            result["status"] = "outdated"
            in_line = newest_in_line(version, fetched, same_precision=is_registry)
            if in_line is not None and in_line.key > version.key:
                result["newest_in_line"] = in_line.tag
        else:
            result["status"] = "current"
            if newest.key < version.key:
                notes.append("pin is newer than every stable upstream version")
    result["note"] = "; ".join(notes)
    return result


def _sort_key(result: Mapping[str, Any]) -> tuple[Any, ...]:
    return (STATUSES.index(result["status"]), result["app"], result["kind"], result["source"], result["reference"])


def check_pin_updates(
    apps_dir: Union[str, Path, None] = None,
    scripts_dir: Union[str, Path, None] = None,
    *,
    http: Optional[HttpGetter] = None,
    github_token: Optional[str] = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int = DEFAULT_WORKERS,
    strict: bool = False,
    kinds: Optional[Iterable[str]] = None,
    apps: Optional[Iterable[str]] = None,
    exclude: Iterable[str] = (),
    tag_cache: Optional[Any] = None,
) -> dict[str, Any]:
    """Compare every catalog image pin and installer default with upstream; report only.

    ``github_token`` is sent to api.github.com only.  The exit code is 0 unless
    ``strict`` is set and a pin is outdated or a source failed.  ``kinds`` ("image",
    "installer"), ``apps`` and ``exclude`` narrow the pins before anything is fetched.  ``tag_cache``
    (a dict-like object) answers sources it already holds and keeps every list fetched successfully.
    """
    if apps_dir is None:
        from .apps import default_apps_dir

        apps_path = default_apps_dir()
    else:
        apps_path = Path(apps_dir).expanduser()
    root = apps_path.parent
    scripts_path = Path(scripts_dir).expanduser() if scripts_dir is not None else root / "scripts" / "apps"
    want_kinds = set(kinds) if kinds is not None else {"image", "installer"}
    pins = (discover_image_pins(apps_path, root) if "image" in want_kinds else []) + (
        discover_installer_pins(scripts_path, root, apps_path) if "installer" in want_kinds else [])
    wanted = {a for a in (apps or []) if a} or None
    skipped = set(exclude or ())
    if wanted is not None or skipped:
        pins = [p for p in pins if (wanted is None or p.app in wanted) and p.app not in skipped]

    keys = sorted({pin.source_key for pin in pins if pin.source_kind and not pin.skip_reason and not pin.error})
    client = http if http is not None else HttpClient(timeout=timeout)
    fetched: dict[tuple[str, str, str], Union[list[str], SourceError]] = {}
    if tag_cache is not None:
        for key in keys:
            hit = tag_cache.get("|".join(key))
            if isinstance(hit, list):
                fetched[key] = [str(t) for t in hit]
            elif isinstance(hit, dict) and isinstance(hit.get("error"), str):
                fetched[key] = SourceError(hit["error"])  # a source that just failed is not asked again
        keys = [key for key in keys if key not in fetched]
    if keys:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(int(max_workers), len(keys)))) as pool:
            futures = {pool.submit(_fetch, client, key, github_token): key for key in keys}
            for future in concurrent.futures.as_completed(futures):
                fetched[futures[future]] = future.result()
                if tag_cache is not None:
                    got = fetched[futures[future]]
                    tag_cache["|".join(futures[future])] = got if isinstance(got, list) else {"error": str(got)[:300]}

    results = sorted((_evaluate(pin, fetched.get(pin.source_key)) for pin in pins), key=_sort_key)
    summary = {"total": len(results), **{status: 0 for status in STATUSES}}
    for result in results:
        summary[result["status"]] += 1
    exit_code = 1 if strict and (summary["outdated"] or summary["error"]) else 0
    return {
        "apps_dir": str(apps_path),
        "scripts_dir": str(scripts_path),
        "summary": summary,
        "results": results,
        "exit_code": exit_code,
    }


# --------------------------------------------------------------------------- rendering


def _clean(text: Any, limit: int) -> str:
    """Single line, no control bytes, at most ``limit`` characters."""
    flat = _CONTROL_RE.sub(" ", str(text)).strip()
    return flat if len(flat) <= limit else flat[: max(0, limit - 3)] + "..."


def _summary_line(summary: Mapping[str, int]) -> str:
    return (
        f"{summary['total']} pin(s): {summary['outdated']} outdated, {summary['current']} current, "
        f"{summary['unknown']} unknown, {summary['error']} failed, {summary['skipped']} skipped"
    )


def render_text(report: Mapping[str, Any]) -> str:
    results = list(report.get("results") or [])
    compared = [r for r in results if r["status"] != "skipped"]
    lines = [f"Upstream version check (report only) - {_summary_line(report['summary'])}."]
    if compared:
        headers = ["APP", "PINNED", "NEWEST", "STATUS", "SOURCE"]
        rows = [[_clean(r["app"], 40), _clean(r["pinned"], 40), _clean(r["newest"] or "-", 40), r["status"],
                 _clean(r["source"], 90)] for r in compared]
        widths = [max(len(cell) for cell in column) for column in zip(headers, *rows)]
        lines.append("")
        for row in [headers, ["-" * w for w in widths], *rows]:
            lines.append("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())
    notes = [r for r in compared if r["note"]]
    if notes:
        lines += ["", "Notes:"]
        lines += [f"  {_clean(r['app'], 40)} ({_clean(r['source'], 90)}): {_clean(r['note'], 200)}" for r in notes]
    skipped = [r for r in results if r["status"] == "skipped"]
    if skipped:
        names = ", ".join(f"{_clean(r['app'], 40)} ({_clean(r['note'], 60)})" for r in skipped)
        lines += [""] + textwrap.wrap(
            f"Skipped, nothing to compare: {names}.",
            width=110,
            subsequent_indent="  ",
            break_long_words=False,
            break_on_hyphens=False,
        )
    return "\n".join(lines)


def _md_code(text: Any) -> str:
    return "`" + _clean(text, 120).replace("`", "'").replace("|", "/") + "`"


def _md_text(text: Any) -> str:
    return re.sub(r"([\\`*_\[\]<>|#~])", r"\\\1", _clean(text, 200))


def render_markdown(report: Mapping[str, Any]) -> str:
    """Markdown for ``$GITHUB_STEP_SUMMARY``."""
    results = list(report.get("results") or [])
    compared = [r for r in results if r["status"] != "skipped"]
    lines = [
        "## Upstream Version Check (report only)",
        "",
        f"{_summary_line(report['summary'])}. Pins are bumped separately, together with a real-container re-test.",
        "",
    ]
    if compared:
        lines += ["| App | Pinned | Newest | Status | Source |", "| --- | --- | --- | --- | --- |"]
        for r in compared:
            status = f"**{r['status']}**" if r["status"] in ("outdated", "error") else r["status"]
            lines.append(
                f"| {_md_code(r['app'])} | {_md_code(r['pinned'])} | {_md_code(r['newest']) if r['newest'] else '-'} "
                f"| {status} | {_md_text(r['source'])} |"
            )
        lines.append("")
    notes = [r for r in compared if r["note"]]
    if notes:
        lines += ["**Notes**", ""]
        lines += [f"- {_md_code(r['app'])} ({_md_text(r['source'])}): {_md_text(r['note'])}" for r in notes]
        lines.append("")
    skipped = [r for r in results if r["status"] == "skipped"]
    if skipped:
        lines += [f"<details><summary>{len(skipped)} pin(s) skipped, nothing to compare</summary>", "",
                  "| App | Pin | Reason |", "| --- | --- | --- |"]
        lines += [f"| {_md_code(r['app'])} | {_md_code(r['reference'])} | {_md_text(r['note'])} |" for r in skipped]
        lines += ["", "</details>", ""]
    return "\n".join(lines)
