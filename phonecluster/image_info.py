"""What a container registry says about an image, without downloading it: processor types, ports and user.

`pc apps split` uses it to refuse images that cannot run on phones and to find ports a compose file does not mention.
"""

from __future__ import annotations

import re
import time
from typing import Any, Optional

from .pin_updates import _REGISTRY_API_HOSTS, HttpClient, HttpGetter, ImageRef, SourceError, _json_body, _registry_token, _status_error, parse_image_reference

_ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json"))
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_PORT_RE = re.compile(r"([0-9]{1,5})(?:/tcp)?")


class _Registry:
    def __init__(self, http: HttpGetter, ref: ImageRef) -> None:
        self.http, self.ref, self.auth = http, ref, ""
        self.host = _REGISTRY_API_HOSTS.get(ref.registry, ref.registry)

    def get(self, path: str) -> dict[str, Any]:
        url = f"https://{self.host}/v2/{self.ref.repository}/{path}"
        headers = {"Accept": _ACCEPT}
        resp = self.http.get(url, headers, auth=self.auth or None)
        if resp.status == 401 and not self.auth:
            self.auth = "Bearer " + _registry_token(self.http, resp.header("www-authenticate"), self.ref.registry, self.ref.repository)
            resp = self.http.get(url, headers, auth=self.auth)
        if resp.status == 429:  # several parts of one app often share a registry
            time.sleep(2)
            resp = self.http.get(url, headers, auth=self.auth or None)
        if resp.status != 200:
            raise SourceError(_status_error(resp, self.host))
        data = _json_body(resp, self.host)
        if not isinstance(data, dict):
            raise SourceError(f"unexpected answer from {self.host}")
        return data


def _digest(entry: Any) -> str:
    digest = str(entry.get("digest") or "") if isinstance(entry, dict) else ""
    if not _DIGEST_RE.fullmatch(digest):
        raise SourceError("the registry answered without a valid digest")
    return digest


def _home(settings: dict[str, Any]) -> str:
    """The home folder of the image's user, as far as its settings tell."""
    env = dict(str(e).partition("=")[::2] for e in settings.get("Env") or [])
    user = str(settings.get("User") or "").split(":")[0]
    guess = env.get("HOME") or next((m.group(0) for m in [re.match(r"/home/[\w.-]+", str(settings.get("WorkingDir") or ""))] if m), "")
    if not guess and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user) and user != "root":
        guess = f"/home/{user}"
    return guess if re.fullmatch(r"/[\w./-]{1,120}", guess) and ".." not in guess else ""


def inspect_image(image: str, http: Optional[HttpGetter] = None) -> dict[str, Any]:
    """`{arm64, ports, user, home, volumes}` of `image` for ARM64. Raises SourceError or ValueError when it cannot be read."""
    ref = parse_image_reference(image)
    registry = _Registry(http or HttpClient(), ref)
    manifest = registry.get(f"manifests/{ref.digest or ref.tag or 'latest'}")
    listed = manifest.get("manifests")
    if isinstance(listed, list):
        match = next((m for m in listed if isinstance(m, dict) and isinstance(m.get("platform"), dict)
                      and m["platform"].get("architecture") == "arm64" and m["platform"].get("os", "linux") == "linux"), None)
        if match is None:
            return {"arm64": False, "ports": [], "user": "", "home": "", "volumes": []}
        manifest = registry.get(f"manifests/{_digest(match)}")
    config = registry.get(f"blobs/{_digest(manifest.get('config'))}")
    settings = config.get("config") if isinstance(config.get("config"), dict) else {}
    ports = sorted({int(m.group(1)) for m in map(_PORT_RE.fullmatch, map(str, settings.get("ExposedPorts") or {}))
                    if m and 1 <= int(m.group(1)) <= 65535})
    return {
        "arm64": isinstance(listed, list) or config.get("architecture") == "arm64",
        "ports": ports[:16],
        "user": str(settings.get("User") or "")[:64],
        "home": _home(settings),
        "volumes": [str(v)[:200] for v in list(settings.get("Volumes") or {})[:16]],
    }
