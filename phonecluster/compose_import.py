"""Turn one docker-compose service into a hardened PhoneCluster app profile (`pc apps import compose.yml`).

Python 3.9+ standard library only, so there is no YAML library: `parse_compose` reads Compose JSON, or
the subset of YAML that Compose files use in practice (block maps and lists, quoted and plain scalars,
`[a, b]` flow lists, `|` / `>` block text, comments). Anything outside that subset (anchors, aliases,
merge keys, tags, multi-document files) is refused with the line number, rather than guessed at.

`convert_compose_service` maps the service onto the profile schema and always produces something the
same validators as `pc apps scaffold` accept:

* `image` must be pinned; an untagged or `:latest` image is only saved with `allow_latest`.
* `ports` keep their container port; the published port is kept when no catalog profile uses it,
  otherwise the first free one is chosen (the same collision scan as `pc apps scaffold`).
* volumes become relative `mounts` subpaths inside the app's own data folder; absolute host paths
  are never kept, and the Docker socket and kernel filesystems are refused.
* `environment` becomes `env_defaults`; values of password, secret, token and key variables become
  `{{secret:<app>-<key>}}` placeholders the Master fills with a generated value at deploy time.
* `command` / `entrypoint` map across (the profile entrypoint is a single program; its arguments
  move to the front of the command); a non-root `user` becomes `run_as_worker_user`.
* every capability is dropped, privilege escalation is blocked, and options the profile schema
  hard-blocks (privileged, devices, host PID/IPC, security_opt, ...) stop the conversion with the
  reason.
"""

from __future__ import annotations

import hashlib
import json
import re
import shlex
from collections.abc import Collection
from pathlib import Path
from typing import Any

from .apps import VALID_APP_CATEGORIES, analyze_profile_security, validate_profile
from .appsecrets import _SECRET_IN_TEXT_RE, SECRET_REF_RE
from .categories import DEFAULT_CATEGORY, normalize_category
from .config import validate_app_name
from .scaffold import (
    RESERVED_CORE_PORTS,
    _atomic_write_profile,
    _resolve_apps_dir,
    collect_secret_labels,
    collect_used_ports,
)

MAX_COMPOSE_BYTES = 256 * 1024
MAX_ALIAS_VALUES = 20_000
MAX_UNFOLDED_CHARS = 2 * 1024 * 1024  # text that aliases or variables may add to a file
MAX_DEPTH = 64  # lists and maps inside each other; real compose files need fewer than 10
MAX_LIST = 256  # entries of one ports:, volumes: or expose: list; a profile can hold 16


class ComposeError(ValueError):
    """The compose file cannot be read or the service cannot become a safe profile."""


# ---------------------------------------------------------------------------
# Minimal YAML reader for compose files
# ---------------------------------------------------------------------------

# Has only one way to match a line, so a long one cannot keep it busy. A key may come with the spaces after it.
_KEY_RE = re.compile(r"""^(?P<key>"(?:[^"\\]|\\.)*"\s*|'(?:[^']|'')*'\s*|[^\s'"#\[\]{},][^#:]*(?::(?!\s|$)[^#:]*)*):(?:\s+|$)""")
_ANCHOR_RE = re.compile(r"&([A-Za-z0-9_.-]{1,64})(?:\s+(.*))?")
_ALIAS_RE = re.compile(r"\*([A-Za-z0-9_.-]{1,64})")
_UNSUPPORTED_START = ("&", "*", "!", "<<", "%", "@", "`")


def _strip_comment(text: str) -> str:
    """Drop a trailing `# comment` that is outside quotes."""
    quote = ""
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"':
                continue
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1] in " \t"):
            return text[:i].rstrip()
    return text.rstrip()


def _unquote(raw: str, line_no: int) -> str:
    if raw.startswith('"'):
        if len(raw) < 2 or not raw.endswith('"'):
            raise ComposeError(f"line {line_no}: unterminated double-quoted string")
        try:
            return json.loads(raw)
        except ValueError:
            body = raw[1:-1]
            return body.replace('\\"', '"').replace("\\\\", "\\")
    if raw.startswith("'"):
        if len(raw) < 2 or not raw.endswith("'"):
            raise ComposeError(f"line {line_no}: unterminated single-quoted string")
        return raw[1:-1].replace("''", "'")
    return raw


def _scalar(raw: str, line_no: int) -> Any:
    raw = raw.strip()
    if raw == "":
        return None
    if raw.startswith(_UNSUPPORTED_START) or raw.startswith("<<"):
        raise ComposeError(
            f"line {line_no}: YAML tags, and anchors inside [ ] or {{ }}, are not supported ({raw[:12]!r}); "
            "write the values out in full or convert the file to JSON (docker compose config --format json)"
        )
    if raw[0] in "\"'":
        return _unquote(raw, line_no)
    if raw.startswith("["):
        return _flow_list(raw, line_no)
    if raw.startswith("{"):
        return _flow_map(raw, line_no)
    low = raw.lower()
    if low in {"true", "yes", "on"}:
        return True
    if low in {"false", "no", "off"}:
        return False
    if low in {"null", "~"}:
        return None
    if re.fullmatch(r"[-+]?\d{1,64}", raw):
        return int(raw)
    if re.fullmatch(r"[-+]?\d+\.\d+", raw):
        return float(raw)
    return raw


def _split_flow(body: str, line_no: int) -> list[str]:
    parts, start, quote, depth = [], 0, "", 0
    for pos, ch in enumerate(body):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise ComposeError(f"line {line_no}: more than {MAX_DEPTH} lists and maps inside each other")
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(body[start:pos].strip())
            start = pos + 1
    if quote or depth:
        raise ComposeError(f"line {line_no}: unbalanced quotes or brackets in a [ ] / {{ }} value")
    if body[start:].strip():
        parts.append(body[start:].strip())
    return parts


def _flow_list(raw: str, line_no: int) -> list[Any]:
    if not raw.endswith("]"):
        raise ComposeError(f"line {line_no}: a [ ] list must close on the same line")
    return [_scalar(p, line_no) for p in _split_flow(raw[1:-1], line_no)]


def _flow_map(raw: str, line_no: int) -> dict[str, Any]:
    if not raw.endswith("}"):
        raise ComposeError(f"line {line_no}: a {{ }} map must close on the same line")
    out: dict[str, Any] = {}
    for part in _split_flow(raw[1:-1], line_no):
        m = _KEY_RE.match(part + " ")
        if not m:
            raise ComposeError(f"line {line_no}: cannot read {part!r} inside {{ }}")
        out[str(_unquote(m.group("key").strip(), line_no))] = _scalar(part[m.end():], line_no)
    return out


class _Lines:
    def __init__(self, text: str) -> None:
        self.items: list[tuple[int, int, str]] = []  # (line number, indent, content)
        self.raw = text.splitlines()
        for no, line in enumerate(self.raw, 1):
            if "\t" in line[: len(line) - len(line.lstrip())]:
                raise ComposeError(f"line {no}: tabs are not allowed for indentation in YAML")
            content = _strip_comment(line)
            stripped = content.strip()
            if not stripped:
                continue
            if stripped in {"---", "..."}:
                if self.items:
                    raise ComposeError(f"line {no}: only one YAML document per compose file is supported")
                continue
            self.items.append((no, len(content) - len(content.lstrip()), stripped))
        self.pos = 0
        self.anchors: dict[str, Any] = {}
        self.copied = self.copied_chars = 0  # what aliases created, so a small file cannot unfold into a huge one

    def alias(self, name: str, line_no: int) -> Any:
        if name not in self.anchors:
            raise ComposeError(f"line {line_no}: *{name} is used before &{name} is defined")
        return self._copy(self.anchors[name], line_no)

    def _copy(self, value: Any, line_no: int) -> Any:
        self.copied += 1
        if self.copied > MAX_ALIAS_VALUES:
            raise ComposeError(f"line {line_no}: the YAML aliases unfold into more than {MAX_ALIAS_VALUES} values")
        if isinstance(value, str):
            self.copied_chars += len(value)
            if self.copied_chars > MAX_UNFOLDED_CHARS:
                raise ComposeError(f"line {line_no}: the YAML aliases unfold into more than {MAX_UNFOLDED_CHARS // 1024} KB")
        if isinstance(value, dict):
            return {k: self._copy(v, line_no) for k, v in value.items()}
        if isinstance(value, list):
            return [self._copy(v, line_no) for v in value]
        return value

    def peek(self) -> tuple[int, int, str] | None:
        return self.items[self.pos] if self.pos < len(self.items) else None


def _block_text(lines: _Lines, style: str, parent_indent: int, line_no: int) -> str:
    """A `|` or `>` block: every following raw line indented deeper than the key."""
    chomp_strip = style.endswith("-")
    collected: list[str] = []
    block_indent = None
    # Walk the raw lines (comments inside block text are text), then resync the parsed items.
    idx = line_no  # raw index of the next line (line numbers are 1-based)
    while idx < len(lines.raw):
        line = lines.raw[idx]
        if line.strip() == "":
            collected.append("")
            idx += 1
            continue
        ind = len(line) - len(line.lstrip())
        if ind <= parent_indent:
            break
        if block_indent is None:
            block_indent = ind
        collected.append(line[block_indent:] if ind >= block_indent else line.lstrip())
        idx += 1
    while lines.peek() is not None and lines.peek()[0] <= idx:  # type: ignore[index]
        lines.pos += 1
    while collected and collected[-1] == "":
        collected.pop()
    if style.startswith(">"):
        text = " ".join(c for c in collected if c) if collected else ""
    else:
        text = "\n".join(collected)
    return text if chomp_strip else text + "\n"


def _value_after_key(lines: _Lines, rest: str, indent: int, line_no: int) -> Any:
    anchor = _ANCHOR_RE.fullmatch(rest)
    if anchor:
        value = _value_after_key(lines, anchor.group(2) or "", indent, line_no)
        lines.anchors[anchor.group(1)] = value
        return value
    alias = _ALIAS_RE.fullmatch(rest)
    if alias:
        return lines.alias(alias.group(1), line_no)
    if rest in {"|", "|-", "|+", ">", ">-", ">+"}:
        return _block_text(lines, rest, indent, line_no)
    if rest:
        return _scalar(rest, line_no)
    nxt = lines.peek()
    if nxt is None:
        return None
    if nxt[1] > indent:
        return _block(lines, nxt[1])
    if nxt[1] == indent and (nxt[2] == "-" or nxt[2].startswith("- ")):
        return _sequence(lines, indent)  # "key:" followed by a list at the same indent
    return None


def _block(lines: _Lines, indent: int) -> Any:
    first = lines.peek()
    if first is None:
        return None
    if first[2] == "-" or first[2].startswith("- "):
        return _sequence(lines, indent)
    return _mapping(lines, indent)


def _merge_key(lines: _Lines, rest: str, line_no: int) -> dict[str, Any]:
    """`<<: *a` or `<<: [*a, *b]`: the maps whose keys are added; the first one wins."""
    names = _split_flow(rest[1:-1], line_no) if rest.startswith("[") and rest.endswith("]") else [rest]
    merged: dict[str, Any] = {}
    for name in names:
        alias = _ALIAS_RE.fullmatch(name)
        value = lines.alias(alias.group(1), line_no) if alias else None
        if not isinstance(value, dict):
            raise ComposeError(f"line {line_no}: '<<' must name a map, such as <<: *common")
        merged = {**value, **merged}
    return merged


def _mapping(lines: _Lines, indent: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    merged: dict[str, Any] = {}
    while True:
        cur = lines.peek()
        if cur is None or cur[1] < indent or (cur[1] == indent and (cur[2] == "-" or cur[2].startswith("- "))):
            return {**merged, **out}
        line_no, ind, content = cur
        if ind > indent:
            raise ComposeError(f"line {line_no}: unexpected indentation")
        if content.startswith("? "):
            raise ComposeError(f"line {line_no}: complex YAML keys ('? ') are not supported")
        m = _KEY_RE.match(content + " ")
        if not m:
            raise ComposeError(f"line {line_no}: expected 'key: value', got {content[:40]!r}")
        key = str(_unquote(m.group("key").strip(), line_no))
        rest = content[m.end():].strip()
        if key == "<<":
            lines.pos += 1
            merged = {**_merge_key(lines, rest, line_no), **merged}
            continue
        if key.startswith(_UNSUPPORTED_START):
            raise ComposeError(f"line {line_no}: YAML tags and anchors cannot be used in a key ({key[:12]!r})")
        lines.pos += 1
        if key in out:
            raise ComposeError(f"line {line_no}: duplicate key {key!r}")
        out[key] = _value_after_key(lines, rest, ind, line_no)


def _sequence(lines: _Lines, indent: int) -> list[Any]:
    out: list[Any] = []
    while True:
        cur = lines.peek()
        if cur is None or cur[1] < indent:
            return out
        line_no, ind, content = cur
        if ind > indent:
            raise ComposeError(f"line {line_no}: unexpected indentation")
        if not (content == "-" or content.startswith("- ")):
            return out
        rest = content[1:].strip()
        lines.pos += 1
        if not rest:
            nxt = lines.peek()
            out.append(_block(lines, nxt[1]) if nxt is not None and nxt[1] > ind else None)
            continue
        m = _KEY_RE.match(rest + " ") if not rest.startswith(("\"", "'", "[", "{")) else None
        if m:
            # "- key: value" starts a map; its other keys sit at the indent of "key"
            item_indent = ind + (len(content) - len(content[1:].lstrip()))
            lines.pos -= 1
            lines.items[lines.pos] = (line_no, item_indent, rest)
            out.append(_mapping(lines, item_indent))
        elif rest.startswith(("&", "*")):
            out.append(_value_after_key(lines, rest, ind, line_no))
        else:
            out.append(_scalar(rest, line_no))


def parse_compose(text: str) -> dict[str, Any]:
    """Parse compose JSON or the common compose YAML subset into plain Python data."""
    if len(text.encode("utf-8")) > MAX_COMPOSE_BYTES:
        raise ComposeError(f"compose file is larger than {MAX_COMPOSE_BYTES // 1024} KB")
    try:
        data = _parse(text)
    except RecursionError:
        raise ComposeError(f"more than {MAX_DEPTH} lists and maps inside each other") from None
    level, depth = [data], 0
    while level:
        depth += 1
        if depth > MAX_DEPTH:
            raise ComposeError(f"more than {MAX_DEPTH} lists and maps inside each other")
        level = [v for item in level for v in (item.values() if isinstance(item, dict) else item) if isinstance(v, (dict, list))]
    if not isinstance(data.get("services"), dict) or not data["services"]:
        raise ComposeError("not a compose file: no 'services:' map found")
    return data


def _parse(text: str) -> dict[str, Any]:
    if text.lstrip().startswith("{"):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ComposeError(f"invalid compose JSON: {exc}") from exc
    else:
        lines = _Lines(text)
        first = lines.peek()
        if first is None:
            raise ComposeError("compose file is empty")
        data = _block(lines, first[1])
        left = lines.peek()
        if left is not None:
            raise ComposeError(f"line {left[0]}: could not read {left[2][:40]!r} (check its indentation)")
    if not isinstance(data, dict):
        raise ComposeError("not a compose file: no 'services:' map found")
    return data


# ---------------------------------------------------------------------------
# Service -> profile
# ---------------------------------------------------------------------------

_SECRET_KEY_RE = re.compile(
    r"(PASSWORD|PASSWD|PASSPHRASE|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|SECRET_?KEY|SALT|PEPPER"
    r"|ENCRYPTION_?KEY|SIGNING_?KEY|JWT_?KEY|AUTH_?KEY|_PASS$|^PASS$|_PW$|^PW$|_PWD$)",
    re.IGNORECASE,
)
_NOT_SECRET_KEY_RE = re.compile(r"(_FILE|_LENGTH|_MIN|_MAX|_ENABLED|_TTL|_EXPIRY|_EXPIRES|_URL|_HOST|_PORT|_PATH|_USER(NAME)?)$", re.IGNORECASE)
_INTERP_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_BARE_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
_PORT_RE = re.compile(
    r"^(?:(?P<ip>\[[0-9a-fA-F:]+\]|\d{1,3}(?:\.\d{1,3}){3}|localhost):)?(?:(?P<pub>\d{1,5})(?:-(?P<pub_end>\d{1,5}))?:)?"
    r"(?P<target>\d{1,5})(?:-(?P<target_end>\d{1,5}))?(?:/(?P<proto>tcp|udp))?$"
)
_FORBIDDEN_HOST_PATHS = ("/var/run/docker.sock", "/run/docker.sock", "docker.sock", "/run/podman", "containerd.sock")
_KERNEL_PATHS = ("/proc", "/sys", "/dev", "/boot", "/lib/modules", "/etc", "/root", "/var/lib/docker")
_SAFE_SUB_RE = re.compile(r"[^a-z0-9._-]+")
_SAFE_ENTRY_RE = re.compile(r"^[A-Za-z0-9_./+-]{1,256}$")
_ALLOWED_CAP_ADD = {"NET_BIND_SERVICE", "CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_RAW"}

# Compose keys with no profile equivalent that are safe to leave out (the worker manages them).
_IGNORED_KEYS = {
    "container_name", "hostname", "domainname", "restart", "labels", "networks", "logging", "stop_signal",
    "stop_grace_period", "init", "stdin_open", "tty", "working_dir", "platform", "pull_policy", "profiles",
    "dns", "dns_search", "mac_address", "scale", "x-", "annotations", "attach", "healthcheck",
}
# Compose keys the profile schema hard-blocks, with the reason shown to the user.
_BLOCKED = {
    "privileged": "privileged containers can take over the phone; the profile schema hard-blocks them",
    "devices": "raw device access (USB, GPU, serial) is hard-blocked for Tier 3 apps",
    "device_cgroup_rules": "raw device access is hard-blocked for Tier 3 apps",
    "security_opt": "security_opt can turn off seccomp/AppArmor; it is hard-blocked",
    "userns_mode": "user-namespace changes are hard-blocked",
    "cgroup_parent": "custom cgroups would bypass the worker's memory and CPU caps",
    "cgroup": "custom cgroups would bypass the worker's memory and CPU caps",
    "uts": "sharing the host's UTS namespace is hard-blocked",
    "volumes_from": "volumes_from shares another container's files; give each app its own data folder",
    "build": "building images on a phone is not supported; push the image to a registry and use 'image:'",
    "links": "links are not supported; apps reach each other over the cluster network by host and port",
    "external_links": "links are not supported; apps reach each other over the cluster network",
}


def _label(app: str, key: str) -> str:
    raw = f"{app}-{key}".lower().replace("_", "-")
    raw = re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9.-]+", "-", raw)).strip("-.")[:64]
    return raw or app


def _sanitize_subpath(raw: str) -> str:
    parts = [p for p in re.split(r"[\\/]+", raw) if p not in {"", ".", ".."}]
    clean = "/".join(_SAFE_SUB_RE.sub("-", p.lower()).strip("-.") or "data" for p in parts)
    return clean[:120] or "data"


def check_service(name: str, svc: Any) -> None:
    """Refuse a service whose settings have another shape than compose gives them, before anything reads them."""
    if not isinstance(svc, dict):
        raise ComposeError(f"service {name!r} must be a map of settings")
    for key in ("ports", "volumes", "expose"):
        if svc.get(key) and not isinstance(svc[key], list):
            raise ComposeError(f"service {name!r}: {key} must be a list")
        if len(svc.get(key) or ()) > MAX_LIST:
            raise ComposeError(f"service {name!r}: {key} has more than {MAX_LIST} entries")
    for key in ("environment", "depends_on"):
        if svc.get(key) and not isinstance(svc[key], (dict, list)):
            raise ComposeError(f"service {name!r}: {key} must be a map or a list")
    deploy = svc.get("deploy") or {}
    resources = (deploy.get("resources") or {}) if isinstance(deploy, dict) else None
    parts = [resources.get(k) or {} for k in ("limits", "reservations")] if isinstance(resources, dict) else [None]
    if not all(isinstance(p, dict) for p in parts):
        raise ComposeError(f"service {name!r}: deploy, its resources and their limits must be maps")


def _as_str_list(value: Any, what: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        try:
            return shlex.split(value)
        except ValueError as exc:
            raise ComposeError(f"cannot split {what} {value!r}: {exc}") from exc
    if isinstance(value, list) and all(isinstance(v, (str, int, float)) for v in value):
        return [str(v) for v in value]
    raise ComposeError(f"{what} must be a string or a list of strings")


def _mem_mb(raw: Any) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        if not abs(raw) < 1 << 60:  # also "not a number"
            return None
        return max(1, int(raw) // (1024 * 1024)) if raw > 65536 else int(raw)
    m = re.fullmatch(r"\s*(\d{1,18}(?:\.\d{1,18})?)\s*([kmgt]?)i?b?\s*", str(raw).lower())
    if not m:
        return None
    num, unit = float(m.group(1)), m.group(2)
    factor = {"": 1 / (1024 * 1024), "k": 1 / 1024, "m": 1, "g": 1024, "t": 1024 * 1024}[unit]
    return max(1, int(num * factor))


def _image_pin(image: str) -> tuple[bool, str]:
    """(is pinned, reason when not)."""
    if "@sha256:" in image:
        return True, ""
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return False, f"image {image!r} has no tag, so it means :latest and changes under you"
    tag = last.rsplit(":", 1)[1]
    if tag.lower() in {"latest", "stable", "main", "master", "nightly", "edge", "dev", "develop"}:
        return False, f"image tag :{tag} moves to new versions on its own"
    return True, ""


def _env_pairs(svc: Any) -> list[tuple[str, str]]:
    env_raw = svc.get("environment") if isinstance(svc, dict) else None
    if isinstance(env_raw, list):
        return [tuple(str(i).split("=", 1)) for i in env_raw if "=" in str(i)]  # type: ignore[misc]
    if isinstance(env_raw, dict):
        return [(str(k), str(v)) for k, v in env_raw.items() if v is not None and not isinstance(v, bool)]
    return []


def _shared_secret_values(services: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Secret-looking literal values used by more than one service: value -> {service: key}."""
    seen: dict[str, dict[str, str]] = {}
    for svc_name, svc in services.items():
        for k, v in _env_pairs(svc):
            if v.strip() and _SECRET_KEY_RE.search(k) and not _NOT_SECRET_KEY_RE.search(k) and not v.startswith("${"):
                seen.setdefault(v, {})[str(svc_name)] = k
    return {v: s for v, s in seen.items() if len(s) > 1}


def _interpolate(value: str, key: str, notes: list[str]) -> str:
    """Resolve compose `${VAR:-default}` to its default; plain `${VAR}` has no value here."""
    missing: list[str] = []

    def repl(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(4)
        op, default = m.group(2), m.group(3)
        if op in {":-", "-"}:
            return default or ""
        missing.append(name)
        return ""

    def bare(m: re.Match[str]) -> str:
        missing.append(m.group(1))
        return ""

    # After the last "}" only $VAR is left to find. Every "${" there would look for its end in vain.
    value = value.replace("$$", "\x00")
    end = value.rfind("}") + 1
    out = (_INTERP_RE.sub(repl, value[:end]) + _BARE_VAR_RE.sub(bare, value[end:])).replace("\x00", "$")
    if missing:
        notes.append(f"{key}: ${{{missing[0]}}} comes from your shell or .env file; it is left empty here, set it with --env at deploy time")
    return out


def convert_compose_service(
    compose: dict[str, Any],
    *,
    service: str | None = None,
    name: str | None = None,
    category: str = DEFAULT_CATEGORY,
    apps_dir: Path | str | None = None,
    description: str = "",
    own_settings: Collection[str] = (),
    group: str = "",
) -> dict[str, Any]:
    """Convert one compose service into a validated profile; returns profile, secrets, warnings and notes.

    A compose file must not reach the logins of other apps. `own_settings` names the variables whose value the user gave
    themselves, which may; `group` is the app whose parts (`<group>-...`) share their logins.
    """
    services = compose.get("services") or {}
    if service is None:
        if len(services) != 1:
            raise ComposeError(
                f"the file has {len(services)} services ({', '.join(sorted(services))}); pick one with --service NAME"
            )
        service = next(iter(services))
    if service not in services:
        raise ComposeError(f"service {service!r} is not in the file (found: {', '.join(sorted(services))})")
    svc = services[service]
    check_service(service, svc)

    app = validate_app_name(re.sub(r"[^a-z0-9_-]+", "-", str(name or service).lower()).strip("-_")[:48] or "imported-app")
    clean_category = normalize_category(category)  # old names map to their new category
    if clean_category is None:
        raise ComposeError(f"category must be one of {', '.join(VALID_APP_CATEGORIES)} (got {category!r})")

    warnings: list[str] = []
    notes: list[str] = []
    blocked: list[str] = []

    for key, why in _BLOCKED.items():
        if svc.get(key):
            blocked.append(f"{key}: {why}")
    for key in ("pid", "ipc"):
        if str(svc.get(key) or "").strip().lower() == "host":
            blocked.append(f"{key}: host — sharing the phone's {key.upper()} namespace is hard-blocked")
    net = str(svc.get("network_mode") or "").strip().lower()
    if net.startswith(("service:", "container:")):
        blocked.append(f"network_mode: {net} — joining another container's network is not supported; give each app its own ports")
    elif net == "none":
        blocked.append("network_mode: none — a service with no network cannot be reached by the cluster")

    image = str(svc.get("image") or "").strip()
    if not image:
        blocked.append("image: missing — the service must name a registry image (build: is not supported)")

    cap_add: list[str] = []
    for cap in _as_str_list(svc.get("cap_add"), "cap_add"):
        c = cap.upper().removeprefix("CAP_")
        if c in _ALLOWED_CAP_ADD:
            cap_add.append(c)
        else:
            blocked.append(f"cap_add: {cap} — only {', '.join(sorted(_ALLOWED_CAP_ADD))} may be added back")

    # --- volumes -> mounts / tmpfs
    mounts: list[dict[str, Any]] = []
    tmpfs: list[str] = [str(t) for t in _as_str_list(svc.get("tmpfs"), "tmpfs")]
    seen_targets: set[str] = set()
    for vol in svc.get("volumes") or []:
        if isinstance(vol, dict):
            vtype = str(vol.get("type") or "volume").lower()
            source, target = str(vol.get("source") or ""), str(vol.get("target") or "")
            read_only = bool(vol.get("read_only"))
            if vtype == "tmpfs":
                tmpfs.append(target)
                continue
            if vtype not in {"volume", "bind"}:
                blocked.append(f"volumes: type {vtype} for {target} is not supported")
                continue
        else:
            parts = str(vol).split(":")
            if len(parts) == 1:
                source, target, mode = "", parts[0], ""
            else:
                source, target = parts[0], parts[1]
                mode = parts[2] if len(parts) > 2 else ""
            read_only = "ro" in mode.split(",")
            vtype = "bind" if source.startswith((".", "/", "~")) else "volume"
        low = f"{source} {target}".lower()
        if source in {"/etc/localtime", "/etc/timezone"}:
            notes.append(f"volumes: {source} left out; set the TZ variable (e.g. TZ=Europe/Bratislava) instead")
            continue
        if any(tok in low for tok in _FORBIDDEN_HOST_PATHS):
            blocked.append(f"volumes: {source or target} — mounting the container engine's socket gives root on the phone; it is hard-blocked")
            continue
        if source.startswith("/") and any(source == p or source.startswith(p + "/") for p in _KERNEL_PATHS):
            blocked.append(f"volumes: {source} — host system folders cannot be mounted into apps")
            continue
        if not target.startswith("/") or target == "/":
            blocked.append(f"volumes: container path {target!r} must be an absolute folder other than /")
            continue
        if target in seen_targets:
            continue
        seen_targets.add(target)
        if vtype == "volume" and source:
            sub = _sanitize_subpath(source)
        elif source.startswith(("./", "../", "~")) or (source and not source.startswith("/")):
            sub = _sanitize_subpath(source.lstrip("~"))
        elif source.startswith("/"):
            sub = _sanitize_subpath(source.rstrip("/").rsplit("/", 1)[-1])
            warnings.append(
                f"volumes: host folder {source} became the app's own data folder '{sub}' "
                f"(~/phonecluster/docker-data/{app}/{sub}); copy existing data there"
            )
        else:
            sub = _sanitize_subpath(target.rstrip("/").rsplit("/", 1)[-1])
        entry: dict[str, Any] = {"subpath": sub, "container": target}
        if read_only:
            entry["read_only"] = True
        mounts.append(entry)
    subs = [m["subpath"] for m in mounts]
    for i, m in enumerate(mounts):
        if subs.count(m["subpath"]) > 1:
            m["subpath"] = f"{m['subpath']}-{i + 1}"

    # --- ports
    used = collect_used_ports(apps_dir, exclude_app=app)
    taken: set[int] = set()
    ports: list[dict[str, Any]] = []

    def free_port(want: int | None) -> int:
        if want and 1024 <= want <= 65535 and want not in used and want not in taken and want not in RESERVED_CORE_PORTS:
            return want
        for cand in range(8100, 9000):
            if cand not in used and cand not in taken:
                if want and want < 1024:
                    notes.append(f"ports: {want} is a privileged port (below 1024); published on {cand} instead")
                elif want:
                    warnings.append(f"ports: {want} is already used by another catalog app; published on {cand} instead")
                return cand
        raise ComposeError("no free port left in 8100-8999")

    for spec in svc.get("ports") or []:
        if isinstance(spec, dict):
            target = spec.get("target")
            published = spec.get("published")
            proto = str(spec.get("protocol") or "tcp").lower()
            ip = str(spec.get("host_ip") or "")
            if isinstance(published, str) and "-" in published:
                blocked.append(f"ports: range {published} is not supported; list each port")
                continue
        else:
            m = _PORT_RE.fullmatch(str(spec).strip().strip('"'))
            if not m:
                blocked.append(f"ports: cannot read {spec!r}")
                continue
            if m.group("pub_end") or m.group("target_end"):
                blocked.append(f"ports: range {spec} is not supported; list each port")
                continue
            target, published = m.group("target"), m.group("pub")
            proto, ip = (m.group("proto") or "tcp"), (m.group("ip") or "")
        try:
            internal = int(target)
            pub = int(published) if published not in (None, "") else None
        except (TypeError, ValueError):
            blocked.append(f"ports: cannot read {spec!r}")
            continue
        if proto not in {"tcp", "udp"} or not 1 <= internal <= 65535:
            blocked.append(f"ports: {spec!r} needs a tcp or udp port between 1 and 65535")
            continue
        if ip in {"127.0.0.1", "localhost", "[::1]"}:
            notes.append(f"ports: {spec} was bound to localhost; in the cluster it is published on the Master (limit it with allow_from)")
        same = next((p for p in ports if p["internal"] == internal and p["proto"] != proto and p.get("_want") == pub), None)
        expose = same["expose"] if same else free_port(pub)
        taken.add(expose)
        ports.append({"proto": proto, "internal": internal, "expose": expose, "_want": pub})
    for raw_exp in svc.get("expose") or []:
        m = re.fullmatch(r"(\d{1,5})(?:/(tcp|udp))?", str(raw_exp).strip())
        if not m:
            blocked.append(f"expose: cannot read {raw_exp!r}")
            continue
        internal, proto = int(m.group(1)), m.group(2) or "tcp"
        if any(p["internal"] == internal and p["proto"] == proto for p in ports):
            continue
        expose = free_port(None)
        taken.add(expose)
        ports.append({"proto": proto, "internal": internal, "expose": expose, "_want": None})
        notes.append(f"expose: {internal}/{proto} is published on {expose} so apps on other phones can reach it")
    for p in ports:
        p.pop("_want", None)
    if not mounts:
        notes.append("volumes: none, so the app keeps no data when its container is replaced")
    if not ports:
        notes.append("ports: the service publishes no ports, so nothing can reach it from outside the container")

    # --- environment
    env_raw = svc.get("environment") or {}
    env: dict[str, str] = {}
    if isinstance(env_raw, list):
        for item in env_raw:
            text = str(item)
            if "=" not in text:
                notes.append(f"environment: {text} takes its value from your shell; set it with --env {text}=... at deploy time")
                continue
            k, v = text.split("=", 1)
            env[k.strip()] = v
    elif isinstance(env_raw, dict):
        for k, v in env_raw.items():
            if v is None:
                notes.append(f"environment: {k} takes its value from your shell; set it with --env {k}=... at deploy time")
                continue
            env[str(k)] = "true" if v is True else ("false" if v is False else str(v))
    else:
        blocked.append("environment must be a map or a list of KEY=VALUE")
    if svc.get("env_file"):
        notes.append("env_file: values in env files are not read; add the ones the app needs to env_defaults")
    if svc.get("secrets"):
        notes.append("secrets: compose secrets are not copied; use the app's *_PASSWORD variables (generated) instead")

    shared = _shared_secret_values(services)
    secrets: dict[str, str] = {}
    env_defaults: dict[str, str] = {}
    saved_logins, others_logins = collect_secret_labels(apps_dir, app=app, group=group)
    for k, v in env.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", k):
            blocked.append(f"environment: {k!r} is not a valid variable name")
            continue
        looks_secret = bool(_SECRET_KEY_RE.search(k)) and not _NOT_SECRET_KEY_RE.search(k)
        if looks_secret and not SECRET_REF_RE.fullmatch(v):
            if not v.strip() or v.strip().lower() in {"false", "true", "0", "1", "none", "null"}:
                env_defaults[k] = _interpolate(v, k, notes)
                continue
            others = shared.get(v, {}).keys() - {service}
            if others:
                ref = "{{secret:compose-" + hashlib.sha256(v.encode("utf-8")).hexdigest()[:12] + "}}"
                notes.append(f"{k}: same value as in {', '.join(sorted(others))}; both get the same generated password "
                             "when you convert those services too")
            else:
                label = _label(app, k)
                # "ntfy" and ALERTS_TOKEN give the label of the app "ntfy-alerts". An app that has it already keeps its password.
                if label in others_logins and label not in saved_logins:
                    label = f"{label[:60]}-own"
                ref = "{{secret:" + label + "}}"
            env_defaults[k] = ref
            secrets[k] = ref
            continue
        env_defaults[k] = _interpolate(v, k, notes)
    for k, v in env_defaults.items():
        if k not in own_settings and k not in secrets:
            if v.strip().lower().startswith("secret://"):
                blocked.append(f"environment: {k} asks for a login from your secret store. If you want that, set {k} yourself when you deploy")
            for label in sorted({m.group(1).partition(":")[0] for m in _SECRET_IN_TEXT_RE.finditer(v)} & others_logins):
                blocked.append(f"environment: {k} asks for the generated login '{label}' of another app. If you want to share it, "
                               f"set {k} yourself when you deploy")
        host = re.split(r"[:/]", v.split("://", 1)[-1], maxsplit=1)[0] if v else ""
        if host and host != service and host in services:
            notes.append(f"{k}: '{host}' is a compose service name; in the cluster use that app's phone address and published port")

    # --- command / entrypoint / user
    command = _as_str_list(svc.get("command"), "command")
    entry_list = _as_str_list(svc.get("entrypoint"), "entrypoint")
    entrypoint = ""
    if entry_list:
        entrypoint = entry_list[0]
        if not _SAFE_ENTRY_RE.fullmatch(entrypoint) or ".." in entrypoint.split("/"):
            blocked.append(f"entrypoint: {entrypoint!r} must be one program path or name")
        command = entry_list[1:] + command
    if len(command) > 64:
        blocked.append("command: more than 64 arguments")

    run_as_worker = False
    user = str(svc.get("user") or "").strip()
    if user:
        if user.split(":")[0] in {"0", "root"}:
            notes.append(f"user: {user} dropped; root inside the container already loses every capability in the profile")
        else:
            run_as_worker = True
            notes.append(
                f"user: {user} -> run_as_worker_user (the container runs as the worker's own user, which owns the data folder)"
            )

    # --- resources
    limits = ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
    max_mb = _mem_mb(limits.get("memory")) or _mem_mb(svc.get("mem_limit")) or 1024
    max_mb = max(128, min(max_mb, 16384))
    reservations = ((svc.get("deploy") or {}).get("resources") or {}).get("reservations") or {}
    min_mb = max(64, min(max_mb, _mem_mb(reservations.get("memory")) or max_mb // 2))
    cpus_raw = limits.get("cpus") or svc.get("cpus")
    try:
        max_cpus = max(0.25, min(float(cpus_raw), 8.0)) if cpus_raw not in (None, "") else 2.0
    except (TypeError, ValueError):
        max_cpus = 2.0

    if str(svc.get("read_only") or "").lower() == "true" or svc.get("read_only") is True:
        read_only = True
    else:
        read_only = False
    if net == "host":
        warnings.append("network_mode: host shares the phone's network; ports are not isolated (consider bridge)")

    known = set(_BLOCKED) | _IGNORED_KEYS | {
        "image", "ports", "volumes", "environment", "env_file", "secrets", "command", "entrypoint", "user",
        "deploy", "mem_limit", "mem_reservation", "cpus", "read_only", "tmpfs", "cap_add", "cap_drop",
        "network_mode", "pid", "ipc", "depends_on", "expose", "sysctls", "ulimits", "extra_hosts", "shm_size",
        "group_add", "configs",
    }
    for key in svc:
        if key.startswith("x-"):
            continue
        if key not in known:
            notes.append(f"{key}: not supported, left out")
    if svc.get("depends_on"):
        deps = svc["depends_on"] if isinstance(svc["depends_on"], list) else list(svc["depends_on"])
        notes.append(f"depends_on: {', '.join(map(str, deps))} — convert those services too and list them in a stack profile")
    for key in ("sysctls", "ulimits", "extra_hosts", "shm_size", "group_add", "configs"):
        if svc.get(key):
            notes.append(f"{key}: not supported in profiles, left out")

    if blocked:
        raise ComposeError(
            f"service {service!r} cannot become a safe PhoneCluster profile:\n  - " + "\n  - ".join(blocked)
        )

    pinned, pin_reason = _image_pin(image)
    if not pinned:
        warnings.append(f"{pin_reason}; pin a version tag or @sha256 digest (e.g. {image.split(':')[0]}:1.2.3)")
    notes.append(f"check the image runs on phones: skopeo inspect --raw docker://{image} should list linux/arm64")

    first_port = ports[0] if ports else None
    port_txt = ", ".join(f"{p['expose']}/{p['proto']}" for p in ports) or "no ports"
    hw = (
        f"Imported from docker-compose service '{service}' ({port_txt}). Data persists under "
        f"~/phonecluster/docker-data/{app}/."
        + (" Logins: pc apps credentials " + app + "." if secrets else "")
    )[:240]
    docker: dict[str, Any] = {
        "image": image,
        "network_mode": "host" if net == "host" else "bridge",
        "mounts": mounts,
        "env": {},
        "cap_drop": ["ALL"],
        "no_new_privileges": True,
        "pids_limit": 256,
    }
    if cap_add:
        docker["cap_add"] = cap_add
    if command:
        docker["command"] = command
    if entrypoint:
        docker["entrypoint"] = entrypoint
    if run_as_worker:
        docker["run_as_worker_user"] = True
    if read_only:
        docker["read_only"] = True
    if tmpfs:
        docker["tmpfs"] = tmpfs

    raw_profile: dict[str, Any] = {
        "name": app,
        "type": "app",
        "mode": "service",
        "category": clean_category,
        "tags": [t for t in dict.fromkeys([app[:32].strip("._-"), "custom", "imported"]) if t],
        "hardware_notes": hw,
        "description": (description or f"{app}: imported from docker-compose ({image})")[:300],
        "arch": "arm64",
        "min_ram_mb": min_mb,
        "max_ram_mb": max_mb,
        "max_cpus": max_cpus,
        "thermal_pausable": False,
        "preferred_tiers": [3],
        "persistent_dir": app,
        "ports": ports,
        "env_defaults": env_defaults,
        "adapters": {"tier3_docker": docker},
    }
    if first_port:
        raw_profile["healthcheck"] = {first_port["proto"]: first_port["internal"], "interval_sec": 30}

    try:
        validated = validate_profile(raw_profile)
    except ValueError as exc:
        raise ComposeError(f"the converted profile is not valid: {exc}") from exc
    report = analyze_profile_security(validated)
    if not report.get("valid"):
        raise ComposeError("the converted profile failed the security review: " + "; ".join(map(str, report.get("errors") or [])))
    warnings.extend(str(w) for w in (report.get("warnings") or []) if "network_mode='host'" not in str(w))
    return {
        "name": app,
        "service": service,
        "profile": validated,
        "secrets": secrets,
        "pinned": pinned,
        "warnings": warnings,
        "notes": notes,
        "security": report,
    }


def write_imported_profile(
    result: dict[str, Any],
    *,
    apps_dir: Path | str | None = None,
    overwrite: bool = False,
    allow_latest: bool = False,
) -> Path:
    """Save a converted profile to apps/custom/<name>.json (refuses unpinned images unless allowed)."""
    if not result.get("pinned") and not allow_latest:
        raise ComposeError(
            "not saved: the image is not pinned to a version. Pin a tag or digest in the compose file, "
            "or pass --allow-latest to save it anyway"
        )
    base = _resolve_apps_dir(apps_dir)
    name = str(result["name"])
    custom_dir = base / "custom"
    out_path = custom_dir / f"{name}.json"
    if out_path.exists() and not overwrite:
        raise FileExistsError(f"apps/custom/{name}.json already exists (pass --overwrite to replace it)")
    if (base / f"{name}.json").exists() and not overwrite:
        raise FileExistsError(f"a built-in profile named '{name}' exists; pick another --name (or --overwrite to shadow it)")
    _atomic_write_profile(custom_dir, out_path, json.dumps(result["profile"], indent=2) + "\n")
    return out_path


def looks_like_compose(path: Path, text: str) -> bool:
    """True for .yml/.yaml files and for JSON with a `services` map but no profile `adapters`."""
    if path.suffix.lower() in {".yml", ".yaml"}:
        return True
    try:
        data = json.loads(text)
    except ValueError:
        return False
    return isinstance(data, dict) and isinstance(data.get("services"), dict) and "adapters" not in data and data.get("type") != "stack"


__all__ = [
    "ComposeError",
    "MAX_COMPOSE_BYTES",
    "convert_compose_service",
    "looks_like_compose",
    "parse_compose",
    "write_imported_profile",
]
