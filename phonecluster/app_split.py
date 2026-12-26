"""Split an app that consists of several containers over several phones (`pc apps split docker-compose.yml`).

A program cannot be cut in two: its parts share memory, and a network is thousands of times slower than memory.
But most big apps already come in parts (web page, database, cache, workers), each in its own container. This module
turns a whole compose file into one app profile per part plus a `spread` template, so every part gets the memory of its
own phone. The parts keep finding each other under the names they expect:

- `PHONECLUSTER_HOSTS` maps the compose service names to the addresses of the other parts (see `supervisor.HOSTS_ENV`),
  and the ports they talk to are published under the same number.
- Where a number cannot be kept (below 1024, or used twice), addresses inside settings are rewritten to `{{service:...}}`.
- Passwords become generated ones everywhere, also inside connection strings.
"""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

from .appsecrets import SECRET_REF_RE
from .categories import DEFAULT_CATEGORY
from .compose_import import (
    _NOT_SECRET_KEY_RE, _SECRET_KEY_RE, MAX_UNFOLDED_CHARS, ComposeError, _env_pairs, check_service, convert_compose_service,
    write_imported_profile,
)
from .scaffold import RESERVED_CORE_PORTS, _atomic_write_profile, _resolve_apps_dir, collect_used_ports
from .supervisor import HOSTS_ENV

LOG = logging.getLogger("phonecluster.app_split")

MAX_PARTS = 16
MAX_COPIES = 8
MAX_ENV_BYTES = 64 * 1024
_VAR_RE = re.compile(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^${}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ENV_LINE_RE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)")
# Ports of common helpers, for when the registry cannot be asked. Those marked True run as any user.
_KNOWN = {
    "postgres": 5432, "postgresql": 5432, "pgvector": 5432, "timescaledb": 5432, "postgis": 5432, "mysql": 3306, "mariadb": 3306,
    "redis": 6379, "valkey": 6379, "keydb": 6379, "mongo": 27017, "rabbitmq": 5672, "memcached": 11211, "meilisearch": 7700,
    "typesense": 8108, "clickhouse-server": 8123, "elasticsearch": 9200, "opensearch": 9200, "minio": 9000, "nats": 4222,
    "immich-machine-learning": 3003,
}
_ANY_USER = {"postgres", "pgvector", "mysql", "mariadb", "redis", "valkey", "mongo", "memcached", "meilisearch", "rabbitmq"}
_HOST_KEY_RE = re.compile(r"(?:HOST|HOSTNAME|SERVER|URL|URI|DSN|ADDR|ADDRESS|ENDPOINT|UPSTREAM|BACKEND|BROKER|TARGET)S?$", re.IGNORECASE)
# For images that start as root. They keep the rights to prepare their folders and to change user, as in the catalog
_ROOT_CAP_DROP = ["AUDIT_WRITE", "FSETID", "MKNOD", "NET_RAW", "SETFCAP", "SETPCAP", "SYS_CHROOT"]

Inspector = Callable[[str], "dict[str, Any]"]


# --------------------------------------------------------------------------- reading the file and its .env


def read_env_file(path: Path) -> dict[str, str]:
    """`KEY=value` lines the way compose reads them."""
    if path.stat().st_size > MAX_ENV_BYTES:
        raise ComposeError(f"{path.name} is larger than {MAX_ENV_BYTES // 1024} KB")
    return parse_env_text(path.read_text(encoding="utf-8"))


def parse_env_text(text: str) -> dict[str, str]:
    """What `read_env_file` finds in the file, for text that comes from elsewhere."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        match = _ENV_LINE_RE.fullmatch(line)
        if not match or line.lstrip().startswith("#"):
            continue
        value = match.group(2).strip()
        if value[:1] in {'"', "'"} and value[1:].find(value[0]) >= 0:
            value = value[1:value.index(value[0], 1)]
        else:
            value = re.split(r"\s#", value, maxsplit=1)[0].rstrip()
        out[match.group(1)] = value
    return out


class _Room:
    """How much text `${VARIABLES}` may still write, so that a small file cannot unfold into a huge one."""

    def __init__(self) -> None:
        self.left = MAX_UNFOLDED_CHARS

    def take(self, text: str) -> str:
        self.left -= len(text)
        if self.left < 0:
            raise ComposeError(f"with its variables filled in, the file has more than {MAX_UNFOLDED_CHARS // 1024} KB of settings")
        return text


def _fill(value: Any, variables: Mapping[str, str], room: _Room) -> Any:
    """Replace `${VAR}` everywhere in a parsed compose file; names without a value stay for the converter to report."""
    if isinstance(value, dict):
        return {k: _fill(v, variables, room) for k, v in value.items()}
    if isinstance(value, list):
        return [_fill(v, variables, room) for v in value]
    if not isinstance(value, str) or "$" not in value:
        return value
    room.take(value)

    def one(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(4)
        if name is None:
            return "$$"
        op, other = match.group(2) or "", match.group(3) or ""
        have = name in variables and (variables[name] != "" or not op.startswith(":"))
        if op.endswith("+"):
            return other if have else ""
        if have:
            return room.take(variables[name])
        return other if op.endswith("-") else match.group(0)

    return _VAR_RE.sub(one, value)


def _inside(base: Path, name: str) -> Path | None:
    """`base/name` when it stays inside `base`: a downloaded compose file must not read files elsewhere."""
    path = (base / name).resolve()
    return path if path.is_relative_to(base.resolve()) else None


def load_settings(compose: dict[str, Any], base: Path | None, env: Mapping[str, str] | None = None,
                  missing: list[str] | None = None) -> dict[str, Any]:
    """The compose file with `.env`, `env_file:` and `${VARIABLES}` filled in, and every environment as a map.

    Without `base` no file is opened: `env` is the content of `.env` then. An `env_file` that is not at hand is an
    error, or with `missing` it is listed there."""
    variables: dict[str, str] = dict(env or {})
    if base is not None and (base / ".env").is_file():
        variables = read_env_file(base / ".env")
    room = _Room()
    out = _fill(compose, variables, room)
    for name, svc in out["services"].items():
        check_service(name, svc)
        own: dict[str, Any] = {}
        files = svc.pop("env_file", None) or []
        for item in files if isinstance(files, list) else [files]:
            entry = str(item.get("path") if isinstance(item, dict) else item)
            if base is None and env and entry.removeprefix("./") == ".env":
                own.update(_fill(env, variables, room))
                continue
            path = _inside(base, entry) if base is not None else None
            if path is None or not path.is_file():
                if isinstance(item, dict) and item.get("required") is False:
                    continue
                if missing is not None:
                    missing.append(f"{name}: {entry}")
                    continue
                raise ComposeError(f"{name}: env_file {entry} was not found next to the compose file")
            own.update(_fill(read_env_file(path), variables, room))
        raw = svc.get("environment") or {}
        if isinstance(raw, list):
            raw = {k: (v if sep else None) for k, sep, v in (str(i).partition("=") for i in raw)}
        for key, value in raw.items():
            if value is None:
                if key in variables:
                    own[key] = variables[key]
                continue
            own[key] = value
        svc["environment"] = own
    return out


# --------------------------------------------------------------------------- how the parts depend on each other


def _commands(svc: Mapping[str, Any]) -> list[str]:
    parts: list[str] = []
    for key in ("command", "entrypoint"):
        raw = svc.get(key)
        parts.extend(map(str, raw if isinstance(raw, list) else str(raw).split() if raw else []))
    return parts


def _text(svc: Mapping[str, Any]) -> list[tuple[str, bool]]:
    """Everything in the settings that may hold an address, and whether a bare name in it means one."""
    env = svc.get("environment") or {}
    return [(str(v), bool(_HOST_KEY_RE.search(k))) for k, v in env.items()] + [(c, True) for c in _commands(svc)]


def _mentions(text: str, bare: bool, name: str) -> set[int | None]:
    """Ports with which `text` addresses the service `name`; None for a mention without a port.

    A bare name only counts where an address belongs (`bare`): POSTGRES_DB=n8n names a database, not a host."""
    found: set[int | None] = set()
    for match in re.finditer(rf"(?<![\w.-]){re.escape(name)}:([0-9]{{1,5}})(?![\w])", text):
        found.add(int(match.group(1)))
    if (bare and text == name) or re.search(rf"(?:://(?:[^/@\s]*@)?|[,;]){re.escape(name)}(?=$|[/?,;])", text):
        found.add(None)
    return found


def _depends(svc: Mapping[str, Any]) -> list[str]:
    raw = svc.get("depends_on") or []
    return [str(d) for d in raw]


def _image_name(image: str) -> str:
    return image.split("@")[0].rsplit("/", 1)[-1].split(":")[0].lower()


def _known_port(image: str) -> int | None:
    name = _image_name(image)
    return _KNOWN.get(name) or next((port for key, port in _KNOWN.items() if re.search(rf"(?:^|[-_]){key}(?:$|[-_])", name)), None)


def _declared_ports(svc: Mapping[str, Any]) -> set[int]:
    found: set[int] = set()
    for raw in [*(svc.get("ports") or []), *(svc.get("expose") or [])]:
        target = raw.get("target") if isinstance(raw, dict) else str(raw).split("/")[0].rsplit(":", 1)[-1]
        if str(target).isdigit():
            found.add(int(str(target)))
    return found


def _order(services: Mapping[str, Any], links: dict[str, set[str]]) -> tuple[list[str], list[tuple[str, str]]]:
    """Start order: what others need comes first, pages for people last. Returns it and the links that point backwards."""
    order: list[str] = []
    left = list(services)
    while left:
        ready = [n for n in left if not (links[n] & set(left) - {n})]
        # Two parts that need each other: start with the one that fewer others wait for being late
        pick = ready or [min(left, key=lambda n: (len(links[n] & set(left)), left.index(n)))]
        pick.sort(key=lambda n: (bool(services[n].get("ports")), left.index(n)))
        order.append(pick[0])
        left.remove(pick[0])
    late = [(n, dep) for i, n in enumerate(order) for dep in sorted(links[n]) if dep in order[i + 1:]]
    return order, late


# --------------------------------------------------------------------------- folders


_FILE_RE = re.compile(r"\.(?:sh|conf|cfg|cnf|ini|toml|ya?ml|json|xml|env|sql|txt|pem|crt|cer|key|js|py|lua|properties|template)$", re.IGNORECASE)


def _volume(raw: Any) -> tuple[str, str, bool]:
    if isinstance(raw, dict):
        return str(raw.get("source") or ""), str(raw.get("target") or ""), bool(raw.get("read_only"))
    parts = str(raw).split(":")
    if len(parts) == 1:
        return "", parts[0], False
    return parts[0], parts[1], len(parts) > 2 and "ro" in parts[2].split(",")


def _folder_problems(services: Mapping[str, Any]) -> tuple[dict[str, list[str]], list[str]]:
    """Folders used by several parts, and single files that would have to be copied to the phones."""
    users: dict[str, list[str]] = {}
    files: list[str] = []
    for name, svc in services.items():
        for raw in svc.get("volumes") or []:
            source, target, _ro = _volume(raw)
            if not source or source in {"/etc/localtime", "/etc/timezone"}:
                continue
            if source.startswith((".", "/", "~")) and _FILE_RE.search(source) and _FILE_RE.search(target):
                files.append(f"{name}: {source}")
            elif name not in users.setdefault(source.rstrip("/"), []):
                users[source.rstrip("/")].append(name)
    return {folder: names for folder, names in users.items() if len(names) > 1}, files


# --------------------------------------------------------------------------- the split


def _slug(text: str) -> str:
    return re.sub(r"-{2,}", "-", re.sub(r"[^a-z0-9]+", "-", text.lower())).strip("-")


def _secret_values(services: Mapping[str, Any], results: Mapping[str, dict[str, Any]]) -> dict[str, str]:
    """Literal passwords of the file and the placeholder that replaced each of them."""
    out: dict[str, str] = {}
    for name, result in results.items():
        literal = dict(_env_pairs(services[name]))
        for key, ref in result["secrets"].items():
            value = literal.get(key, "")
            if value and not SECRET_REF_RE.fullmatch(value):
                out[value] = ref
    return out


def _with_secrets(key: str, value: str, literals: Mapping[str, str]) -> str:
    """Put generated passwords into `value` where the file's own ones stood: alone, or as the password in an address."""
    if value in literals:  # a user name can have the same text as the password
        return literals[value] if _SECRET_KEY_RE.search(key) and not _NOT_SECRET_KEY_RE.search(key) else value

    def one(match: re.Match[str]) -> str:
        return match.group(1) + literals.get(match.group(2), match.group(2)) + "@"

    value = re.sub(r"(://[^/:@\s]*:)([^/@\s]+)@", one, value)
    return re.sub(r"(?i)(\b(?:password|pwd)=)([^&;\s]+)", lambda m: m.group(1) + literals.get(m.group(2), m.group(2)), value)


def _inspect_all(inspect: Inspector | None, images: list[str]) -> dict[str, Future[dict[str, Any]]]:
    """Ask the registries about each image once, a few at a time. Each answer or error is in its future."""
    wanted = [i for i in dict.fromkeys(images) if i]
    if inspect is None or not wanted:
        return {}
    with ThreadPoolExecutor(max_workers=min(4, len(wanted))) as pool:
        return {image: pool.submit(inspect, image) for image in wanted}


def split_compose(
    compose: dict[str, Any],
    *,
    name: str,
    base: Path | None = None,
    env: Mapping[str, str] | None = None,
    category: str = DEFAULT_CATEGORY,
    scale: Mapping[str, int] | None = None,
    ports: Mapping[str, int] | None = None,
    memory: Mapping[str, int] | None = None,
    settings: Mapping[str, Mapping[str, str]] | None = None,
    skip: tuple[str, ...] = (),
    own_folders: bool = False,
    skip_files: bool = False,
    apps_dir: Path | str | None = None,
    inspect: Inspector | None = None,
    members: Sequence[str] | None = None,
) -> dict[str, Any]:
    """One profile per compose service, wired together in a template that spreads them over the phones.

    `base` is the folder of the file, where `.env` and `env_file:` are read. Without it nothing is read from disk:
    `env` holds the variables, and files the compose file names are only reported.
    `members` are the addresses of the cluster. Ports the file does not publish under `ports:` then take
    connections from them only: many such parts, like Redis, have no password.
    """
    app = _slug(name)[:32].strip("-")
    if not app:
        raise ComposeError("give the app a name with --name")
    missing: list[str] | None = [] if base is None else None
    compose = load_settings(copy.deepcopy(compose), base, env, missing)
    services: dict[str, Any] = {str(k): v for k, v in compose["services"].items()}
    unknown = [s for s in (*skip, *(scale or {}), *(ports or {}), *(memory or {}), *(settings or {})) if s not in services]
    if unknown:
        raise ComposeError(f"no service named {', '.join(unknown)} (found: {', '.join(services)})")
    services = {k: v for k, v in services.items() if k not in skip}
    for part, extra in (settings or {}).items():
        if part in services:
            services[part]["environment"] = {**services[part]["environment"], **extra}
    if not services:
        raise ComposeError("no service is left")
    if len(services) > MAX_PARTS:  # before each part is compared with every other one and the registries are asked
        raise ComposeError(f"{len(services)} parts are more than a template can hold ({MAX_PARTS})")
    warnings: list[str] = []
    notes: list[str] = []
    for item in missing or []:
        if item.split(":")[0] not in skip:
            warnings.append(f"{item} was not read, so its settings are missing. Add its lines to the .env text or under environment:")

    # --- what the registries say
    images: dict[str, dict[str, Any]] = {}
    wrong_arch: list[str] = []
    asked = _inspect_all(inspect, [str(svc.get("image") or "") for svc in services.values()])
    for svc_name, svc in services.items():
        image = str(svc.get("image") or "")
        if image not in asked:
            continue
        try:
            images[svc_name] = asked[image].result()
        except Exception as exc:  # noqa: BLE001 - a private or unreachable registry must not stop the conversion
            warnings.append(f"{svc_name}: could not check {image}: {exc}")
            continue
        if not images[svc_name].get("arm64"):
            wrong_arch.append(f"{svc_name} ({image})")
    notes.append("check that you trust where these images come from: "
                 + ", ".join(sorted({str(s.get("image")) for s in services.values() if s.get("image")})))
    if wrong_arch:
        raise ComposeError("phones are ARM64, and these images are not made for it: " + ", ".join(wrong_arch))

    # --- folders and files
    shared, files = _folder_problems(services)
    problems: list[str] = []
    if shared and not own_folders:
        listed = "; ".join(f"{folder} ({', '.join(users)})" for folder, users in shared.items())
        problems.append(f"these parts work in one common folder, which two phones cannot do: {listed}. If they do not really "
                        "exchange files there, --own-folders gives each part its own")
    if files and not skip_files:
        problems.append(f"these single files from your computer are not on the phones: {'; '.join(files)}. If the app also works "
                        "without them, --skip-files leaves them out")
    if problems:
        raise ComposeError("not split:\n  - " + "\n  - ".join(problems))
    for folder, users in shared.items():
        warnings.append(f"{', '.join(users)}: each has its own copy of {folder}, so files written by one are not seen by the others")
    if files:
        warnings.append(f"left out: {'; '.join(files)}")

    # --- who talks to whom, and on which ports
    needs: dict[str, dict[str, set[int]]] = {}
    links: dict[str, set[str]] = {}
    for a, svc in services.items():
        needs[a] = {}
        links[a] = {d for d in _depends(svc) if d in services and d != a}
        for b in services:
            if a == b:
                continue
            hits = {port for text, bare in _text(svc) for port in _mentions(text, bare, b)}
            if hits:
                links[a].add(b)
                needs[a][b] = {p for p in hits if p}
    order, late = _order(services, links)
    for a, b in late:
        warnings.append(f"{a} and {b} each want the other's address; {a} starts first and does not get {b}'s")
        links[a].discard(b)

    wanted_ports: dict[str, list[int]] = {}
    guessed: set[tuple[str, int]] = set()  # ports only the image names, and nobody is known to use
    add_ports = dict(ports or {})
    for b, svc in services.items():
        asked = {p for a in services if a != b for p in needs[a].get(b, set())}
        ports = _declared_ports(svc) | asked | ({add_ports[b]} if b in add_ports else set())
        if not ports:
            known = _known_port(str(svc.get("image") or ""))
            ports = {known} if known else set((images.get(b) or {}).get("ports") or [])
            if not any(b in links[a] for a in services):
                guessed |= {(b, p) for p in ports}
            if not ports and not _commands(svc):
                notes.append(f"{b}: neither the file nor its image names a port. If other parts talk to it, add --port {b}=NUMBER")
        wanted_ports[b] = sorted(ports)

    # --- one profile per part
    names = {svc: (app if len(services) == 1 else f"{app}-{_slug(svc.removeprefix(app)) or 'app'}"[:48].strip("-")) for svc in services}
    if len(set(names.values())) != len(names):
        raise ComposeError("two services get the same name; rename one of them in the compose file")
    results: dict[str, dict[str, Any]] = {}
    taken_ports: set[int] = set()
    catalog_ports = collect_used_ports(apps_dir)
    moved: dict[tuple[str, int], bool] = {}
    for svc_name in order:
        svc = copy.deepcopy(services[svc_name])
        if files:
            svc["volumes"] = [v for v in svc.get("volumes") or []
                              if not (_FILE_RE.search(_volume(v)[0]) and _FILE_RE.search(_volume(v)[1]))]
        declared = _declared_ports(svc)
        svc["expose"] = [*(svc.get("expose") or []), *(str(p) for p in wanted_ports[svc_name] if p not in declared)]
        try:
            result = convert_compose_service({**compose, "services": {**services, svc_name: svc}}, service=svc_name, name=names[svc_name],
                                             category=category, apps_dir=apps_dir, own_settings=(settings or {}).get(svc_name, {}), group=app)
        except ComposeError as exc:
            raise ComposeError(f"{exc}\n(leave this part out with --skip {svc_name}, if the app can do without it)") from exc
        profile = result["profile"]
        for_people = _declared_ports({"ports": services[svc_name].get("ports")})
        kept: list[dict[str, Any]] = []
        for port in profile["ports"]:
            number = int(port["internal"])
            if number not in for_people and number >= 1024 and number not in RESERVED_CORE_PORTS and number not in taken_ports:
                port["expose"] = number
            elif (svc_name, number) in guessed:
                continue
            elif int(port["expose"]) in taken_ports and port["proto"] == "tcp":
                port["expose"] = next(p for p in range(8100, 9000) if p not in taken_ports and p not in catalog_ports)
            taken_ports.add(int(port["expose"]))
            moved[svc_name, number] = int(port["expose"]) != number
            if members and number not in for_people:
                port["allow_from"] = ["127.0.0.1", "::1", *members]
            kept.append(port)
        profile["ports"] = kept
        if not kept:
            profile.pop("healthcheck", None)
        if memory and svc_name in memory:
            profile["min_ram_mb"] = max(64, min(int(memory[svc_name]), 65536))
            profile["max_ram_mb"] = max(profile["min_ram_mb"], profile["max_ram_mb"])
        docker = profile["adapters"]["tier3_docker"]
        _choose_user(docker, _image_name(str(svc.get("image"))), images.get(svc_name), notes, names[svc_name])
        if docker.get("run_as_worker_user") and "HOME" not in profile["env_defaults"]:
            # This user is unknown inside the image, so programs would take / for their home folder
            homes = [m.group(0) for m in (re.match(r"/(?:home/[\w.-]+|root)(?=/|$)", v["container"]) for v in docker.get("mounts") or []) if m]
            home = homes[0] if homes else str((images.get(svc_name) or {}).get("home") or "")
            if home:
                profile["env_defaults"]["HOME"] = home
                cache = f"{home}/.cache"  # the home folder belongs to the image's own user
                if not any(v["container"].startswith(cache) for v in docker.get("mounts") or []):
                    docker["tmpfs"] = [*(docker.get("tmpfs") or []), f"{cache}:rw,nosuid,nodev,size=128m"]
        results[svc_name] = result

    # --- passwords and addresses inside the settings
    literals = _secret_values(services, results)
    in_commands = {v for v in literals for svc in services.values() for t in _commands(svc) if v in t}
    if in_commands:
        warnings.append("a password is also written in a command, where no generated one can go; it stays as it is in the file")
    relabel = {ref: "{{secret:" + f"{app}-{hashlib.sha256(ref.encode()).hexdigest()[:12]}" + "}}" for ref in literals.values() if "secret:compose-" in ref}
    refs = {value: relabel.get(ref, ref) for value, ref in literals.items() if value not in in_commands}
    steps: list[dict[str, Any]] = []
    for svc_name in order:
        result = results[svc_name]
        profile = result["profile"]
        original = dict(_env_pairs(services[svc_name]))
        step_env: dict[str, str] = {}
        for key, value in profile["env_defaults"].items():
            literal = original.get(key, "")
            if SECRET_REF_RE.fullmatch(value):
                text = literal if literal in in_commands else refs.get(literal, value)
            else:
                text = _with_secrets(key, value, refs)
            profile["env_defaults"][key] = text
            linked = text
            for other in links[svc_name]:
                linked = _rewrite(linked, other, names[other], results[other]["profile"]["ports"], moved)
            if linked != text:
                step_env[key] = linked
        for other in sorted(links[svc_name]):
            if results[other]["profile"]["ports"]:
                step_env.setdefault(HOSTS_ENV, "")
                step_env[HOSTS_ENV] = (step_env[HOSTS_ENV] + f" {other}={{{{service:{names[other]}:host}}}}").strip()
        # Names nobody mentions may still be built into the image (not into a database, though)
        for other in order[:order.index(svc_name)] if _known_port(str(services[svc_name].get("image") or "")) is None else []:
            if other not in links[svc_name] and results[other]["profile"]["ports"] and not services[other].get("ports"):
                step_env[HOSTS_ENV] = (step_env.get(HOSTS_ENV, "") + f" {other}={{{{service:{names[other]}:host}}}}").strip()
        waits = [names[o] for o in sorted(links[svc_name]) if any(p["proto"] == "tcp" for p in results[o]["profile"]["ports"])]
        profile["tags"] = [t for t in dict.fromkeys([app, "custom", "split"]) if t]
        profile["hardware_notes"] = f"One part of {app}, split over phones by pc apps split. Deploy the whole app: pc apps deploy {app}-stack"[:240]
        copies = _copies(svc_name, services[svc_name], scale or {}, profile, warnings)
        if copies > 1 and any(svc_name in links[a] for a in services):
            users = ", ".join(a for a in services if svc_name in links[a])
            warnings.append(f"{svc_name}: {users} only knows its first copy. If every copy needs {users}, the others will not work properly")
        for number in range(1, copies + 1):
            part = copy.deepcopy(profile)
            if number > 1:
                part["name"] = f"{profile['name'][:45]}-{number}"
                part["persistent_dir"] = part["name"]
                for port in part["ports"]:  # two copies may end up on one phone
                    port["expose"] = next(p for p in range(8100, 9000) if p not in taken_ports and p not in catalog_ports)
                    taken_ports.add(port["expose"])
            steps.append({"app": part["name"], "env": dict(step_env), "node": None, "tier": None,
                          **({"depends_on_health": waits} if waits else {}), "_profile": part, "_pinned": result["pinned"], "_service": svc_name})
        for text in result["warnings"]:
            if not re.search(r"^ports: \d+ is already used|Exposes network port|pulls external image|custom container command", text):
                warnings.append(f"{svc_name}: {text}")
        for text in result["notes"]:
            if re.search(r"comes from your shell|takes its value from your shell|compose secrets", text):
                notes.append(f"{svc_name}: {text}")
        for (part_name, port), changed in moved.items():
            if changed and part_name == svc_name and any(svc_name in links[a] and port not in needs[a].get(svc_name, set()) for a in services):
                notes.append(f"{svc_name}: port {port} is reached on {next(p['expose'] for p in profile['ports'] if p['internal'] == port)}; "
                             "an app that has the old number built in needs a setting for it")
    if len(steps) > MAX_PARTS:
        raise ComposeError(f"{len(steps)} parts are more than a template can hold ({MAX_PARTS})")

    profiles = [s.pop("_profile") for s in steps]
    unpinned = [p["name"] for s, p in zip(steps, profiles) if not s.pop("_pinned")]
    services_of = {p["name"]: s.pop("_service") for s, p in zip(steps, profiles)}
    total, largest = sum(p["min_ram_mb"] for p in profiles), max(profiles, key=lambda p: p["min_ram_mb"])
    stack = {
        "name": f"{app}-stack", "type": "stack", "category": category, "tags": [app[:32], "custom", "split", "stack"],
        "description": f"{app} split over phones: {', '.join(p['name'].removeprefix(app + '-') for p in profiles)}"[:300],
        "hardware_notes": f"{len(profiles)} parts, {total} MB in total; the largest needs {largest['min_ram_mb']} MB. "
                          "Each part goes to its own phone, the largest to the strongest.",
        "spread": True, "services": steps,
    }
    inner = [p["name"] for p in profiles if any(port.get("allow_from") for port in p["ports"])]
    if inner:
        notes.append(f"Only this cluster can connect to {', '.join(inner)}. If you add a phone or one gets a new address, "
                     "run this again with --overwrite")
    from .apps import validate_profile

    return {"name": app, "stack": validate_profile(stack), "profiles": [validate_profile(p) for p in profiles], "unpinned": unpinned,
            "warnings": list(dict.fromkeys(warnings)), "notes": list(dict.fromkeys(notes)), "total_mb": total,
            "services": services_of}


def _choose_user(docker: dict[str, Any], image: str, info: Mapping[str, Any] | None, notes: list[str], name: str) -> None:
    """The user a part runs as: the worker's own where the image allows it, else root with only what it takes to step down."""
    if docker.get("run_as_worker_user"):
        return
    user = str((info or {}).get("user") or "").split(":")[0]
    if any(re.search(rf"(?:^|[-_]){key}(?:$|[-_])", image) for key in _ANY_USER) or user not in {"", "0", "root"}:
        docker["run_as_worker_user"] = True
        return
    docker["cap_drop"] = list(_ROOT_CAP_DROP)
    notes.append(f"{name}: starts as root inside its container, because its image is made that way")


def _copies(name: str, svc: Mapping[str, Any], scale: Mapping[str, int], profile: Mapping[str, Any], warnings: list[str]) -> int:
    raw = scale.get(name, (svc.get("deploy") or {}).get("replicas") or svc.get("scale") or 1)
    try:
        count = max(1, min(MAX_COPIES, int(raw)))
    except (TypeError, ValueError, OverflowError):
        count = 1
    if count > 1 and svc.get("ports"):
        warnings.append(f"{name}: only one copy, because people open it on a fixed port")
        return 1
    return count


def _rewrite(text: str, service: str, part: str, ports: list[dict[str, Any]], moved: Mapping[tuple[str, int], bool]) -> str:
    """Point an address of `service` at the port the part really has, where the number could not be kept."""
    def with_port(match: re.Match[str]) -> str:
        port = int(match.group(1))
        return f"{{{{service:{part}:{port}}}}}" if moved.get((service, port)) else match.group(0)

    text = re.sub(rf"(?<![\w.-]){re.escape(service)}:([0-9]{{1,5}})(?!\w)", with_port, text)
    if any(p["internal"] == 80 for p in ports) and moved.get((service, 80)):  # http://web/ means port 80
        text = re.sub(rf"(?<=http://){re.escape(service)}(?=$|[/?])", f"{{{{service:{part}:80}}}}", text)
    return text


# --------------------------------------------------------------------------- saving


def write_split(plan: Mapping[str, Any], *, apps_dir: Path | str | None = None, overwrite: bool = False, allow_latest: bool = False) -> list[Path]:
    """Save every part and the template (`stack` may be None) to apps/custom/, or nothing at all."""
    if plan["unpinned"] and not allow_latest:
        raise ComposeError("not saved: pin a version for the image of " + ", ".join(plan["unpinned"])
                           + " (such as app:1.2.3), or pass --allow-latest")
    base = _resolve_apps_dir(apps_dir)
    stack = plan["stack"]
    everything = [*plan["profiles"], *([stack] if stack else [])]
    for profile in everything:
        custom, builtin = base / "custom" / f"{profile['name']}.json", base / f"{profile['name']}.json"
        if builtin.exists() or (custom.exists() and not overwrite):
            raise FileExistsError(f"a profile named '{profile['name']}' exists already; pick another --name"
                                  + ("" if builtin.exists() else " or pass --overwrite"))
    paths = [base / "custom" / f"{p['name']}.json" for p in everything]
    before = {path: path.read_text(encoding="utf-8") if path.exists() else None for path in paths}
    try:
        for p in plan["profiles"]:
            write_imported_profile({"name": p["name"], "profile": p, "pinned": True}, apps_dir=apps_dir, overwrite=overwrite)
        if stack:
            _atomic_write_profile(base / "custom", paths[-1], json.dumps(stack, indent=2) + "\n")
    except Exception:
        for path in sorted(paths, key=lambda path: before[path] is not None):  # new files first: a full disk needs the room
            old = before[path]
            try:
                if old is None:
                    path.unlink(missing_ok=True)
                elif path.read_text(encoding="utf-8") != old:
                    _atomic_write_profile(base / "custom", path, old)
            except (OSError, ValueError) as exc:
                LOG.warning("Could not put back %s: %s", path, exc)
        raise
    return paths


__all__ = ["load_settings", "parse_env_text", "read_env_file", "split_compose", "write_split"]
