"""The two split dialogs of the dashboard: preview a plan, then start exactly that plan.

`app_split` and `model_split` do the work, the same way as for `pc apps split`. This module adds what a web page needs:

- A preview is kept here for a while under a random `plan_id`. The page sends only this id to confirm, so what starts is
  what was shown, and the model header or the image registries are not asked twice.
- On confirm the phones are asked again. When a part no longer fits where the preview put it, nothing starts and a new
  plan comes back.
- No answer holds a password: parts are summarised, and values from the file and the `.env` text are cut out of messages.

No file is read because of what a compose file says, and only public addresses are contacted.
"""

from __future__ import annotations

import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from http import HTTPStatus
from types import SimpleNamespace
from typing import Any

from .app_browser import app_credentials
from .app_split import MAX_ENV_BYTES, parse_env_text, split_compose, write_split
from .appsecrets import SECRET_REF_RE
from .apps import AppManager
from .auth import build_public_https_opener
from .compose_import import _NOT_SECRET_KEY_RE, _SECRET_KEY_RE, MAX_COMPOSE_BYTES, ComposeError, _env_pairs, parse_compose
from .config import validate_app_name
from .image_info import inspect_image
from .model_split import (
    MIB, download_source, host_addresses, model_app_name, model_apps, phones_from_snapshots, plan_model_split, plan_still_fits, read_gguf_info,
)
from .pin_updates import HttpClient, _NoRedirect
from .service_refs import SERVICE_REF_RE

MODES = ("preview", "save", "deploy")
_KEEP_SEC = 30 * 60
_KEEP_PLANS = 6
_REGISTRY_LIMIT_SEC = 45.0  # for all images of one file together

# What the messages for `pc apps split` say, in the words of the dialog
_WORDS: tuple[tuple[str, str], ...] = (
    (r"If they do not really exchange files there, --own-folders gives each part its own",
     "If they do not really exchange files there, choose 'Give each part its own folder'"),
    (r"If the app also works without them, --skip-files leaves them out", "If the app also works without them, choose 'Leave these files out'"),
    (r"\(leave this part out with --skip \S+, if the app can do without it\)", "If the app can do without this part, leave it out."),
    (r"--port \S+=NUMBER", "it under expose: in the file"),
    (r"give the app a name with --name", "give the app a name"),
    (r"run this again with --overwrite", "split it again"),
    (r"set it with --env\s+\S+=\.\.\. at deploy time", "add it to the .env text"),
    (r"set it with --env at deploy time", "add it to the .env text"),
    (r"add it with --sha256", "add it below"),
)
# Messages that repeat a piece of the file; it may be a password
_REPEATS_RE = re.compile(r"(?s)(?:, got|(could not read|cannot read|cannot split [\w-]+)) (?:'.*'|\".*\")")


class PlanRefused(ValueError):
    """An answer with a status other than 200. `extra` goes into the JSON next to `error`."""

    def __init__(self, message: str, status: HTTPStatus = HTTPStatus.BAD_REQUEST, **extra: Any) -> None:
        super().__init__(message)
        self.status, self.extra = status, extra


@dataclass
class _Plan:
    kind: str
    name: str
    apps: dict[str, Any] | None  # what `write_split` takes
    answer: dict[str, Any]
    placement: dict[str, str] = field(default_factory=dict)  # part -> phone, for parts that do not run yet
    node: str | None = None  # the phone of a model that needs only one
    hosts: list[str] = field(default_factory=list)  # the cluster's addresses the parts let in
    source: dict[str, Any] = field(default_factory=dict)  # of a model: enough to plan again
    born: float = 0.0
    busy: bool = False
    saved: bool = False


def _dialog_words(text: str) -> str:
    for pattern, words in _WORDS:
        text = re.sub(pattern, words, text, flags=re.IGNORECASE)
    return text


def _hidden_values(compose: Mapping[str, Any], env: Mapping[str, str]) -> list[str]:
    """Everything in the input that may be a password, longest first."""
    pairs = list(env.items())
    services = compose.get("services") or {}
    for svc in services.values():
        pairs.extend(_env_pairs(svc))
    # A password that is also the name of a part or an image ("postgres") would only make the texts unreadable
    names = " ".join([*map(str, services), *(str(s.get("image")) for s in services.values() if isinstance(s, dict))])
    found: set[str] = set()
    for key, raw in pairs:
        value = str(raw)
        if _SECRET_KEY_RE.search(str(key)) and not _NOT_SECRET_KEY_RE.search(str(key)) and not SECRET_REF_RE.fullmatch(value):
            found.add(value)
        found.update(m.group(1) for m in re.finditer(r"://[^/:@\s]*:([^/@\s]+)@", value))
        found.update(m.group(1) for m in re.finditer(r"(?i)\b(?:password|passwd|pwd|token|secret)=([^&;\s]+)", value))
    return sorted((v for v in found if len(v) > 2 and not v.startswith("$") and v not in names), key=len, reverse=True)


def _without(text: str, hidden: Iterable[str]) -> str:
    for value in hidden:
        text = text.replace(value, "(hidden)")
    return text


class _WithDrafts:
    """The app catalog as it will be once the plan is saved."""

    def __init__(self, catalog: Any, apps: Mapping[str, Any], placement: Mapping[str, str] | None = None) -> None:
        self._catalog = catalog
        self._own = {p["name"]: p for p in apps["profiles"]}
        stack = apps["stack"]
        if stack:
            steps = [{**s, "node": s.get("node") or (placement or {}).get(s["app"])} for s in stack["services"]]
            self._own[stack["name"]] = {**stack, "services": steps}

    def get_profile(self, name: str) -> dict[str, Any]:
        return self._own.get(name) or self._catalog.get_profile(name)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._catalog, name)


def _public_inspector() -> Callable[[str], dict[str, Any]]:
    http = HttpClient(opener=build_public_https_opener(_NoRedirect(), limit_sec=_REGISTRY_LIMIT_SEC))
    return lambda image: inspect_image(image, http)


def _free_mb(snap: Any) -> int | None:
    health = snap.health if isinstance(snap.health, dict) else {}
    if not snap.online or not health.get("mem_available_mb"):
        return None
    return max(0, int(health["mem_available_mb"]) - int(health.get("ram_reserved_mb") or 0))


class SplitPlans:
    """The plans people look at right now. One per dashboard server."""

    def __init__(self) -> None:
        self._plans: OrderedDict[str, _Plan] = OrderedDict()
        self._lock = threading.Lock()

    # ----------------------------------------------------------------- requests

    def handle(self, kind: str, body: Mapping[str, Any], *, controller: Any, phones: Callable[[], list[Any]],
               config_path: Any = None, deploy: Callable[..., dict[str, Any]]) -> dict[str, Any]:
        """The JSON answer for `/api/apps/split-<kind>`; `PlanRefused` for anything but success."""
        mode = body.get("mode", "preview")
        if mode not in MODES:
            raise PlanRefused("mode must be preview, save or deploy")
        if mode == "preview":
            preview = self._preview_compose if kind == "compose" else self._preview_model
            return self._keep(preview(body, controller, phones(), config_path))
        flags = {}
        for key in ("overwrite", "allow_latest"):
            flags[key] = body.get(key, False)
            if not isinstance(flags[key], bool):
                raise PlanRefused(f"{key} must be true or false")
        plan_id = body.get("plan_id")
        if not isinstance(plan_id, str) or not plan_id:
            raise PlanRefused("Look at the plan first, then confirm it.")
        with self._lock:
            self._forget_old()
            plan = self._plans.get(plan_id)
            if plan is None or plan.kind != kind:
                raise PlanRefused("This plan is not known any more. Preview it again.", HTTPStatus.CONFLICT, code="plan_unknown")
            if plan.busy:
                raise PlanRefused("This is being started already.", HTTPStatus.CONFLICT, code="busy")
            plan.busy = True
        try:
            answer = self._confirm(plan, mode, flags, controller, phones(), config_path, deploy)
        except BaseException:
            with self._lock:
                plan.busy = False
            raise
        with self._lock:
            plan.busy = False
            if answer["ok"]:
                self._plans.pop(plan_id, None)
        return answer

    def _forget_old(self) -> None:
        limit = time.monotonic() - _KEEP_SEC
        for key in [k for k, p in self._plans.items() if p.born < limit and not p.busy]:
            del self._plans[key]
        for key in [k for k, p in self._plans.items() if not p.busy][:-_KEEP_PLANS or None]:
            del self._plans[key]

    def _keep(self, plan: _Plan) -> dict[str, Any]:
        if plan.apps is None:
            return plan.answer
        plan.born = time.monotonic()
        plan_id = secrets.token_urlsafe(18)
        with self._lock:
            self._plans[plan_id] = plan
            self._forget_old()
        return {**plan.answer, "plan_id": plan_id}

    # ----------------------------------------------------------------- previews

    def _preview_compose(self, body: Mapping[str, Any], controller: Any, phones: list[Any], config_path: Any) -> _Plan:
        text, env_text, name = body.get("compose"), body.get("env", ""), body.get("name", "")
        memory, skip = body.get("memory", {}), body.get("skip", [])
        if not isinstance(text, str) or not text.strip():
            raise PlanRefused("Paste the compose file first.")
        if not isinstance(env_text, str) or not isinstance(name, str):
            raise PlanRefused("env and name must be text")
        if len(text.encode("utf-8")) > MAX_COMPOSE_BYTES or len(env_text.encode("utf-8")) > MAX_ENV_BYTES:
            raise PlanRefused(f"The compose file may have {MAX_COMPOSE_BYTES // 1024} KB and the .env text {MAX_ENV_BYTES // 1024} KB.",
                              HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
        if not isinstance(skip, list) or len(skip) > 256 or any(not isinstance(s, str) for s in skip):
            raise PlanRefused("skip must be a list of part names")
        if not isinstance(memory, dict) or any(isinstance(v, bool) or not isinstance(v, int) or not 64 <= v <= 65536 for v in memory.values()):
            raise PlanRefused("The memory of a part must be a whole number from 64 to 65536 MB.")
        options = {key: body.get(key, False) for key in ("own_folders", "skip_files")}
        if any(not isinstance(v, bool) for v in options.values()):
            raise PlanRefused("own_folders and skip_files must be true or false")

        env = parse_env_text(env_text)
        hosts = controller.cluster_hosts()
        services: list[str] = []
        hidden: list[str] = _hidden_values({}, env)
        try:
            compose = parse_compose(text)
            hidden = _hidden_values(compose, env)
            services = [str(s) for s in compose["services"]]
            plan = split_compose(compose, members=host_addresses(hosts), name=name, env=env, skip=tuple(skip),
                                 memory={k: v for k, v in memory.items() if k not in skip}, apps_dir=controller.apps.catalog.apps_dir,
                                 inspect=_public_inspector(), **options)
        except (ComposeError, ValueError) as exc:
            raw = str(exc)
            fixes = [key for key, flag in (("own_folders", "--own-folders"), ("skip_files", "--skip-files")) if flag in raw]
            raw = _REPEATS_RE.sub(lambda m: f"{m.group(1)} it" if m.group(1) else "", raw)
            raise PlanRefused(_without(_dialog_words(raw), hidden), services=services, fixes=fixes) from None

        answer = {
            "ok": True, "kind": "compose", "name": plan["name"], "deploy": plan["stack"]["name"], "services": services, "skipped": list(skip),
            "warnings": [_without(_dialog_words(w), hidden) for w in plan["warnings"]],
            "notes": [_without(_dialog_words(n), hidden) for n in plan["notes"]],
            "unpinned": plan["unpinned"], "total_mb": plan["total_mb"], **self._taken(plan, controller),
        }
        draft = _Plan("compose", plan["name"], plan, answer, hosts=hosts)
        self._place_compose(draft, controller, phones, config_path)
        for part in answer["parts"]:
            part["image"] = _without(part["image"], hidden)
        return draft

    def _place_compose(self, draft: _Plan, controller: Any, phones: list[Any], config_path: Any) -> None:
        """Fill in which part goes to which phone right now."""
        plan = draft.apps or {}
        rows = self._where(plan, controller, phones, config_path)
        free = {s.node.id: _free_mb(s) for s in phones}
        env_of = {s["app"]: s.get("env") or {} for s in plan["stack"]["services"]}
        parts = []
        left = dict(free)
        for profile in plan["profiles"]:
            row, need = rows.get(profile["name"], {}), int(profile["min_ram_mb"])
            node_id = row.get("node_id")
            fits = bool(node_id)
            if node_id and not row.get("shared") and left.get(node_id) is not None:  # parts on the same phone share its memory
                fits = left[node_id] >= need
                left[node_id] -= need
            refs = {m.group(1) for v in env_of.get(profile["name"], {}).values() for m in SERVICE_REF_RE.finditer(str(v))}
            parts.append({
                "app": profile["name"], "service": plan["services"][profile["name"]],
                "image": str(profile["adapters"]["tier3_docker"].get("image") or ""),
                "need_mb": need, "limit_mb": int(profile["max_ram_mb"]), "node_id": node_id, "free_mb": free.get(node_id) if node_id else None,
                "fits": fits, "shared": bool(row.get("shared")),
                "problem": "" if fits else _why(row.get("error") or "", need),
                "ports": [{"port": p["expose"], "inside_only": bool(p.get("allow_from"))} for p in profile["ports"]],
                "connects_to": sorted(refs),
                "logins": [c["env"] for c in app_credentials(profile) if c["kind"] == "generated"],
            })
        draft.answer.update(parts=parts, fits=all(p["fits"] for p in parts))
        draft.placement = {p["app"]: p["node_id"] for p in parts if p["node_id"] and not p["shared"]}

    def _where(self, plan: Mapping[str, Any], controller: Any, phones: list[Any], config_path: Any,
               placement: Mapping[str, str] | None = None) -> dict[str, dict[str, Any]]:
        fleet = _Fleet(controller, phones)
        manager = AppManager(fleet, catalog=_WithDrafts(controller.apps.catalog, plan, placement))
        return {r["app"]: r for r in manager.preview_placement(plan["stack"]["name"], config_path=config_path)}

    def _preview_model(self, body: Mapping[str, Any], controller: Any, phones: list[Any], config_path: Any) -> _Plan:
        url, name, ctx, sha256 = body.get("url"), body.get("name", ""), body.get("ctx", 2048), body.get("sha256", "")
        if not isinstance(url, str) or not url.strip():
            raise PlanRefused("Give the address of a .gguf model file.")
        url = url.strip()
        if not url.lower().startswith("https://") or not url.split("?")[0].split("#")[0].lower().endswith(".gguf"):
            raise PlanRefused("The address must start with https:// and end with .gguf")
        if not isinstance(name, str) or not isinstance(sha256, str) or isinstance(ctx, bool) or not isinstance(ctx, int):
            raise PlanRefused("name and sha256 must be text, and ctx a whole number")
        sha256 = sha256.strip().lower()
        if sha256 and not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise PlanRefused("A SHA-256 checksum has 64 characters, 0 to 9 and a to f.")
        try:
            clean = validate_app_name(name.strip() or model_app_name(url))
            info = read_gguf_info(url, public_only=True)
        except ValueError as exc:
            raise PlanRefused(str(exc)) from None
        return self._place_model({"info": info, "name": clean, "ctx": ctx, "sha256": sha256}, controller, phones)

    def _place_model(self, source: dict[str, Any], controller: Any, phones: list[Any]) -> _Plan:
        info, name = source["info"], source["name"]
        with controller.config_lock:
            quarantined = list(controller.config.gateway.quarantined_nodes)
        needs_sha = not (info["sha256"] or source["sha256"])
        try:
            plan = plan_model_split(info, phones_from_snapshots(phones, quarantined=quarantined), ctx=source["ctx"])
            apps = model_apps(plan, name, *download_source(info, source["sha256"])) if plan["ok"] and not needs_sha else None
        except ValueError as exc:
            raise PlanRefused(str(exc)) from None
        free = {s.node.id: _free_mb(s) for s in phones}
        members = [plan["head"], *plan["parts"]] if plan["ok"] else []
        answer = {
            "ok": True, "kind": "model", "name": name, "deploy": f"{name}-stack" if plan["parts"] else name, "mode": plan["mode"],
            "model": {"name": info["name"], "size_mb": -(-int(info["size_bytes"]) // MIB), "layers": info["layer_count"]},
            "ctx": plan["ctx"], "needed_mb": plan["needed_mb"], "missing_mb": plan["missing_mb"], "fits": plan["ok"],
            "summary": plan["summary"], "explanation": plan["explanation"][1:], "needs_sha256": plan["ok"] and needs_sha,
            "parts": [{
                "app": f"{name}-part-{i}" if i else name, "node_id": m["node_id"], "head": not i, "first_layer": m["first_layer"] + 1,
                "layers": m["layers"], "need_mb": m["need_mb"], "free_mb": free.get(m["node_id"]),
            } for i, m in enumerate(members)],
            **(self._taken(apps, controller) if apps else {"exists": [], "builtin": []}),
        }
        return _Plan("model", name, apps, answer, node=None if plan["parts"] or not plan["ok"] else plan["head"]["node_id"],
                     source={**source, "plan": plan})

    @staticmethod
    def _taken(apps: Mapping[str, Any], controller: Any) -> dict[str, list[str]]:
        """Names of the plan that are saved already: `exists` can be replaced, `builtin` cannot."""
        base = controller.apps.catalog.apps_dir
        names = [p["name"] for p in (*apps["profiles"], *([apps["stack"]] if apps["stack"] else []))]
        return {"exists": [n for n in names if (base / "custom" / f"{n}.json").exists()],
                "builtin": [n for n in names if (base / f"{n}.json").exists()]}

    # ----------------------------------------------------------------- confirming

    def _confirm(self, plan: _Plan, mode: str, flags: Mapping[str, bool], controller: Any, phones: list[Any], config_path: Any,
                 deploy: Callable[..., dict[str, Any]]) -> dict[str, Any]:
        fresh = self._changed(plan, mode, controller, phones, config_path)
        if fresh is not None:
            raise PlanRefused("The phones changed since the preview, so nothing was started. This is the plan now.",
                              HTTPStatus.CONFLICT, code="plan_changed", plan=self._keep(fresh))
        apps = plan.apps or {}
        if not plan.saved:
            try:
                write_split(apps, apps_dir=controller.apps.catalog.apps_dir, overwrite=flags["overwrite"], allow_latest=flags["allow_latest"])
            except FileExistsError:
                taken = self._taken(apps, controller)
                raise PlanRefused("An app with this name is saved already. Take another name" + ("." if taken["builtin"] else ", or replace it."),
                                  HTTPStatus.CONFLICT, code="exists", **taken) from None
            except (ComposeError, OSError, ValueError) as exc:
                if apps["unpinned"] and not flags["allow_latest"]:
                    raise PlanRefused("Not saved: the image of " + ", ".join(apps["unpinned"]) + " has no fixed version. Write one into the "
                                      "file (such as app:1.2.3), or allow it.", code="unpinned") from None
                raise PlanRefused(f"The apps could not be saved: {exc}") from None
            plan.saved = True
        out = {"ok": True, "name": plan.name, "deploy": plan.answer["deploy"], "saved": len(apps["profiles"]) + bool(apps["stack"]), "started": False}
        if mode == "save":
            return out
        try:
            result = deploy(plan.answer["deploy"], target_node=plan.node, placement=plan.placement or None)
        except (KeyError, ValueError) as exc:
            return {**out, "ok": False, "error": "Saved, but not started: " + str(exc).strip("'\"")}
        steps = result.get("services") if isinstance(result.get("services"), list) else [result]
        services = [{k: s.get(k) for k in ("ok", "name", "node_id", "error", "shared")} for s in steps if isinstance(s, dict)]
        bad = next((s for s in services if not s["ok"]), None)
        if not result.get("ok"):
            why = f"{bad['name']}: {bad['error'] or 'it did not start'}" if bad else str(result.get("error") or "it did not start")
            out.update(ok=False, error="Saved, but not everything started. " + why)
        return {**out, "started": bool(result.get("ok")), "services": services}

    def _changed(self, plan: _Plan, mode: str, controller: Any, phones: list[Any], config_path: Any) -> _Plan | None:
        """A new plan when this one no longer works, else None."""
        if plan.kind == "model":
            with controller.config_lock:
                quarantined = list(controller.config.gateway.quarantined_nodes)
            if plan.saved or plan_still_fits(plan.source["plan"], phones_from_snapshots(phones, quarantined=quarantined)):
                return None
            source = {k: v for k, v in plan.source.items() if k != "plan"}
            return self._place_model(source, controller, phones)
        if controller.cluster_hosts() != plan.hosts:  # its parts would refuse connections from a phone that is new
            raise PlanRefused("The cluster's phones or addresses changed since the preview. Preview it again.",
                              HTTPStatus.CONFLICT, code="plan_unknown")
        if mode == "save":
            return None
        fresh = _Plan("compose", plan.name, plan.apps, dict(plan.answer), hosts=plan.hosts, saved=plan.saved)
        self._place_compose(fresh, controller, phones, config_path)
        before, now = plan.answer["parts"], fresh.answer["parts"]
        if not fresh.answer["fits"] and not plan.answer["fits"]:
            raise PlanRefused("Not every part fits on a phone. " + next(p["problem"] for p in now if not p["fits"]),
                              HTTPStatus.CONFLICT, code="no_room")
        if [(p["node_id"], p["shared"], p["fits"]) for p in before] == [(p["node_id"], p["shared"], p["fits"]) for p in now]:
            return None
        # Another phone may look better by now. That is no reason to change a plan that still works.
        rows = self._where(plan.apps or {}, controller, phones, config_path, plan.placement)
        left = {s.node.id: _free_mb(s) for s in phones}
        for part in before:
            row = rows.get(part["app"], {})
            if not part["fits"] or row.get("node_id") != part["node_id"] or bool(row.get("shared")) != part["shared"]:
                return fresh
            if not part["shared"] and left.get(part["node_id"]) is not None:
                left[part["node_id"]] -= part["need_mb"]
                if left[part["node_id"]] < 0:
                    return fresh
        return None


def _why(error: str, need: int) -> str:
    """The placement's error in one short sentence."""
    if "Nothing was started" in error or not error:
        return re.sub(r", or give the app a new phone first: pc apps deploy.*$", ".", error) or f"No phone has {need} MB left for it."
    if "insufficient RAM" in error:
        return f"No phone has {need} MB free for it."
    return "No phone can take it now: " + re.sub(r"^.*?:\s*", "", error, count=1)[:300]


class _Fleet:
    """The Master with one reading of the phones, so a whole plan counts with the same numbers."""

    def __init__(self, controller: Any, phones: list[Any]) -> None:
        self._controller, self._phones = controller, phones
        self.apps = SimpleNamespace(catalog=controller.apps.catalog)

    def poll_health(self, node_ids: list[str] | None = None, **_: Any) -> list[Any]:
        return [s for s in self._phones if node_ids is None or s.node.id in node_ids]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._controller, name)


__all__ = ["PlanRefused", "SplitPlans"]
