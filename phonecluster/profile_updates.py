"""Bump catalog image pins to their newest stable version (``pc apps update-pins``).

Builds on ``pc apps check-updates`` (:mod:`phonecluster.pin_updates`): every outdated Tier 3 image
pin gets the newest stable tag in the same format and variant. By default only patch and minor
updates are proposed. A new major version (and, below 1.0, a new minor one) often changes settings
or data, so ``--allow-major`` adds those after you have read the release notes.

``--apply`` rewrites only the image string inside each profile file. The file keeps its formatting,
and every other setting (capabilities, env, mounts, ports) stays byte for byte: the rewritten file
must parse to exactly the old profile with only the image changed, and must still validate, or it is
not written. Installer pins are never changed, because their checksums have to move with them.

A bump is only half the job: it still needs the real-container check (``tests/container_apps.py``),
which the profile-updates workflow runs before it opens a pull request. Running apps keep their
current image until `pc apps upgrade`. Standard library only (Python 3.9+).
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from .pin_updates import HttpGetter, check_pin_updates, parse_version

KINDS = ("rebuild", "patch", "minor", "major", "unknown")
WORKERS = 16  # registries answer slowly but cope well with this many parallel tag listings
CACHE_TTL_SEC = 6 * 3600  # a look first and an --apply right after reuse the same tag lists


def default_cache_path() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "phonecluster" / "image-tags.json"


class TagCache(dict):
    """Registry tag lists saved for a few hours, so a dry run and the --apply after it look up once."""

    def __init__(self, path: Path, ttl_sec: float = CACHE_TTL_SEC, now: Optional[float] = None) -> None:
        super().__init__()
        self.path = path
        now = time.time() if now is None else now
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and 0 <= now - float(raw.get("saved_at", 0)) < ttl_sec:
                self.update({k: v for k, v in (raw.get("tags") or {}).items() if isinstance(v, (list, dict))})
                self.saved_at = float(raw["saved_at"])
            else:
                self.saved_at = now
        except (OSError, ValueError, TypeError):
            self.saved_at = now

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps({"saved_at": self.saved_at, "tags": dict(self)}, separators=(",", ":"))
            fd, tmp = tempfile.mkstemp(prefix=".image-tags.", dir=str(self.path.parent))
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
            os.replace(tmp, self.path)
        except OSError:
            pass  # a cache that cannot be written only costs a slower next run


MAJOR_NOTE = "major update: read its release notes, then add --allow-major"


def bump_kind(old: str, new: str) -> str:
    """How big a tag change is. Below 1.0 a minor bump counts as major (semver allows breaking changes)."""
    a, b = parse_version(old), parse_version(new)
    if a is None or b is None:
        return "unknown"
    if a.nums == b.nums:
        return "rebuild" if a.tag != b.tag else "patch"
    if a.nums[:1] != b.nums[:1] or (a.nums[0] == 0 and a.nums[1:2] != b.nums[1:2]):
        return "major"
    return "minor" if a.nums[:2] != b.nums[:2] else "patch"


def plan_updates(report: Mapping[str, Any], *, allow_major: bool = False, apps: Optional[Iterable[str]] = None,
                 exclude: Iterable[str] = ()) -> list[dict[str, Any]]:
    """The image bumps a ``check_pin_updates`` report suggests, with the ones held back marked ``skipped``.

    When the newest release is a new major version and majors are not allowed, the app still moves to
    the newest release of its own line (same major version; same minor one below 1.0), so patches and
    security fixes keep coming. The waiting major is noted as ``major_available``.
    """
    wanted = {a for a in (apps or []) if a} or None
    skip = set(exclude or ())
    plan: list[dict[str, Any]] = []
    for row in report.get("results") or []:
        if row.get("kind") != "image" or row.get("status") != "outdated" or not row.get("newest"):
            continue
        app = str(row.get("app") or "")
        if (wanted is not None and app not in wanted) or app in skip:
            continue
        pinned, newest = str(row["pinned"]), str(row["newest"])
        kind = bump_kind(pinned, newest)
        item: dict[str, Any] = {"app": app, "file": row["file"], "image": row["reference"],
                                "from": pinned, "to": newest, "kind": kind}
        if kind in ("major", "unknown") and not allow_major:
            in_line = str(row.get("newest_in_line") or "")
            if kind == "major":
                item["major_available"] = newest
            if kind == "major" and in_line and in_line != pinned and bump_kind(pinned, in_line) in KINDS[:3]:
                item.update(to=in_line, kind=bump_kind(pinned, in_line))
            else:
                item["skipped"] = MAJOR_NOTE
        plan.append(item)
    plan.sort(key=lambda i: (KINDS.index(i["kind"]), i["app"]))
    return plan


def _write_atomic(path: Path, text: str) -> None:
    mode = path.stat().st_mode & 0o777
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def apply_update(root: Path, item: Mapping[str, Any]) -> str:
    """Change one profile's image tag in place; returns the new image. Raises ValueError when unsafe."""
    apps_dir = (root / "apps").resolve()
    path = (root / str(item["file"])).resolve()
    if path.parent != apps_dir or path.suffix != ".json" or path.is_symlink() or not path.is_file():
        raise ValueError(f"{item['file']}: not a profile in the apps folder")
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    old_image = str(((data.get("adapters") or {}).get("tier3_docker") or {}).get("image") or "")
    if old_image != item["image"]:
        raise ValueError(f"{item['file']}: the image changed since the check ({old_image or 'none'})")
    if not old_image.endswith(":" + str(item["from"])):
        raise ValueError(f"{item['file']}: the image does not end in the tag :{item['from']}")
    new_image = old_image[: -len(str(item["from"]))] + str(item["to"])
    needle = json.dumps(old_image, ensure_ascii=False)
    if text.count(needle) != 1:
        raise ValueError(f"{item['file']}: the image text appears {text.count(needle)} times; change it by hand")
    new_text = text.replace(needle, json.dumps(new_image, ensure_ascii=False), 1)
    expected = json.loads(text)
    expected["adapters"]["tier3_docker"]["image"] = new_image
    if json.loads(new_text) != expected:  # pragma: no cover - the single replacement above cannot do this
        raise ValueError(f"{item['file']}: the rewrite would change more than the image; left alone")
    from .apps import validate_profile

    validate_profile(json.loads(new_text))
    _write_atomic(path, new_text)
    return new_image


def update_pins(apps_dir: Optional[Path] = None, *, apply: bool = False, allow_major: bool = False,
                apps: Optional[Iterable[str]] = None, exclude: Iterable[str] = (),
                http: Optional[HttpGetter] = None, timeout: float = 20.0,
                cache: Optional[TagCache] = None) -> dict[str, Any]:
    """Check the image pins upstream, plan the bumps, and with ``apply`` write the safe ones.

    Only image pins of the chosen apps are looked up: installer releases are never bumped here, and
    skipping them saves the slow, rate-limited GitHub release calls.
    """
    apps = [a for a in (apps or []) if a] or None
    exclude = tuple(exclude or ())
    report = check_pin_updates(apps_dir, http=http, timeout=timeout, kinds=("image",), apps=apps, exclude=exclude,
                               max_workers=WORKERS, tag_cache=cache)
    if cache is not None:
        cache.save()
    root = Path(report["apps_dir"]).parent
    plan = plan_updates(report, allow_major=allow_major, apps=apps, exclude=exclude)
    for item in plan:
        if item.get("skipped") or not apply:
            continue
        try:
            apply_update(root, item)
            item["applied"] = True
        except (OSError, ValueError) as exc:
            item["error"] = str(exc)[:300]
    applied = [i["app"] for i in plan if i.get("applied")]
    return {
        "applied": applied,
        "planned": [i["app"] for i in plan if not i.get("skipped") and not i.get("error")],
        "held_back": [i["app"] for i in plan if i.get("skipped")],
        "majors_available": [{"app": i["app"], "version": i["major_available"]} for i in plan if i.get("major_available")],
        "updates": plan,
        "check_errors": [{"app": r["app"], "note": r.get("note", "")} for r in report["results"]
                         if r.get("status") == "error" and r.get("kind") == "image"],
        "apply": bool(apply),
    }


def render_text(result: Mapping[str, Any]) -> str:
    rows = result.get("updates") or []
    if not rows:
        return "Every image pin is up to date (or held back by its format). Nothing to change."
    width = max(len(str(r["app"])) for r in rows) + 2
    lines = [f"{'APP'.ljust(width)}{'FROM':<34}{'TO':<34}{'KIND':<9}RESULT"]
    for r in rows:
        if r.get("error"):
            outcome = "not changed: " + r["error"]
        elif r.get("skipped"):
            outcome = "held back (" + r["skipped"].split(":")[0] + ")"
        elif r.get("applied"):
            outcome = "updated"
        else:
            outcome = "would update"
        if r.get("major_available") and not r.get("skipped"):
            outcome += f" (major {r['major_available']} held back)"
        lines.append(f"{str(r['app']).ljust(width)}{str(r['from'])[:33]:<34}{str(r['to'])[:33]:<34}{r['kind']:<9}{outcome}")
    if result.get("apply") and result.get("applied"):
        lines += ["", "Updated " + str(len(result["applied"])) + " profile(s). Before deploying them, run their "
                  "real-container checks (source checkout):",
                  "  PHONECLUSTER_CONTAINER_TESTS=1 PHONECLUSTER_CONTAINER_APPS=" + ",".join(result["applied"])
                  + " python3 -m unittest discover -s tests -p test_container_apps.py",
                  "Running apps keep their current version. `pc apps upgrade` shows and installs what is new."]
    elif not result.get("apply") and result.get("planned"):
        lines += ["", "Nothing was changed. Add --apply to update these profiles."]
    waiting = {str(m["app"]) for m in result.get("majors_available") or []} | set(result.get("held_back") or [])
    if waiting:
        lines.append(f"{len(waiting)} major update(s) are held back: read their release notes, then add --allow-major.")
    return "\n".join(lines)


__all__ = ["apply_update", "bump_kind", "plan_updates", "render_text", "update_pins"]
