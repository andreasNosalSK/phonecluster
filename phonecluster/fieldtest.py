"""`pc fieldtest`: walks the owner through parts A, B, D and E of docs/FIELD_TEST.md.

The guide stays the only place where the steps are written. This file reads them from there, checks what the program
can check by itself (`CHECKS`), asks about the rest, and saves every answer at once so that it can be stopped and
continued. `pc report` includes the result.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .support_report import REPO_ROOT, pc_command, run_pc, run_text

PARTS = "ABDE"
GUIDE = REPO_ROOT / "docs" / "FIELD_TEST.md"
OK, PROBLEM, SKIPPED = "ok", "problem", "skipped"


def read_steps(text: str) -> list[tuple[str, str, str, str]]:
    """(number, part title, what to do, what to see) of every step in `PARTS`."""
    steps, title = [], ""
    for line in text.splitlines():
        heading = re.match(r"## ([A-Z])\. (.+)", line)
        if heading:
            title = heading[2] if heading[1] in PARTS else ""
        row = re.match(r"\| ([A-Z]\d+) \| (.*) \| (.*) \|$", line)
        if title and row:
            steps.append((row[1], title, _plain(row[2]), _plain(row[3])))
    return steps


def _plain(cell: str) -> str:
    return re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", cell).replace("**", "").strip()


# --------------------------------------------------------------------------- saved answers

def state_path(config_path: Path) -> Path:
    return Path(config_path).parent / "fieldtest.json"


def load_state(config_path: Path) -> dict[str, Any]:
    try:
        state = json.loads(state_path(config_path).read_text(encoding="utf-8"))
        if isinstance(state.get("steps"), dict):
            return state
    except (OSError, ValueError, AttributeError):
        pass
    return {"started_at": int(time.time()), "app": "uptime-kuma", "steps": {}}


def save_state(config_path: Path, state: dict[str, Any]) -> None:
    from .state_vault import _atomic_write_bytes

    _atomic_write_bytes(state_path(config_path), json.dumps(state, indent=1).encode("utf-8"), mode=0o600)


def summary(config_path: Path) -> str:
    state = load_state(config_path)
    rows = [(n, r) for n, r in sorted(state["steps"].items()) if isinstance(r, dict)]
    if not rows:
        return "It has not been started on this Master (pc fieldtest)."
    counts = {k: sum(r.get("result") == k for _n, r in rows) for k in (OK, PROBLEM, SKIPPED)}
    lines = [f"{counts[OK]} steps matched, {counts[PROBLEM]} did not, {counts[SKIPPED]} skipped."]
    for number, row in rows:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(float(row.get("at") or 0)))
        lines.append(f"{number:<4} {str(row.get('result')).upper():<8} {when}  version {row.get('version')}, "
                     f"{'checked by the program' if row.get('by') == 'program' else 'answered by the owner'}")
        lines += [f"       {label} | {row[key]}" for key, label in (("found", "found"), ("note", "owner")) if row.get(key)]
    return "\n".join(lines)


# --------------------------------------------------------------------------- what the program can check

class Cluster:
    """What the checks look at. Each one asks afresh."""

    def __init__(self, config_path: Path, state: dict[str, Any]) -> None:
        self.config_path = config_path
        self.state = state

    @property
    def app(self) -> str:
        return str(self.state.get("app") or "")

    def config(self) -> Any:
        from .config import load_config

        return load_config(self.config_path)

    def pc(self, *args: str) -> dict[str, Any]:
        _code, out = run_pc(self.config_path, (*args, "--json"), 120.0)
        start = re.search(r"^\{", out, re.M)
        if start is None:
            raise ValueError(f"pc {' '.join(args)} gave no result: {out.strip()[-300:]}")
        return json.JSONDecoder().raw_decode(out, start.start())[0]

    def phones(self) -> list[Any]:
        from .master import MasterController

        return MasterController(self.config()).poll_health()

    def places(self, app: str) -> list[tuple[str, str]]:
        """(phone, state) of every copy of `app` on the phones that answer."""
        return [(snap.node.id, str(s.get("status"))) for snap in self.phones() if snap.online
                for s in (snap.health or {}).get("managed_services") or [] if isinstance(s, dict) and s.get("name") == app]

    def step_time(self, number: str) -> float:
        return float((self.state["steps"].get(number) or {}).get("at") or 0)


def _dashboard(c: Cluster) -> tuple[bool, str]:
    from .cli import _phonecluster_dashboard_answers

    port = c.config().dashboard_port
    ok = _phonecluster_dashboard_answers(port)
    return ok, f"the dashboard {'answers' if ok else 'does not answer'} on port {port}"


def _doctor(c: Cluster) -> tuple[bool, str]:
    report = c.pc("doctor")
    bad = [f"{x['name']}: {x['detail']}" for x in report["checks"] if x["status"] in ("fail", "warn")]
    return report["overall"] != "fail", f"{len(report['checks']) - len(bad)} checks are fine" + (
        f", {len(bad)} are not: " + "; ".join(bad) if bad else "")


def _login(c: Cluster) -> tuple[bool, str]:
    on = bool(c.config().dashboard_require_auth)
    return on, f"dashboard login is {'on' if on else 'off'}"


def _service(c: Cluster) -> tuple[bool, str]:
    for unit in ("phonecluster-dashboard.service", "phonecluster-master.service"):
        _code, out = run_text(["systemctl", "is-active", unit], 10.0)
        if out.strip() == "active":
            return True, f"{unit} is running"
    return False, "no dashboard service is running"


def _master_online(c: Cluster) -> tuple[bool, str]:
    own = [s for s in c.phones() if s.node.role == "master"]
    return bool(own) and all(s.online for s in own), "; ".join(
        f"{s.node.id} {'is online' if s.online else 'does not answer'}" for s in own) or "the Master is not one of the nodes"


def _usb_phones(c: Cluster) -> tuple[bool, str]:
    usb = [s for s in c.phones() if s.node.adb is not None]
    silent = [s.node.id for s in usb if not s.online]
    if not usb:
        return False, "no phone was set up over USB yet"
    return not silent, f"{len(usb) - len(silent)} of {len(usb)} USB phones answer" + (f", not {', '.join(silent)}" if silent else "")


def _selftest(c: Cluster) -> tuple[bool, str]:
    from .selftest import last_report_path

    since = time.time()
    subprocess.call(pc_command(c.config_path, "selftest"))
    report = json.loads(last_report_path(c.config_path).read_text(encoding="utf-8"))
    if float(report.get("finished_at") or 0) < int(since):
        return False, "pc selftest did not finish"
    failed = [f"{r['step']} {r['node']}: {r['detail']}" for r in report["results"] if r["status"] == "FAIL"]
    return bool(report["ok"]), "; ".join(failed) or f"{report['counts']['PASS']} checks passed"


def _app_runs(c: Cluster) -> tuple[bool, str]:
    places = c.places(c.app)
    ok = any(state == "running" for _node, state in places)
    return ok, f"{c.app}: " + (", ".join(f"{state} on {node}" for node, state in places) or "not on any phone that answers")


def _backup_row(c: Cluster) -> tuple[dict[str, Any], dict[str, Any]]:
    status = c.pc("backup", "status")
    return status, next((r for r in status["apps"] if r["app"] == c.app), {})


def _backups_on(c: Cluster) -> tuple[bool, str]:
    status, row = _backup_row(c)
    return bool(status["enabled"] and row), f"scheduled backups are {'on' if status['enabled'] else 'off'}, {c.app} is {'' if row else 'not '}in the list"


def _backup_verified(c: Cluster, after: float = 0.0) -> tuple[bool, str]:
    _status, row = _backup_row(c)
    made, checked = float(row.get("last_success_at") or 0), float(row.get("last_verified_ok_at") or 0)
    ok = made > after and checked >= made and row.get("last_verify_ok") is not False
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(made)) if made else "never"
    return ok, f"last backup of {c.app}: {when}, {'checked' if checked and checked >= made else 'not checked'}" + (
        f", last error: {row['last_error']}" if row.get("last_error") else "")


def _backup_overnight(c: Cluster) -> tuple[bool, str]:
    return _backup_verified(c, after=c.step_time("D3"))


def _offsite(c: Cluster) -> tuple[bool, str]:
    status = c.pc("backup", "offsite", "status")
    copies = int((status["apps"].get(c.app) or {}).get("copies") or 0)
    problem = status["policy_error"] or status["last_error"]
    return bool(copies and not problem), f"{copies} offsite copies of {c.app}, key saved: {'yes' if status['key_saved'] else 'no'}" + (
        f", problem: {problem}" if problem else "")


def _phone_off(c: Cluster) -> tuple[bool, str]:
    off = [s.node.id for s in c.phones() if s.node.role != "master" and not s.online]  # a Master may run no worker
    return bool(off), f"not answering: {', '.join(off) or 'none, every phone still answers'}"


def _waiting(c: Cluster) -> tuple[bool, str]:
    pending = [p for p in c.pc("failover", "status")["pending"] if p.get("app") == c.app]
    return bool(pending), f"{c.app} is {'' if pending else 'not '}waiting for a restore" + (
        f", backup {'found' if pending[0].get('backup_snapshot_id') else 'NOT found'}" if pending else "")


def _restored(c: Cluster) -> tuple[bool, str]:
    runs, text = _app_runs(c)
    waits, _text = _waiting(c)
    return runs and not waits, text + (", but the restore still waits" if waits else "")


def _one_copy(c: Cluster) -> tuple[bool, str]:
    off, off_text = _phone_off(c)
    running = [node for node, state in c.places(c.app) if state == "running"]
    return not off and len(running) == 1, f"{off_text}; {c.app} runs on {', '.join(running) or 'no phone'}"


def _power_cut(c: Cluster) -> tuple[bool, str]:
    status = c.pc("ups", "status")
    return status["enabled"] and status["state"] != "ac_power", f"power-cut protection is {'on' if status['enabled'] else 'off'}, state " \
        f"{status['state']}, paused: {', '.join(a['name'] for a in status['shed_apps']) or 'none'}"


def _power_back(c: Cluster) -> tuple[bool, str]:
    status = c.pc("ups", "status")
    left = [a["name"] for a in [*status["shed_apps"], *status["ready_to_resume"]]]
    return status["state"] == "ac_power" and not left, f"state {status['state']}, still paused: {', '.join(left) or 'none'}"


CHECKS: dict[str, Callable[[Cluster], tuple[bool, str]]] = {
    "A1": _dashboard, "A2": _doctor, "A3": _login, "A4": _service, "A6": _master_online,
    "B1": _usb_phones, "B2": _selftest,
    "D1": _app_runs, "D2": _backups_on, "D3": _backup_verified, "D4": _backup_overnight, "D8": _offsite,
    "E1": _phone_off, "E2": _waiting, "E3": _restored, "E4": _one_copy, "E6": _power_cut, "E7": _power_back,
}
# Here the check sees only a part of what the step is about, so the owner is asked too.
ASK_TOO = frozenset(("A1", "A6", "B1", "D1", "D4", "E1", "E3"))


# --------------------------------------------------------------------------- the walk

class _Stop(Exception):
    pass


def _ask(question: str, answers: str, enter: bool = False) -> str:
    """One of the letters in `answers`, or "" when `enter` allows an empty line. q stops the whole test."""
    while True:
        try:
            given = input(question).strip().lower()
        except EOFError:
            raise _Stop from None
        if given in ("q", "quit"):
            raise _Stop
        if (given and given[0] in answers) or (enter and not given):
            return given[:1]
        print("    Please answer with one of the letters.")


def _ask_text(question: str) -> str:
    try:
        return input(question).strip()[:1000]
    except EOFError:
        raise _Stop from None


def _do_step(number: str, do: str, see: str, cluster: Cluster) -> dict[str, Any] | None:
    """The answer to save, or None to come back to this step later."""
    print(f"\n{number}  Do:      {do}\n    Expect:  {see}")
    check = CHECKS.get(number)
    given = _ask("    Enter = done, l = later, s = skip, q = stop: ", "ls", enter=True)
    if given:
        return None if given == "l" else {"result": SKIPPED, "by": "owner"}
    if number == "D1":
        name = _ask_text(f"    Which app did you deploy? Enter = {cluster.app}: ")
        if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", name):
            cluster.state["app"] = name
    while True:
        found = ""
        if check is not None:
            print("    Checking ...", flush=True)
            try:
                ok, found = check(cluster)
            except Exception as exc:  # then the owner decides, as without a check
                ok, found = None, f"the check itself failed: {type(exc).__name__}: {exc}"
            print(f"    {'OK' if ok else 'NOT AS EXPECTED' if ok is False else 'Not checked'}: {found}")
            if ok and number not in ASK_TOO:
                return {"result": OK, "by": "program", "found": found}
            if ok is False:
                then = _ask("    a = check again, n = note it as a problem, l = later: ", "anl")
                if then == "a":
                    continue
                if then == "l":
                    return None
                note = _ask_text("    What did you see? (one line, Enter = nothing to add) ")
                return {"result": PROBLEM, "by": "program", "found": found, "note": note}
        if _ask("    Did you see what is described above? y / n: ", "yn") == "y":
            return {"result": OK, "by": "owner", "found": found}
        return {"result": PROBLEM, "by": "owner", "found": found,
                "note": _ask_text("    What did you see instead? (one line) ")}


def cmd_fieldtest(args: Any) -> int:
    from .config import resolve_config_path

    config_path = resolve_config_path(args.config).absolute()
    if not config_path.is_file():
        print(f"Error: no cluster config at {config_path}. Run this on the Master.", file=sys.stderr)
        return 2
    try:
        steps = read_steps(GUIDE.read_text(encoding="utf-8"))
    except OSError:
        steps = []
    if not steps:
        print(f"Error: the steps are in {GUIDE}, which is missing here. Run this in a copy of the PhoneCluster repository.", file=sys.stderr)
        return 2
    if args.restart:
        state_path(config_path).unlink(missing_ok=True)
    state = load_state(config_path)
    cluster = Cluster(config_path, state)
    todo = [s for s in steps if s[0] not in state["steps"]]
    problems = [s for s in steps if (state["steps"].get(s[0]) or {}).get("result") == PROBLEM]
    print("Field test: do each step, then press Enter. What can be checked is checked for you.\n"
          "Stop any time with q; the next `pc fieldtest` continues there.")
    if state["steps"]:
        print(f"{len(state['steps'])} of {len(steps)} steps are done.")
    title = ""
    try:
        if not todo and problems and _ask(f"Repeat the {len(problems)} steps that did not match? y / n: ", "yn") == "y":
            todo = problems
        for number, part, do, see in todo:
            if part != title:
                title = part
                print(f"\n=== {number[0]}. {part}")
            answer = _do_step(number, do, see, cluster)
            if answer is not None:
                state["steps"][number] = {**answer, "at": int(time.time()), "version": __version__}
                save_state(config_path, state)
    except (_Stop, KeyboardInterrupt):
        print("\nStopped. Your answers are saved.")
    open_steps = [s[0] for s in steps if s[0] not in state["steps"]]
    print("\n" + summary(config_path))
    print(f"Still open: {', '.join(open_steps)}. Continue with: pc fieldtest" if open_steps else "All steps are done.")
    print("To send the result to somebody, run: pc report")
    return 0
