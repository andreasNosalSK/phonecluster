"""SSH host keys of the phones: who has which, and new ones for phones that share theirs.

The host key is how `ssh` recognises a phone. Phones set up from one copied Debian image had the same key, so each of
them could pose as any other.

On the phone (worker, or `sudo python3 -m phonecluster.ssh_host_keys` where the worker may not write the keys):
`show` lists the public keys its SSH server really uses, `prepare` creates new ones next to them, and `activate` puts
those in place and lets the running server load them.

On the Master: the keys are asked for over the worker's pinned TLS connection, never taken from what answers on the
SSH port, and kept in `ssh_known_hosts` beside cluster.json. From then on `pc ssh`, `pc sync` and the exported ssh
config accept only these. While a phone changes its keys, the old and the new ones are both listed, so it stays
reachable no matter when it goes off.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

KNOWN_HOSTS_NAME = "ssh_known_hosts"
WORKER_PATH = "/ssh/host-keys"
RENEW_COMMAND = "pc ssh --new-host-keys"
ASK_TIMEOUT_SEC = 4.0
CREATE_TIMEOUT_SEC = 300.0  # an old phone needs a while for an RSA key
_NEXT_DIR = "phonecluster-next"
_KEY_RE = re.compile(r"((?:ssh|ecdsa|sk-ssh|sk-ecdsa)-[A-Za-z0-9@.-]{1,60}) ([A-Za-z0-9+/]{40,4000}={0,2})")
_LOCK = threading.Lock()


class HostKeyError(RuntimeError):
    """A step on the phone failed; the message is meant for the owner."""


def clean_key(line: Any) -> str:
    """`type base64` of one public key line without its comment, or "" if it is none."""
    match = _KEY_RE.match(line.strip()) if isinstance(line, str) else None
    if match is None or line.strip()[match.end():match.end() + 1].strip():
        return ""
    try:
        blob = base64.b64decode(match[2], validate=True)
    except (ValueError, binascii.Error):
        return ""
    name = match[1].encode()
    return match[0] if blob[:4 + len(name)] == len(name).to_bytes(4, "big") + name else ""


def clean_keys(lines: Any) -> list[str]:
    keys = [clean_key(line) for line in lines[:32]] if isinstance(lines, list) else []
    return sorted({k for k in keys if k})


def fingerprint(key: str) -> str:
    """The same text `ssh-keygen -l` and ssh itself show."""
    digest = hashlib.sha256(base64.b64decode(key.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


# ---------------------------------------------------------------------------
# On the phone
# ---------------------------------------------------------------------------

def key_folder() -> Path:
    from .telemetry import detect_os_environment

    if detect_os_environment() == "termux":
        return Path(os.environ.get("PREFIX") or "/data/data/com.termux/files/usr") / "etc" / "ssh"
    return Path("/etc/ssh")


def _public_keys(folder: Path) -> list[str]:
    found = []
    try:
        for path in sorted(folder.glob("ssh_host_*_key.pub")):
            found.append(path.read_text(encoding="utf-8", errors="replace")[:8192])
    except OSError:
        pass
    return clean_keys(found)


def renewal_unfinished(folder: Path) -> bool:
    return (folder / _NEXT_DIR).is_dir()


def ssh_key_facts(folder: Path | None = None) -> dict[str, Any]:
    """Part of the worker's health, so the Master sees phones that share a key. Reads a few small files."""
    folder = folder or key_folder()
    facts: dict[str, Any] = {"ssh_host_keys": sorted(fingerprint(k) for k in _public_keys(folder))}
    if renewal_unfinished(folder):
        facts["ssh_host_keys_unfinished"] = True
    return {k: v for k, v in facts.items() if v}


def _port_open(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=3.0).close()
        return True
    except OSError:
        return False


def _server_uses(port: int, own: list[str]) -> bool:
    """Does the SSH server on this phone answer with one of these keys? Something else may listen there."""
    tool = shutil.which("ssh-keyscan")
    if tool is None:
        return False
    for kind in ("ed25519", "ecdsa", "rsa"):
        if not any(k.startswith((f"ssh-{kind} ", f"{kind}-")) for k in own):
            continue
        try:
            res = subprocess.run([tool, "-T", "5", "-p", str(port), "-t", kind, "127.0.0.1"], stdin=subprocess.DEVNULL,
                                 capture_output=True, text=True, errors="replace", timeout=30.0)
        except (OSError, subprocess.SubprocessError):
            return False
        served = clean_keys([line.partition(" ")[2] for line in res.stdout.splitlines()])
        if served:  # one is enough: a server may lock out an address that connects too often without logging in
            return set(served) <= set(own)
    return False


def show(port: int, folder: Path | None = None) -> dict[str, Any]:
    """`keys`: this phone's own keys, if its SSH server uses them. `files`: the same without that check. `next`:
    prepared ones."""
    folder = folder or key_folder()
    own = _public_keys(folder)
    running = _port_open(port)
    return {
        "ok": True,
        "running": running,
        "keys": own if running and _server_uses(port, own) else [],
        "files": own,
        "next": _public_keys(folder / _NEXT_DIR),
        "unfinished": renewal_unfinished(folder),
        "can_change": os.access(folder, os.W_OK),
    }


def _sync_folder(folder: Path) -> None:
    fd = os.open(folder, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(folder: Path | None = None) -> dict[str, Any]:
    """Create new keys beside the current ones. Nothing uses them yet. Calling it again returns the same keys."""
    folder = folder or key_folder()
    final = folder / _NEXT_DIR
    if not final.is_dir():
        for old in folder.glob(f".{_NEXT_DIR}.*"):
            shutil.rmtree(old, ignore_errors=True)
        stage = Path(tempfile.mkdtemp(prefix=f".{_NEXT_DIR}.", dir=str(folder)))
        try:
            kinds = [k for k in ("ed25519", "ecdsa", "rsa") if (folder / f"ssh_host_{k}_key").exists()] or ["ed25519", "rsa"]
            for kind in kinds:
                path = stage / f"ssh_host_{kind}_key"
                res = subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", "", "-f", str(path)],
                                     stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace",
                                     timeout=CREATE_TIMEOUT_SEC)
                if res.returncode != 0:
                    raise HostKeyError(f"ssh-keygen failed: {(res.stderr or res.stdout).strip()[:200]}")
                for name in (path, path.with_name(path.name + ".pub")):
                    fd = os.open(name, os.O_RDONLY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
            os.chmod(stage, 0o755)  # the private keys in it are 0600; a worker without root reads the public ones
            _sync_folder(stage)
            os.rename(stage, final)
            _sync_folder(folder)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
    return {"ok": True, "next": _public_keys(final)}


def _server_pids(proc: Path = Path("/proc")) -> list[int]:
    """SSH servers this user may signal: not the processes of open sessions, and not servers inside containers."""
    found = []
    for entry in proc.glob("[0-9]*"):
        try:
            title = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
            if (entry / "comm").read_text().strip() != "sshd" or entry.stat().st_uid != os.getuid():
                continue
            if title.startswith("sshd: ") and "[listener]" not in title:
                continue
            if not os.path.samefile(entry / "root", "/"):
                continue
        except OSError:
            continue
        found.append(int(entry.name))
    return found


def activate(port: int, folder: Path | None = None, *, wait_sec: float = 20.0) -> dict[str, Any]:
    """Put the prepared keys in place and make the running SSH server use them. Open sessions stay open.

    The folder with the prepared keys goes away last, so an interrupted change is finished by calling this again.
    """
    folder = folder or key_folder()
    stage = folder / _NEXT_DIR
    if not stage.is_dir():
        raise HostKeyError("No new keys were prepared")
    # Private key first: sshd derives a public key that does not fit from the private one.
    for path in sorted(stage.glob("ssh_host_*_key")) + sorted(stage.glob("ssh_host_*_key.pub")):
        os.replace(path, folder / path.name)
    _sync_folder(folder)
    own = _public_keys(folder)
    running = _port_open(port)
    if running:
        for pid in _server_pids():
            os.kill(pid, signal.SIGHUP)
        deadline = time.monotonic() + wait_sec
        while True:
            time.sleep(1.0)
            if _server_uses(port, own):
                break
            if time.monotonic() > deadline:
                return {"ok": False, "keys": own, "error": "The SSH server on the phone still uses its old key, or cannot "
                                                           "be checked. Restart the phone, then run the command again."}
    stage.rmdir()
    return {"ok": True, "keys": own, "running": running}


def handle(action: Any, port: Any) -> tuple[int, dict[str, Any]]:
    """The worker's answer to the Master: (HTTP status, body)."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return 400, {"ok": False, "error": "port must be 1..65535"}
    if action not in ("show", "prepare", "activate"):
        return 400, {"ok": False, "error": "unknown action"}
    try:
        with _LOCK:
            return 200, prepare() if action == "prepare" else activate(port) if action == "activate" else show(port)
    except (HostKeyError, OSError, subprocess.SubprocessError) as exc:
        return 500, {"ok": False, "error": str(exc)[:300]}


# ---------------------------------------------------------------------------
# On the Master: the list of accepted keys
# ---------------------------------------------------------------------------

def host_alias(node_id: str) -> str:
    """The name of a phone in our list. Its address may change, and phones on USB can share one."""
    return f"{node_id}.phonecluster"


def known_hosts_path(source: Any) -> Path | None:
    """Beside the cluster.json `source` (its path, or a loaded config) belongs to."""
    if source is not None and not isinstance(source, (str, Path)):
        loaded = getattr(source, "_source", None)
        source = loaded[0] if loaded else None
    return Path(os.path.abspath(source)).with_name(KNOWN_HOSTS_NAME) if source else None


def read_known(path: Path | None) -> dict[str, list[str]]:
    """Accepted keys per name in our list."""
    known: dict[str, list[str]] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="replace") if path is not None else ""
    except OSError:
        return {}
    for line in text.splitlines():
        name, _, rest = line.partition(" ")
        key = clean_key(rest)
        if key:
            known.setdefault(name, []).append(key)
    return known


def _write_text(path: Path, text: str, mode: int) -> None:
    from .state_vault import _atomic_write_bytes

    owner = path.parent.stat()
    _atomic_write_bytes(path, text.encode("utf-8"), mode=mode)
    if hasattr(os, "geteuid") and os.geteuid() == 0 and owner.st_uid:
        os.chown(path, owner.st_uid, owner.st_gid)  # written with sudo, but read by the owner's own `pc`


def set_known(path: Path | None, node_id: str, keys: Iterable[str]) -> bool:
    """Accept exactly these keys for a phone; none forgets it. True if that changed something."""
    if path is None:
        return False
    from .config import exclusive_file_lock

    wanted = clean_keys(list(keys))
    with exclusive_file_lock(path.with_name(f".{path.name}.lock")):
        known = read_known(path)
        if known.get(host_alias(node_id), []) == wanted:
            return False
        known[host_alias(node_id)] = wanted
        lines = ["# SSH host keys of the phones, read over their verified connection. Written by pc; do not edit."]
        lines += [f"{name} {key}" for name in sorted(known) for key in known[name]]
        _write_text(path, "\n".join(lines) + "\n", 0o644)
    return True


def _config_quote(path: Path) -> str:
    return '"' + str(path).replace("%", "%%") + '"'


def ssh_settings(node_id: str, path: Path | None) -> list[tuple[str, str]]:
    """ssh settings that accept only the known keys of this phone. Empty while none are known."""
    if path is None or '"' in str(path) or "\\" in str(path) or not read_known(path).get(host_alias(node_id)):
        return []
    return [("HostKeyAlias", host_alias(node_id)), ("UserKnownHostsFile", _config_quote(path)),
            ("StrictHostKeyChecking", "yes"), ("UpdateHostKeys", "no")]


def ssh_options(node_id: str, path: Path | None) -> list[str]:
    return [part for name, value in ssh_settings(node_id, path) for part in ("-o", f"{name}={value}")]


# ---------------------------------------------------------------------------
# On the Master: asking the phones
# ---------------------------------------------------------------------------

def _phone_port(node: Any) -> int:
    return int(node.adb.remote_ssh_port if getattr(node, "adb", None) is not None else node.ssh_port)


def ask_phone(controller: Any, node: Any, action: str, *, timeout_sec: float = ASK_TIMEOUT_SEC) -> tuple[int, dict[str, Any]]:
    """One step on the phone, strictly over its pinned TLS connection. Status 0: no such connection."""
    from .tls_rotate import _build_rotation_opener, _post_rotate, _resolve_endpoint
    from .workertls import WorkerTLSPolicyError

    try:
        host, port, _plane = _resolve_endpoint(controller, node)
        status, body, error = _post_rotate(
            controller, node, host, port, {"action": action, "port": _phone_port(node)},
            opener=_build_rotation_opener(controller.config), timeout_sec=timeout_sec, path=WORKER_PATH)
    except (WorkerTLSPolicyError, OSError, ValueError) as exc:
        return 0, {"error": str(exc)}
    return status, body if status == 200 else {**body, "error": error}


def learn(controller: Any, nodes: Iterable[Any], *, timeout_sec: float = ASK_TIMEOUT_SEC) -> dict[str, bool]:
    """Ask phones for their keys and accept those from now on. Phones that do not answer keep what is known."""
    path = known_hosts_path(controller.config)
    todo = [n for n in nodes if getattr(n, "tls_fingerprint", "")] if path is not None else []

    def one(node: Any) -> bool:
        status, body = ask_phone(controller, node, "show", timeout_sec=timeout_sec)
        keys = clean_keys(body.get("keys")) if status == 200 else []
        if not keys:
            return False
        if body.get("unfinished"):  # a change was begun: old and new ones may answer
            keys = [*read_known(path).get(host_alias(node.id), []), *keys, *clean_keys(body.get("files")),
                    *clean_keys(body.get("next"))]
        try:
            set_known(path, node.id, keys)
        except (OSError, ValueError):
            return False
        return True

    if not todo:
        return {}
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(todo))) as pool:
        return dict(zip([n.id for n in todo], pool.map(one, todo)))


def learn_over_adb(serial: str, node_id: str, folder: str, config_path: Any, *, cmd_runner: Any = None) -> bool:
    """While the phone is on the USB cable: accept the keys in `folder` on it instead of what answers over the network."""
    from .android_helpers import adb_run_root

    script = f"cat {shlex.quote(folder)}/ssh_host_*_key.pub\n"
    try:
        res = adb_run_root(serial, script, timeout=20.0, cmd_runner=cmd_runner)
        keys = clean_keys((res.stdout or "").splitlines())
        if not keys:
            return False
        set_known(known_hosts_path(config_path), node_id, keys)
        return True
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def learned_ssh_options(controller: Any, node: Any) -> list[str]:
    learn(controller, [node])
    return ssh_options(node.id, known_hosts_path(controller.config))


# ---------------------------------------------------------------------------
# On the Master: phones that share a key
# ---------------------------------------------------------------------------

def _device(node: dict[str, Any]) -> str:
    """Two entries with the same value are one and the same machine."""
    from .config import normalize_host
    from .workertls import is_same_host_endpoint

    if node.get("adb"):
        return f"adb:{node['adb']}"
    host = normalize_host(str(node.get("host") or ""))
    return "this computer" if is_same_host_endpoint(host) else host


def key_problems(nodes: Iterable[dict[str, Any]]) -> tuple[list[list[str]], list[str]]:
    """(groups of phones that share a key, phones that did not finish changing theirs).

    Every entry has `id`, `host`, `adb` (serial, for phones reached through adb) and the phone's `health`.
    """
    by_key: dict[str, dict[str, str]] = {}
    unfinished: list[str] = []
    for node in nodes:
        health = node.get("health")
        facts = health.get("host_facts") if isinstance(health, dict) else None
        if not isinstance(facts, dict):
            continue
        prints = facts.get("ssh_host_keys")
        device = _device(node) if prints else ""
        for print_ in prints[:16] if isinstance(prints, list) else []:
            if isinstance(print_, str):
                by_key.setdefault(print_, {}).setdefault(device, str(node["id"]))
        if facts.get("ssh_host_keys_unfinished") is True:
            unfinished.append(str(node["id"]))
    groups = {tuple(sorted(devices.values())) for devices in by_key.values() if len(devices) > 1}
    return [list(g) for g in sorted(groups)], sorted(unfinished)


def snapshot_entries(snaps: Iterable[Any]) -> list[dict[str, Any]]:
    return [{"id": s.node.id, "host": s.node.host, "adb": s.node.adb.serial if s.node.adb is not None else "",
             "health": s.health if s.online else None} for s in snaps]


SHARED_KEY_TEXT = ("They were set up from the same copied Debian image and have the same SSH key, so one of them, or anyone "
                   "who has a copy of that image, can pose as the others.")
UNFINISHED_TEXT = "It was interrupted. The phone stays reachable; run the command again to finish."


# ---------------------------------------------------------------------------
# On the Master: new keys for a phone
# ---------------------------------------------------------------------------

def _over_ssh(controller: Any, node: Any, action: str, run: Callable[..., Any]) -> None:
    """For phones whose worker has no root: the same step through `sudo` in an SSH session on this terminal."""
    from .ssh_helper import build_ssh_command

    step = f"python3 -B -m phonecluster.ssh_host_keys {action} --port {_phone_port(node)}"
    remote = (f'cd "$HOME/phonecluster" && if command -v sudo >/dev/null 2>&1; then sudo {step}; '
              f"else doas {step}; fi")
    argv = build_ssh_command(controller, node.id, remote_cmd=remote)
    argv.insert(1, "-t")
    if run(argv).returncode != 0:
        raise HostKeyError(f"That did not work on {node.id} (see the message above).")


def renew(controller: Any, node: Any, say: Callable[[str], None] = print, *,
          run: Callable[..., Any] = subprocess.run) -> None:
    """Give one phone new SSH keys. Safe to interrupt at any point and to run again."""
    path = known_hosts_path(controller.config)
    status, now = ask_phone(controller, node, "show", timeout_sec=30.0)
    if status == 404:
        raise HostKeyError(f"{node.id} still runs an older PhoneCluster. Update it with: pc sync --node-id {node.id}")
    if status != 200:
        raise HostKeyError(f"{node.id} does not answer over its verified connection. Is it on, and does `pc status` show it "
                           f"as online? ({str(now.get('error') or status)[:200]})")
    if now.get("running") and not now.get("keys") and not now.get("unfinished"):
        raise HostKeyError(f"{node.id}: another SSH server than the one of its PhoneCluster worker answers on port "
                           f"{_phone_port(node)}, so its keys cannot be changed from here.")
    before = {*read_known(path).get(host_alias(node.id), []), *clean_keys(now.get("files"))}
    by_worker = now.get("can_change") is True

    def step(action: str, timeout_sec: float) -> dict[str, Any]:
        if not by_worker:
            _over_ssh(controller, node, action, run)
            # What the SSH session printed proves nothing, since that may be the other phone.
            code, body = ask_phone(controller, node, "show", timeout_sec=30.0)
            if code == 200 and action == "activate":
                body["ok"] = bool(body.get("keys")) and not body.get("unfinished")
        else:
            code, body = ask_phone(controller, node, action, timeout_sec=timeout_sec)
        if code != 200:
            raise HostKeyError(f"{node.id} did not finish: {str(body.get('error') or code)[:300]}\n"
                               f"It stays reachable. Run this again: {RENEW_COMMAND} {node.id}")
        return body

    coming = clean_keys(now.get("next"))
    if not now.get("unfinished"):
        say(f"{node.id}: creating new SSH keys (up to a minute on an old phone)...")
        coming = clean_keys(step("prepare", CREATE_TIMEOUT_SEC).get("next"))
        if not coming:
            raise HostKeyError(f"{node.id} did not create new keys.")
    # From here on it does not matter which key the phone has when it comes back.
    set_known(path, node.id, [*before, *coming])
    done = step("activate", 60.0)
    keys = clean_keys(done.get("keys"))
    if done.get("ok") is not True or not keys:
        raise HostKeyError(f"{node.id}: {done.get('error') or 'the new keys are not in use yet'} "
                           f"({RENEW_COMMAND} {node.id})")
    set_known(path, node.id, keys)
    replaced = replace_in_user_file(node, before - set(keys), keys)
    say(f"{node.id}: has its own SSH keys now ({fingerprint(keys[0])}).")
    if replaced:
        say(f"  Your {replaced} was updated too.")


def _names_of(node: Any) -> set[str]:
    hosts = {(str(h).strip("[]"), int(node.ssh_port)) for h in (node.host, node.usb_host, node.wifi_host) if h}
    return {host if port == 22 else f"[{host}]:{port}" for host, port in hosts}


def _is_name(pattern: str, names: set[str]) -> bool:
    if not pattern.startswith("|1|"):
        return pattern in names
    try:
        _, _, salt, digest = pattern.split("|")
        raw, want = base64.b64decode(salt), base64.b64decode(digest)
    except (ValueError, binascii.Error):
        return False
    return any(hmac.compare_digest(hmac.new(raw, n.encode(), hashlib.sha1).digest(), want) for n in names)


def replace_in_user_file(node: Any, old: set[str], new: list[str], file: Path | None = None) -> str:
    """Replace this phone's old keys in ~/.ssh/known_hosts, so that a plain `ssh` does not raise an alarm.

    Only lines with one of the old keys and an address of this phone change. Returns the path if there were any.
    """
    file = file or Path.home() / ".ssh" / "known_hosts"
    names = _names_of(node)
    try:
        if file.is_symlink() or not file.is_file():
            return ""
        lines = file.read_text(encoding="utf-8", errors="surrogateescape").splitlines()
        out: list[str] = []
        for line in lines:
            hosts, _, rest = line.partition(" ")
            if clean_key(rest) in old:
                left = [h for h in hosts.split(",") if not _is_name(h, names)]
                if len(left) < len(hosts.split(",")):
                    if left:
                        out.append(f"{','.join(left)} {rest}")
                    continue
            out.append(line)
        if out == lines:
            return ""
        out += [f"{name} {key}" for name in sorted(names) for key in new]
        from .state_vault import _atomic_write_bytes

        _atomic_write_bytes(file, ("\n".join(out) + "\n").encode("utf-8", "surrogateescape"), mode=file.stat().st_mode & 0o777)
    except (OSError, ValueError):
        return ""
    return str(file)


def _cmd_sync_list(config: str, node_ids: list[str]) -> int:
    """For 03_sync_cluster.sh: the ssh value for our list, then one line per phone whose keys are in it."""
    from .config import load_config
    from .master import MasterController

    cfg = load_config(config)
    nodes = [n for n in cfg.nodes if n.id in node_ids]
    learn(MasterController(cfg), nodes)
    path = known_hosts_path(cfg)
    print(_config_quote(path) if path is not None else "")
    for node in nodes:
        if ssh_settings(node.id, path):
            print(node.id)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phonecluster.ssh_host_keys")
    parser.add_argument("action", choices=["show", "prepare", "activate", "sync-list"])
    parser.add_argument("nodes", nargs="*")
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--config", default="")
    args = parser.parse_args(argv)
    if args.action == "sync-list":
        return _cmd_sync_list(args.config, args.nodes)
    status, body = handle(args.action, args.port)
    print(json.dumps(body) if args.action == "show" else body.get("error") or "Done.",
          file=sys.stdout if status == 200 and body.get("ok") else sys.stderr)
    return 0 if status == 200 and body.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
