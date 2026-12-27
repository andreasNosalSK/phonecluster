#!/usr/bin/env python3
"""A fake `ssh` for tests: one simulated Linux phone that runs commands in a sandboxed HOME on this machine.

State in $FAKE_SSH_DIR/phone.json: {"root": "/abs/phone", "probe": "key=value lines", "fail_install": false}.
Every call is logged to $FAKE_SSH_DIR/calls.jsonl as {"argv": [...], "stdin": "..."} (stdin only if text),
so tests can check that the PIN never appears in argv.

- `ssh ... -- target "sh -s"` with the probe script on stdin prints the canned probe answer;
- commands starting with sudo/doas are only logged (and succeed unless fail_install);
- `-O exit` (closing the shared connection) succeeds;
- anything else runs with bash in the phone's HOME, stdin and stdout passed straight through.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    state_dir = Path(os.environ["FAKE_SSH_DIR"])
    phone = json.loads((state_dir / "phone.json").read_text())
    if "-O" in argv:
        return 0
    remote = argv[-1]
    data = sys.stdin.buffer.read() if remote in {"sh -s"} or remote.startswith("umask 077") else b""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = "<binary>"
    with (state_dir / "calls.jsonl").open("a") as fh:
        fh.write(json.dumps({"argv": argv, "stdin": text[:4000]}) + "\n")
    if remote == "sh -s" and text.startswith("#pc-probe"):
        sys.stdout.write(phone["probe"])
        return 0
    if remote.startswith(("sudo ", "doas ")):
        return 1 if phone.get("fail_install") else 0
    if remote.startswith("loginctl "):
        print(phone.get("linger", "no"))
        return 0
    root = Path(phone["root"])
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PHONECLUSTER", "PYTHON", "FAKE_SSH"))}
    env.update(HOME=str(root / "home"), PHONECLUSTER_NO_BOOT_SETUP="1", **phone.get("env", {}))
    if data:
        return subprocess.run(["bash", "-c", remote], input=data, env=env, cwd=str(root / "home")).returncode
    return subprocess.run(["bash", "-c", remote], env=env, cwd=str(root / "home")).returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
