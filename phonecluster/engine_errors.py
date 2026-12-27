"""Says in plain words why a container did not start or an image did not download, and what to do next.

Docker, Podman and the registries word the same few problems differently. The original text stays at the end,
shortened, for a search or a bug report. Standard library only (Python 3.9+).
"""

from __future__ import annotations

import re
from typing import Callable

_DETAILS_CHARS = 200

_NO_SPACE = re.compile(r"no space left on device|disk quota exceeded|errno 28|not enough (?:free )?(?:disk )?space", re.I)
_PORT = re.compile(r"address already in use|port is already allocated|failed to bind (?:host )?port|errno 98", re.I)
_PORT_NUMBER = re.compile(r"(?:port |port tcp:|port udp:|[\d.\]]:|[\d.]/)(\d{2,5})(?!\d|\.\d)", re.I)
_ARCH = re.compile(r"no matching manifest|no image found in (?:image index|manifest list)|exec format error|"
                   r"does not match the (?:specified|detected host) platform", re.I)
_NO_IMAGE = re.compile(r"manifest unknown|manifest for .* not found|repository .* not found|name unknown|"
                       r"requested access to the resource is denied|pull access denied|unauthorized", re.I)
_LIMIT = re.compile(r"toomanyrequests|rate limit|too many requests", re.I)
_NO_NET = re.compile(r"no such host|name resolution|server misbehaving|network is unreachable|no route to host|i/o timeout|"
                     r"tls handshake timeout|client\.timeout|dial tcp|connection (?:refused|reset)|unexpected eof|context deadline exceeded", re.I)
_NO_ENGINE = re.compile(r"cannot connect to the docker daemon|is the docker daemon running|docker\.sock|podman\.sock|"
                        r"no such file or directory: '(?:docker|podman)'", re.I)
_NO_MEMORY = re.compile(r"cannot allocate memory|errno 12|out of memory|minimum memory limit", re.I)
_NO_PROCESSES = re.compile(r"too many open files|resource temporarily unavailable|can't start new thread", re.I)


def _short(raw: str) -> str:
    text = " ".join(str(raw or "").split())
    return text if len(text) <= _DETAILS_CHARS else "..." + text[-_DETAILS_CHARS:]


def explain(raw: str, *, port_user: Callable[[int], str] | None = None) -> str:
    """`raw` in plain words with the next step, or shortened as it is when the problem is not a known one.

    `port_user(port)` names the app of this phone that uses a port, or gives ''.
    """
    text = str(raw or "")
    if _NO_SPACE.search(text):
        plain = ("This phone's storage is full. Free some space, then try again: delete photos and videos, or an app you no "
                 "longer need together with its data (`pc apps remove <app> --purge-data`)")
    elif _PORT.search(text):
        ports = [int(m) for m in _PORT_NUMBER.findall(text)]
        port = next((p for p in ports if port_user is not None and port_user(p)), ports[0] if ports else 0)
        user = port_user(port) if port and port_user is not None else ""
        which = f"Port {port}" if port else "A port of this app"
        plain = (f"{which} is already used by '{user}' on this phone. Stop that app (`pc apps stop {user}`) or put this one on "
                 "another phone with --node" if user else
                 f"{which} is already used by another program on this phone. Stop that program, or put the app on another "
                 "phone with --node")
    elif _ARCH.search(text):
        plain = "This app has no version for this phone's processor. Use another phone or another app"
    elif _LIMIT.search(text):
        plain = "The download service refuses more downloads for now. Try again in an hour"
    elif _NO_IMAGE.search(text):
        plain = "This version of the app does not exist where it is downloaded from. Check the image name in the app's profile, or run `pc update`"
    elif _NO_ENGINE.search(text):
        plain = "Docker does not answer on this phone. Restart the phone, then look at `pc doctor`"
    elif _NO_NET.search(text):
        plain = "This phone could not reach the internet. Check its Wi-Fi or cable, then try again"
    elif _NO_MEMORY.search(text):
        plain = "This phone has too little free memory. Stop an app there (`pc apps ps`, `pc apps stop <app>`) or use another phone"
    elif _NO_PROCESSES.search(text):
        plain = "This phone is out of processes or open files. Stop an app there or restart the phone, then try again"
    else:
        return _short(text)
    return f"{plain}. (Details: {_short(text)})"
