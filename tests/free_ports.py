"""Free ports for tests that start a server a moment after choosing its port.

Asking the system for "any free port" gives one from the range it also uses for outgoing connections,
so on a busy machine another connection can take it before the server starts. These ports lie below
that range, and test files running side by side each get their own block.
"""

from __future__ import annotations

import os
import random
import socket

_FIRST, _BLOCK, _BLOCKS = 20000, 200, 40  # 20000-27999; Linux hands out 32768 and up by default
_next = random.randrange(_BLOCK)


def free_port() -> int:
    """A port that is free for both TCP and UDP, and not handed out twice in a row."""
    global _next
    base = _FIRST + (os.getpid() % _BLOCKS) * _BLOCK
    for _ in range(_BLOCK):
        port = base + _next % _BLOCK
        _next += 1
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                tcp.bind(("0.0.0.0", port))
                udp.bind(("0.0.0.0", port))
        except OSError:
            continue
        return port
    raise RuntimeError("no free port found")
