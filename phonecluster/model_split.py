"""Run one language model that is too big for one phone, with its layers split over several phones.

llama.cpp can keep some layers of a model in the memory of other devices (its RPC backend). This module
turns that into normal PhoneCluster apps:

    info = read_gguf_info("https://huggingface.co/<repo>/resolve/main/<file>.gguf")
    plan = plan_model_split(info, phones_from_snapshots(controller.poll_health()), ctx=2048)
    profiles = build_model_profiles(plan, "big-chat", info["pinned_url"], info["sha256"])

The head phone holds the model file, answers the chat API and computes the first layers. Each part phone
lends its memory and computes the layers it holds. The phones work one after another, so a split adds
memory, not speed. Measured numbers and limits are in docs/WORKLOADS.md, section 3.

Only the header of a model file is read here. Files and servers are untrusted: every length is checked
before it is used, and at most `MAX_HEADER_BYTES` are read. Python standard library only.
"""

from __future__ import annotations

import http.client
import ipaddress
import math
import re
import socket
import struct
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .allowfrom import validate_allow_from
from .auth import build_public_https_opener
from .config import is_loopback_or_unspecified_host, validate_app_name, validate_node_id

# The start script runs the official llama.cpp release build of this version on every phone, because the
# published images are built without RPC. The image only supplies curl and the system libraries.
LLAMA_IMAGE = "ghcr.io/ggml-org/llama.cpp:server-b13681"
START_SCRIPT = "scripts/apps/llama_split_start.sh"
RPC_PORT = 50152
API_PORT = 8117
MAX_PARTS = 15  # a stack has at most 16 apps, and one of them is the head
MIN_CTX, MAX_CTX = 256, 131072

MIB = 1024 * 1024
MAX_HEADER_BYTES = 64 * MIB
_FIRST_READ, _NEXT_READ = 2 * MIB, 6 * MIB
_MAX_KEYS = 4096
_MAX_TENSORS = 20_000
_MAX_ARRAY = 2_000_000
_MAX_KEY_BYTES = 1024
_MAX_LAYERS = 1024
_HTTP_TIMEOUT_SEC = 30.0
_PUBLIC_LIMIT_SEC = 60.0  # for all requests of one header together

_BATCH = 128  # --ubatch-size of the start script
_PART_BASE_MB = 64
_HEAD_BASE_MB = 128

# GGUF value types with a fixed size: type number -> struct format
_SCALARS = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}
_STRING, _ARRAY = 8, 9
_LENGTH = struct.Struct("<Q")
_LAYER_RE = re.compile(r"^blk\.(\d{1,4})\.")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_HF_PATH_RE = re.compile(r"^/([^/]+/[^/]+)/(?:resolve|blob)/([^/]+)/(.+)$")

# Not plain text generation: these files hold an encoder, an embedding model or a picture/speech part.
_NOT_CHAT = frozenset({
    "bert", "modern-bert", "nomic-bert", "nomic-bert-moe", "neo-bert", "jina-bert-v2", "jina-bert-v3", "eurobert",
    "gemma-embedding", "t5", "t5encoder", "clip", "wavtokenizer-dec",
})
# These keep a running state instead of (or next to) a normal context, so the memory plan would be wrong.
_STATEFUL = frozenset({
    "mamba", "mamba2", "rwkv6", "rwkv6qwen2", "rwkv7", "arwkv7", "jamba", "falcon-h1", "granitehybrid", "nemotron_h",
    "nemotron_h_moe", "plamo2", "lfm2", "lfm2moe", "qwen3next", "kimi-linear",
})


# ---------------------------------------------------------------------------
# Reading the header of a model file
# ---------------------------------------------------------------------------

Fetch = Callable[[int, int], bytes]  # (offset, length) -> up to `length` bytes


class _Header:
    """Reads the start of a file piece by piece, never more than MAX_HEADER_BYTES."""

    def __init__(self, fetch: Fetch, size: int) -> None:
        self._fetch, self._size = fetch, size
        self._data = bytearray()
        self.pos = 0

    def _need(self, count: int) -> int:
        start, end = self.pos, self.pos + count
        if end > self._size:
            raise ValueError("The model file is cut off or damaged: its header points past the end of the file")
        if end > MAX_HEADER_BYTES:
            raise ValueError(f"The header of this model file is larger than {MAX_HEADER_BYTES // MIB} MB; refusing to read on")
        while len(self._data) < end:
            have = len(self._data)
            # Two reads are enough for most models: the word list of a new one makes the header 5 to 8 MB long.
            want = min(max(_NEXT_READ if have else _FIRST_READ, have, end - have), MAX_HEADER_BYTES - have, self._size - have)
            piece = self._fetch(have, want)
            if not piece or len(piece) > want:
                raise ValueError("The model file could not be read completely")
            self._data += piece
        self.pos = end
        return start

    def scalar(self, fmt: str) -> Any:
        start = self._need(struct.calcsize("<" + fmt))
        return struct.unpack_from("<" + fmt, self._data, start)[0]

    def skip(self, count: int) -> None:
        self._need(count)

    def skip_texts(self, count: int) -> None:
        """Pass over `count` strings. A word list has hundreds of thousands, so those in memory take a short way."""
        length_at = _LENGTH.unpack_from
        while count:
            data, pos, have = self._data, self.pos, len(self._data)
            while count and pos + 8 <= have:
                after = pos + 8 + length_at(data, pos)[0]
                if after > have:
                    break
                pos, count = after, count - 1
            self.pos = pos
            if count:  # this one is not in memory completely
                self.skip(self.scalar("Q"))
                count -= 1

    def text(self, limit: int | None = None) -> str:
        length = self.scalar("Q")
        if limit is not None and length > limit:
            raise ValueError("The model file has a name that is far too long; it is damaged or not a real model")
        start = self._need(length)
        return self._data[start:start + min(length, 4096)].decode("utf-8", errors="replace")

    def value(self, kind: int) -> Any:
        """A value; an array comes back as ('array', length, largest number in it or None)."""
        if kind in _SCALARS:
            return self.scalar(_SCALARS[kind])
        if kind == _STRING:
            return self.text()
        if kind != _ARRAY:
            raise ValueError(f"The model file uses an unknown value type ({kind}); it is damaged or too new")
        item, count = self.scalar("I"), self.scalar("Q")
        if count > _MAX_ARRAY:
            raise ValueError("The model file has an impossibly long list in its header")
        if item == _STRING:
            self.skip_texts(count)
            return ("array", count, None)
        if item not in _SCALARS:
            raise ValueError("The model file has a nested list in its header, which is not supported")
        fmt = f"<{count}{_SCALARS[item]}"
        start = self._need(struct.calcsize(fmt))
        if count > _MAX_LAYERS:
            return ("array", count, None)
        return ("array", count, max(struct.unpack_from(fmt, self._data, start), default=0))


def _whole(meta: Mapping[str, Any], key: str, default: int | None = None, *, low: int = 1, high: int = 1 << 24) -> int:
    value = meta.get(key, default)
    if isinstance(value, tuple):  # one number per layer: plan with the largest
        value = value[2]
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"The model file has no usable '{key}' in its header")
    return value


def parse_gguf_header(fetch: Fetch, size: int) -> dict[str, Any]:
    """What the planner needs from a GGUF header. `fetch` returns bytes, `size` is the size of the file."""
    head = _Header(fetch, size)
    if size < 24 or head.scalar("4s") != b"GGUF":
        raise ValueError("This is not a GGUF model file")
    version = head.scalar("I")
    if version not in (2, 3):
        raise ValueError(f"GGUF version {version} is not supported (only 2 and 3, little-endian)")
    tensor_count, key_count = head.scalar("Q"), head.scalar("Q")
    if not 1 <= tensor_count <= _MAX_TENSORS or key_count > _MAX_KEYS:
        raise ValueError("The model file has impossible counts in its header; it is damaged or not a real model")

    meta: dict[str, Any] = {}
    for _ in range(key_count):
        key = head.text(_MAX_KEY_BYTES)
        meta[key] = head.value(head.scalar("I"))

    arch = str(meta.get("general.architecture") or "")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", arch):
        raise ValueError("The model file does not say which model family it is")
    split_count = meta.get("split.count", 0)
    if isinstance(split_count, int) and split_count > 1:
        raise ValueError(
            f"This model is stored in {split_count} files. Only single-file models work: pick another file of it, "
            "or join them with llama-gguf-split --merge"
        )

    offsets: list[tuple[int, str]] = []
    for _ in range(tensor_count):
        name = head.text(_MAX_KEY_BYTES)
        dims = head.scalar("I")
        if not 0 <= dims <= 8:
            raise ValueError("The model file describes a tensor with impossible dimensions")
        head.skip(8 * dims + 4)  # its shape and number format; the size follows from the offsets
        offsets.append((head.scalar("Q"), name))
    alignment = _whole(meta, "general.alignment", 32, high=1 << 20)
    data_bytes = size - math.ceil(head.pos / alignment) * alignment
    offsets.sort()
    if data_bytes <= 0 or offsets[-1][0] >= data_bytes:
        raise ValueError("The model file is cut off: some of its data is missing")

    layers = _whole(meta, f"{arch}.block_count", high=_MAX_LAYERS)
    layer_bytes, shared = [0] * layers, 0
    for (start, name), end in zip(offsets, [o for o, _ in offsets[1:]] + [data_bytes]):
        match = _LAYER_RE.match(name)
        if match and int(match.group(1)) < layers:
            layer_bytes[int(match.group(1))] += end - start
        else:
            shared += end - start

    embedding = _whole(meta, f"{arch}.embedding_length")
    heads = _whole(meta, f"{arch}.attention.head_count", 1, low=0) or 1
    kv_heads = _whole(meta, f"{arch}.attention.head_count_kv", heads, low=0)
    key_len = _whole(meta, f"{arch}.attention.key_length", max(1, embedding // heads))
    value_len = _whole(meta, f"{arch}.attention.value_length", max(1, embedding // heads))
    tokens = meta.get("tokenizer.ggml.tokens")
    vocab = tokens[1] if isinstance(tokens, tuple) else _whole(meta, f"{arch}.vocab_size", 0, low=0)
    return {
        "name": re.sub(r"[^\w .:()+-]", "", str(meta.get("general.name") or ""))[:80].strip() or arch,
        "architecture": arch,
        "size_bytes": size,
        "layer_count": layers,
        "layer_bytes": layer_bytes,
        "shared_bytes": shared,
        "embedding_length": embedding,
        "context_length": _whole(meta, f"{arch}.context_length", 0, low=0, high=1 << 31),
        "vocab_size": vocab,
        # llama.cpp keeps two 16-bit numbers per value for every token of the context, in each layer
        "context_bytes_per_token": 2 * kv_heads * (key_len + value_len) * layers,
    }


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    """Follows redirects to https addresses only, and remembers what Hugging Face says about the file."""

    max_redirections = 5

    def __init__(self) -> None:
        self.facts: dict[str, str] = {}

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        _check_https(newurl)
        if (urllib.parse.urlsplit(req.full_url).hostname or "") == "huggingface.co":
            for key in ("X-Linked-ETag", "X-Repo-Commit"):
                if headers.get(key):
                    self.facts.setdefault(key, str(headers[key]).strip('"').lower())
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _check_https(url: str) -> urllib.parse.SplitResult:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ValueError("The model address must start with https:// and contain no login")
    # Braces too: "{{secret:...}}" in the address would be filled in when the app is deployed, and sent to that server
    if re.search(r"[\s\"'\\<>`{}]", url) or len(url) > 2000:
        raise ValueError("The model address contains characters that are not allowed")
    return parts


def _http_reader(url: str, public_only: bool = False) -> tuple[Fetch, int, dict[str, str]]:
    """`(fetch, size of the file, facts from Hugging Face)` for a web address."""
    redirects = _HttpsOnly()
    opener = build_public_https_opener(redirects, limit_sec=_PUBLIC_LIMIT_SEC) if public_only else urllib.request.build_opener(redirects)

    def get(offset: int, length: int) -> tuple[bytes, int]:
        req = urllib.request.Request(url, headers={
            "Range": f"bytes={offset}-{offset + length - 1}", "User-Agent": "PhoneCluster", "Accept-Encoding": "identity",
        })
        try:
            with opener.open(req, timeout=_HTTP_TIMEOUT_SEC) as resp:
                found = re.fullmatch(r"bytes (\d{1,15})-\d{1,15}/(\d{1,15})", str(resp.headers.get("Content-Range") or ""))
                if resp.status != 206 or not found or int(found.group(1)) != offset:
                    raise ValueError("This server cannot send parts of a file, so the model cannot be checked before the download")
                return resp.read(length), int(found.group(2))
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            hint = " (it may need a login or an accepted licence, which is not supported)" if code in (401, 403) else ""
            raise ValueError(f"The server refused the model file: HTTP {code}{hint}") from None
        except TimeoutError:
            raise ValueError("The server of the model file is too slow; try again later or use another address") from None
        except http.client.HTTPException:
            raise ValueError("The server of the model file did not answer properly; try again later") from None
        except (urllib.error.URLError, OSError) as exc:
            raise ValueError(f"Could not reach the model file: {getattr(exc, 'reason', exc)}") from None

    first, size = get(0, _FIRST_READ)

    def fetch(offset: int, length: int) -> bytes:
        if offset < len(first):
            return first[offset:offset + length]
        data, now = get(offset, length)
        if now != size:
            raise ValueError("The model file changed while it was being read; try again")
        return data

    return fetch, size, redirects.facts


def read_gguf_info(source: str | Path, *, public_only: bool = False) -> dict[str, Any]:
    """Facts about a GGUF model from a local file or an https address, without downloading the model.

    Besides the header facts of `parse_gguf_header`: `source`, `pinned_url` (an address whose content cannot
    change, for Hugging Face) and `sha256` (from Hugging Face, else None: the caller must then ask for it).
    `public_only` is for a source somebody typed into a web page: no local files, no private addresses (also not
    after a redirect), and an end after `_PUBLIC_LIMIT_SEC` seconds.
    Raises ValueError with a readable message.
    """
    text = str(source)
    if "://" not in text and not public_only:
        path = Path(text).expanduser()
        try:
            with path.open("rb") as fh:
                size = path.stat().st_size

                def read(offset: int, length: int) -> bytes:
                    fh.seek(offset)
                    return fh.read(length)

                info = parse_gguf_header(read, size)
        except OSError as exc:
            raise ValueError(f"Could not read {path}: {exc.strerror or exc}") from None
        return {**info, "source": str(path), "pinned_url": None, "sha256": None}

    parts = _check_https(text)
    hf = _HF_PATH_RE.match(parts.path) if parts.hostname == "huggingface.co" else None
    url = f"https://huggingface.co/{hf.group(1)}/resolve/{hf.group(2)}/{hf.group(3)}" if hf else text
    fetch, size, facts = _http_reader(url, public_only)
    info = parse_gguf_header(fetch, size)
    sha, commit = facts.get("X-Linked-ETag", ""), facts.get("X-Repo-Commit", "")
    if hf and _COMMIT_RE.fullmatch(commit):
        url = f"https://huggingface.co/{hf.group(1)}/resolve/{commit}/{hf.group(3)}"
    return {**info, "source": text, "pinned_url": url, "sha256": sha if _SHA256_RE.fullmatch(sha) else None}


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------

def context_memory_mb(info: Mapping[str, Any], ctx: int) -> int:
    """Memory for the conversation itself: it grows with the context size, not with the model file."""
    return math.ceil(int(info["context_bytes_per_token"]) * ctx / MIB)


def _usable_mb(phone: Mapping[str, Any]) -> int:
    """Free memory minus a margin. Android closes apps when memory gets short, so the margin is not small."""
    free, total = int(phone.get("ram_free_mb") or 0), int(phone.get("ram_total_mb") or 0)
    return max(0, free - max(256, total // 10))


def _unusable_reason(phone: Mapping[str, Any]) -> str:
    if str(phone.get("arch") or "").lower() not in {"arm64", "aarch64", "amd64", "x86_64"}:
        return "not a 64-bit ARM or x86 device"
    if phone.get("tier") == 2 and not phone.get("podman"):
        return "Tier 2 without Podman, so it cannot run containers"
    if phone.get("tier") not in (2, 3):
        return "cannot run containers (Tier 3, or Tier 2 with Podman, is needed)"
    return ""


def _fill(costs: Sequence[float], rooms: Sequence[float]) -> list[int] | None:
    """Layers per phone, in order, so that every phone is about equally full. None when they do not fit."""
    def run(share: float) -> list[int] | None:
        counts, nxt = [], 0
        for idx, room in enumerate(rooms):
            used, count = 0.0, 0
            while nxt < len(costs) and used + costs[nxt] <= room * share + 1e-6:
                used += costs[nxt]
                nxt, count = nxt + 1, count + 1
            counts.append(count)
        return counts if nxt == len(costs) else None

    # The smallest share of their room at which everything still fits is the most even split.
    if run(1.0) is None:
        return None
    low, high = 0.0, 1.0
    for _ in range(24):
        mid = (low + high) / 2
        low, high = (low, mid) if run(mid) is not None else (mid, high)
    return run(high)


def plan_model_split(info: Mapping[str, Any], phones: Iterable[Mapping[str, Any]], ctx: int = 2048) -> dict[str, Any]:
    """Decide which phones hold which layers. Pure: no network, no clock, nothing is deployed.

    Each phone is `{node_id, ram_free_mb, ram_total_mb, cpu_score, tier, arch}`, optionally with
    `addresses` (needed later to let only the head's phone reach the parts), `podman` (Tier 2) and
    `disk_free_mb`. See `phones_from_snapshots`.

    The result has `mode`: "single" (fits on one phone, which is faster), "split" or "refused", plus
    `ok`, `summary`, `explanation` (plain sentences), `missing_mb`, `head` and `parts`.
    """
    if isinstance(ctx, bool) or not isinstance(ctx, int) or not MIN_CTX <= ctx <= MAX_CTX:
        raise ValueError(f"The context size must be a whole number from {MIN_CTX} to {MAX_CTX}")
    notes: list[str] = []
    trained = int(info.get("context_length") or 0)
    if trained and ctx > trained:
        notes.append(f"This model was made for at most {trained} tokens of context, so {trained} is used instead of {ctx}.")
        ctx = trained

    layers, arch = int(info["layer_count"]), str(info["architecture"])
    context_mb = context_memory_mb(info, ctx)
    work_mb = _BATCH * int(info["embedding_length"]) * 96 / MIB  # room for the numbers in flight
    costs = [(size / MIB + context_mb / layers) * 1.05 for size in info["layer_bytes"]]
    head_fixed = _HEAD_BASE_MB + work_mb + int(info["shared_bytes"]) / MIB + _BATCH * int(info["vocab_size"]) * 4 / MIB
    part_fixed = _PART_BASE_MB + work_mb
    needed = math.ceil(head_fixed + sum(costs))
    file_mb = math.ceil(int(info["size_bytes"]) / MIB)
    base = {
        "ok": False, "mode": "refused", "ctx": ctx, "needed_mb": needed, "missing_mb": 0, "head": None, "parts": [],
        "model": {k: info.get(k) for k in ("name", "architecture", "size_bytes", "layer_count")},
    }

    def refuse(summary: str, *more: str, missing: int = 0) -> dict[str, Any]:
        return {**base, "missing_mb": missing, "summary": summary, "explanation": [summary, *more, *notes]}

    if arch in _NOT_CHAT:
        return refuse(f"'{arch}' is not a chat model (it is an encoder, embedding or picture part), so it cannot be used here.")
    if arch in _STATEFUL:
        return refuse(f"Models of the '{arch}' family use memory in another way than this plan can count. Splitting them is not supported.")

    usable: list[dict[str, Any]] = []
    seen: set[str] = set()
    for phone in phones:
        node_id = validate_node_id(str(phone.get("node_id") or ""))
        if node_id in seen:
            raise ValueError(f"Phone '{node_id}' is listed twice")
        seen.add(node_id)
        reason = _unusable_reason(phone)
        if reason:
            notes.append(f"{node_id} is left out: {reason}.")
            continue
        usable.append({
            "node_id": node_id, "room": _usable_mb(phone), "cpu": float(phone.get("cpu_score") or 0.0),
            "disk": phone.get("disk_free_mb"), "addresses": list(phone.get("addresses") or []),
        })
    usable.sort(key=lambda p: (-p["room"], -p["cpu"], p["node_id"]))
    need_text = (f"{info['name']} needs about {needed} MB of memory on one phone: the model itself, {context_mb} MB for "
                 f"a context of {ctx} tokens, and working space.")
    if not usable:
        return refuse("No phone in this cluster can run containers for this.", need_text, missing=needed)

    def can_store(phone: Mapping[str, Any]) -> bool:
        return phone["disk"] is None or phone["disk"] >= file_mb + 512

    def arrange(group: list[dict[str, Any]]) -> list[tuple[dict[str, Any], int]] | None:
        """The head first, then the parts, each with its number of layers. The fastest phone that can be head is."""
        for head in sorted(group, key=lambda p: (-p["cpu"], -p["room"], p["node_id"])):
            if head["room"] < head_fixed or not can_store(head):
                continue
            order = [head, *(p for p in group if p is not head)]
            counts = _fill(costs, [head["room"] - head_fixed, *(max(0.0, p["room"] - part_fixed) for p in order[1:])])
            if counts is not None and all(counts[1:]):
                return list(zip(order, counts))
        return None

    placed: list[tuple[dict[str, Any], int]] | None = None
    group: list[dict[str, Any]] = []
    for size in range(1, min(len(usable), MAX_PARTS + 1) + 1):
        group = usable[:size]
        placed = arrange(group)
        if placed is None:  # perhaps the phones with the most memory have no room for the file
            storer = next((p for p in usable[size:] if can_store(p)), None)
            if storer is not None and not any(can_store(p) for p in group):
                group = [*group[:-1], storer]
                placed = arrange(group)
        if placed is not None:
            break
    if placed is None:
        room = sum(p["room"] for p in usable[:MAX_PARTS + 1])
        want = head_fixed + sum(costs) + part_fixed * (min(len(usable), MAX_PARTS + 1) - 1)
        if not any(can_store(p) for p in usable):
            return refuse(f"No phone has {file_mb + 512} MB of free storage for the model file.", need_text)
        missing = max(math.ceil(want - room), math.ceil(max(costs)))
        return refuse(
            f"This model does not fit: about {missing} MB of free memory is missing.", need_text,
            f"The {min(len(usable), MAX_PARTS + 1)} usable phones can give {room} MB together, after a safety margin on each.",
            "Stop apps you do not need, add a phone, choose a smaller file of this model (for example Q4 instead of "
            "Q8) or a smaller context.", missing=missing)

    # Same number of phones, but faster ones where they fit too: every phone in the chain has to wait for the others.
    for candidate in sorted((p for p in usable if p not in group), key=lambda p: -p["cpu"]):
        slowest = min(group, key=lambda p: p["cpu"])
        if candidate["cpu"] <= slowest["cpu"]:
            break
        trial = [candidate if p is slowest else p for p in group]
        better = arrange(trial)
        if better is not None:
            group, placed = trial, better

    members = []
    first = 0
    for idx, (phone, count) in enumerate(placed):
        need = (part_fixed if idx else head_fixed) + sum(costs[first:first + count])
        members.append({
            "node_id": phone["node_id"], "addresses": phone["addresses"], "layers": count,
            "first_layer": first, "need_mb": math.ceil(need),
            # A cap a little above the need. The phone's own margin stays untouched.
            "limit_mb": max(math.ceil(need), min(phone["room"], math.ceil(need * 1.15) + 64)),
        })
        first += count
    head, parts = members[0], members[1:]
    result = {**base, "ok": True, "head": head, "parts": parts, "mode": "split" if parts else "single"}
    if not parts:
        summary = f"{info['name']} fits on one phone ({head['node_id']}). That is faster than splitting it, so nothing is split."
        return {**result, "summary": summary, "explanation": [summary, need_text, *notes]}
    summary = f"{info['name']} is split over {len(members)} phones, because no single phone has room for it."
    explanation = [
        summary, need_text,
        f"{head['node_id']} is the head: it stores the model file ({file_mb} MB), answers the chat and computes "
        f"{head['layers']} of {layers} layers ({head['need_mb']} MB).",
        *(f"{p['node_id']} computes layers {p['first_layer'] + 1} to {p['first_layer'] + p['layers']} ({p['need_mb']} MB)."
          for p in parts),
        "The phones work one after another. A split makes room for a bigger model, it does not make it faster.",
        "If one of these phones goes away, the chat stops until it is back.",
    ]
    # llama.cpp counts the output step as one more layer of the last device.
    shares = [p["layers"] for p in parts]
    shares[-1] += 1
    return {**result, "summary": summary, "explanation": [*explanation, *notes], "tensor_split": shares, "split_layers": sum(shares)}


# ---------------------------------------------------------------------------
# From the cluster to the planner, and from the plan to apps
# ---------------------------------------------------------------------------

def model_app_name(source: str) -> str:
    """A name for the app from the name of the model file."""
    stem = re.sub(r"[^a-z0-9]+", "-", re.split(r"[/\\]", source.split("?")[0])[-1].lower().removesuffix(".gguf")).strip("-")
    return stem[:38].strip("-") or "split-model"


def download_source(info: Mapping[str, Any], sha256: str | None = None) -> tuple[str, str]:
    """The address and checksum the head phone needs to download the model itself."""
    if not info.get("pinned_url"):
        raise ValueError("the phones download the model themselves, so give its https address instead of a local file")
    checksum = info.get("sha256") or sha256
    if not checksum:
        raise ValueError("this site does not tell the file's checksum; add it with --sha256")
    return str(info["pinned_url"]), str(checksum)


def model_apps(plan: Mapping[str, Any], name: str, model_url: str, sha256: str) -> dict[str, Any]:
    """The apps of an accepted plan the way `app_split.write_split` saves them. A model on one phone has no `stack`."""
    built = build_model_profiles(plan, name, model_url, sha256)
    stack = built.pop() if len(built) > 1 else None
    return {"profiles": built, "stack": stack, "unpinned": []}


def plan_still_fits(plan: Mapping[str, Any], phones: Iterable[Mapping[str, Any]]) -> bool:
    """Whether every phone of an accepted plan can still take its layers and has the address the plan counts on."""
    now = {str(p["node_id"]): p for p in phones}
    file_mb = math.ceil(int(plan["model"]["size_bytes"]) / MIB)
    for member in (plan["head"], *plan["parts"]):
        phone = now.get(member["node_id"])
        if phone is None or _unusable_reason(phone) or _usable_mb(phone) < member["need_mb"] or list(phone.get("addresses") or []) != member["addresses"]:
            return False
    disk = now[plan["head"]["node_id"]].get("disk_free_mb")
    return disk is None or disk >= file_mb + 512


def node_addresses(node: Any) -> list[str]:
    """Every address a phone may connect from, for `allow_from`."""
    return host_addresses(node.all_hosts())


def host_addresses(hosts: Iterable[str]) -> list[str]:
    """`hosts` as `allow_from` entries. Host names are looked up; loopback is left out."""
    found: list[str] = []
    for host in hosts:
        try:
            entries = validate_allow_from([host])
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            except (OSError, UnicodeError):
                continue
            entries = sorted({str(i[4][0]) for i in infos if "%" not in str(i[4][0])})
        found.extend(e for e in entries if not is_loopback_or_unspecified_host(e) and e not in found)
    return found


def phones_from_snapshots(snapshots: Iterable[Any], *, quarantined: Iterable[str] = ()) -> list[dict[str, Any]]:
    """The planner's phone list from `controller.poll_health()`. Phones that cannot take apps now are left out."""
    from .apps import ALLOW_FROM_FEATURE, tier2_podman_ready
    from .platform_detect import extract_node_arch
    from .routing import resolve_node_tier_and_pool

    blocked, phones = set(quarantined), []
    for snap in snapshots:
        health = snap.health if isinstance(snap.health, dict) else {}
        if not snap.online or snap.node.id in blocked or getattr(snap.node, "cordoned", False) or health.get("overheated"):
            continue
        if ALLOW_FROM_FEATURE not in (health.get("service_features") or []):
            continue  # an old PhoneCluster there could not keep strangers away from a part
        tier, _pool = resolve_node_tier_and_pool(snap.node, health)
        tools = health.get("tools") if isinstance(health.get("tools"), dict) else {}
        if tier == 3 and tools.get("docker") is False:
            continue
        free = int(health.get("mem_available_mb") or 0) - int(health.get("ram_reserved_mb") or 0)
        disk = health.get("disk_free_gb")
        phones.append({
            "node_id": snap.node.id, "ram_free_mb": max(0, free), "ram_total_mb": int(health.get("mem_total_mb") or 0),
            "cpu_score": float(health.get("cpu_cores") or 1), "tier": tier, "arch": extract_node_arch(health),
            "podman": tier2_podman_ready(health), "addresses": node_addresses(snap.node),
            "disk_free_mb": int(float(disk) * 1024) if isinstance(disk, (int, float)) and not isinstance(disk, bool) else None,
        })
    return phones


def _app(name: str, role: str, member: Mapping[str, Any], description: str, notes: str, *,
         port: dict[str, Any], env: dict[str, str], tags: list[str]) -> dict[str, Any]:
    return {
        "name": name, "type": "app", "mode": "service", "category": "ai", "tags": ["llm", "llama-cpp", "split-model", *tags],
        "description": description[:300], "hardware_notes": notes[:300], "arches": ["arm64", "amd64"],
        "min_ram_mb": member["need_mb"], "max_ram_mb": member["limit_mb"], "max_cpus": 4.0,
        "thermal_pausable": True, "preferred_tiers": [3, 2], "persistent_dir": name, "ports": [port],
        "env_defaults": {"LLAMA_THREADS": "4", **env},
        "adapters": {"tier3_docker": {
            "image": LLAMA_IMAGE, "network_mode": "bridge", "install_script": START_SCRIPT, "entrypoint": "/bin/sh",
            "command": [f"/data/{START_SCRIPT.rsplit('/', 1)[1]}", role],
            "mounts": [{"subpath": "data", "container": "/data"}], "run_as_worker_user": True,
            "cap_drop": ["ALL"], "no_new_privileges": True, "read_only": True, "tmpfs": ["/tmp:rw,nosuid,nodev,size=16m"],
            "pids_limit": 256,
        }},
    }


def build_model_profiles(plan: Mapping[str, Any], name: str, model_url: str, sha256: str, *,
                         api_port: int = API_PORT, rpc_port: int = RPC_PORT) -> list[dict[str, Any]]:
    """The app profiles for `plan`, ready for `AppCatalog.import_profile`: parts, head, and the stack last.

    `<name>` is the head with the chat API, `<name>-part-1..N` lend memory, and `<name>-stack` deploys them
    all on the planned phones. A model that fits on one phone gives only `<name>`; deploy it with
    `target_node=plan["head"]["node_id"]`.

    llama.cpp RPC has no login. So every part's port carries an `allow_from` with the addresses of the
    head's phone and nothing else, and has no port on the Master. Without known addresses this refuses.
    """
    from .apps import validate_profile

    clean = validate_app_name(name)
    if len(clean) > 38:
        raise ValueError("The name may have at most 38 characters, because the parts get a longer one")
    if not plan.get("ok") or not plan.get("head"):
        raise ValueError(str(plan.get("summary") or "This plan cannot be deployed"))
    _check_https(model_url)
    if not _SHA256_RE.fullmatch(str(sha256 or "")):
        raise ValueError("The SHA-256 checksum of the model file is needed (64 lowercase hex digits)")
    head, parts, model = plan["head"], list(plan["parts"]), plan["model"]
    names = [f"{clean}-part-{i}" for i in range(1, len(parts) + 1)]
    allowed = validate_allow_from(head.get("addresses"))
    if parts and not allowed:
        raise ValueError(
            f"No network address of {head['node_id']} is known, so the other phones cannot tell it from strangers. "
            "Give that phone a fixed address in the cluster settings first"
        )
    if any(ipaddress.ip_network(a).num_addresses != 1 for a in allowed):
        raise ValueError("The head's addresses must be single addresses, not networks")

    title = f"{model['name']} ({math.ceil(int(model['size_bytes']) / MIB)} MB)"
    profiles = [
        _app(app, "part", part, f"Lends memory to {clean}: {part['layers']} layers of {title}",
             f"Part of a split model on {part['node_id']}. Only {head['node_id']} may connect: llama.cpp RPC has no login. Start it with {clean}-stack.",
             port={"proto": "tcp", "internal": rpc_port, "expose": None, "allow_from": allowed},
             env={"RPC_PORT": str(rpc_port)}, tags=["rpc"])
        for app, part in zip(names, parts)
    ]
    env = {
        "MODEL_URL": model_url, "MODEL_SHA256": sha256, "LLAMA_CTX_SIZE": str(plan["ctx"]), "API_PORT": str(api_port),
        "LLAMA_API_KEY": f"{{{{secret:{clean}:sk-key}}}}",
    }
    if parts:
        env.update({
            "RPC_SERVERS": ",".join(f"{{{{service:{app}:{rpc_port}}}}}" for app in names),
            "TENSOR_SPLIT": ",".join(str(n) for n in plan["tensor_split"]), "SPLIT_LAYERS": str(plan["split_layers"]),
        })
    where = f"split over {len(parts) + 1} phones" if parts else "on one phone"
    profiles.append(_app(
        clean, "head", head, f"Chat and OpenAI-compatible API ({api_port}/tcp) for {title}, {where}",
        f"Planned for {head['node_id']}. The first start downloads the model. API key: pc apps credentials {clean}.",
        port={"proto": "tcp", "internal": api_port, "expose": api_port}, env=env, tags=["ai", "inference"]))
    if parts:
        profiles.append({
            "name": f"{clean}-stack", "type": "stack", "category": "ai", "tags": ["llm", "split-model"], "spread": True,
            "description": f"{title} {where}"[:300],
            "hardware_notes": "Slow, but runs a model that fits on no single phone. All its phones must stay on.",
            "services": [{"app": app, "node": m["node_id"]} for app, m in [*zip(names, parts), (clean, head)]],
        })
    return [validate_profile(p) for p in profiles]
