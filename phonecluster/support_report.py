"""`pc report`: one text file that the owner can send to somebody who helps.

Two rules hold the parts together:

- Nothing gets into the file except through `Scrubber.clean`, which `render` calls for every part. A new part cannot
  forget it. Settings are also filtered before that: a value is shown only if its name is on a list of harmless ones.
- A part that fails, hangs or finds nothing says so in the file and never stops the others. Commands run as
  processes of their own with a time limit, so a broken one cannot take the report with it.
"""

from __future__ import annotations

import base64
import concurrent.futures
import html
import ipaddress
import itertools
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from . import __version__

REPO_ROOT = Path(__file__).resolve().parent.parent
MAX_REPORT_BYTES = 1_000_000
MAX_PART_BYTES = 2_000_000  # read from one source, before cleaning and shortening
MAX_LINE_CHARS = 2_000
TOTAL_SEC = 120.0
COMMAND_SEC = 60.0
HIDDEN = "<hidden>"
CUT = "[... the beginning was left out]\n"
SET, NOT_SET = "[set, not shown]", "[not set]"

# --------------------------------------------------------------------------- what must not be in the file

_SECRET_WORD = (
    r"passw(?:or)?d|passwd|passwort|passphrase|requirepass|masterauth|passcode|heslo|pwd|secret|token|credential|cookie|psk|preshared|"
    r"webhook|api[_-]?key|apikey|access[_-]?code|unlock[_ -]?code|login[_ -]?code|pairing[_ -]?code|pairing[_ -]?pin"
)
_SECRET_KEY = re.compile(
    rf"(?i)(?:{_SECRET_WORD}|(?:^|[_.-])(?:key|pin|otp|auth|pass|topic|signing|salt|nonce)(?:$|[_.-])|private|topic_url|ntfy|chat_id)")
# `name = value`, `name: value`, `"name": "value"`, also inside a JSON text that is itself inside JSON
_NAMED_SECRET = re.compile(
    rf"(?i)(?P<key>(?:{_SECRET_WORD}|authorization|(?<![a-z])(?:key|pin|otp|auth|pass)(?![a-z]))[\w.-]{{0,60}})"
    r"(?P<sep>\\?[\"']?(?P<gap>[ \t]*)(?:=>|:=|[=:])[ \t]*)"
    r"(?P<value>\\\"(?:(?!\\\").)*\\\"|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|-?\d+(?=[ \t]*[,}\]])|[^\n]+)")
_SECRET_OPTION = re.compile(rf"(?i)((?<![\w-])--?[\w-]{{0,40}}(?:{_SECRET_WORD}|key|pin)[\w-]{{0,40}}[ \t]+)(?!-)(\"[^\"\n]*\"|'[^'\n]*'|\S+)")
_USER_OPTION = re.compile(r"((?:^|\s)(?:-u|--user)[ =])\S+:\S+")
# Programs whose one-letter option is a password: sshpass -p x, redis-cli -a x, mysql -px, mosquitto_pub -P x
_SHORT_OPTION = re.compile(
    r"(\b(?:sshpass[^\n|;&]*?[ \t]-p|(?:redis|valkey)-cli[^\n|;&]*?[ \t]-a|(?:mysql|mariadb)[\w-]*[^\n|;&]*?[ \t]-p|"
    r"mosquitto_(?:pub|sub|rr)[^\n|;&]*?[ \t]-P)[ \t]*)(\"[^\"\n]*\"|'[^'\n]*'|[^\s-]\S*)")
# "login bob:hunter2", "credentials admin/hunter2"
_LOGIN_PAIR = re.compile(r"(?i)\b((?:login|credentials?|logged in as|user(?:name)?)[ \t]+(?:for[ \t]+)?[\w.@-]{1,64}[:/])(?!/)([^\s:/\"',;]{4,})")
# "passphrase for "Home" is hunter2", "your code is 123456", "ntfy topic my-alerts"
_SECRET_FOR = re.compile(r"(?i)\b((?:passwords?|passphrase|passcode|token|pin|key|code)[ \t]+(?:for|of)[ \t]+(?:\"[^\"\n]*\"|'[^'\n]*'|\S+)[ \t]+(?:is|=|:)[ \t]*)(\S+)")
_CODE_IS = re.compile(r"(?i)\b((?:code|otp)[ \t]+(?:is|was)[ \t]+|topic[ \t]+)(?=[\w-]*\d)([\w-]{4,})(?![\w/-])")
# "password is hunter2", "PIN 123456", "token 'abc'": words follow each other without a sign between them
_SPOKEN_SECRET = re.compile(
    r"(?i)\b(?P<key>passwords?|passwort|passphrase|passcode|pin|token|secret|(?:api|access|secret|private)[ _-]?key|(?:unlock|login|pairing|access) code)"
    r"(?P<sep>[ \t]+(?:(?P<verb>is|was|to|set to)[ \t]+)?)(?P<value>\"[^\"\n]+\"|'[^'\n]+'|`[^`\n]+`|[^\s,;]+)")
_NO_SECRET_WORDS = frozenset((
    "a an and are as at be been being but by can cannot changed copied correct created deleted different does empty "
    "enabled disabled expired failed file for from found given has have hidden here if in incorrect invalid is "
    "it kept like login long longer missing must needed never new no none not now of off ok old on only or "
    "over page printed protected refused rejected removed required rotated saved set shared shown so stored that the "
    "then this to too unchanged unique unknown unset up used valid was weak when which will with without wrong yes you "
    "your isolation rotate rotated auth accepted rejected mismatch error").split())
_HARMLESS_VALUES = frozenset(("", "true", "false", "yes", "no", "on", "off", "none", "null", "{}", "[]", "0",
                              HIDDEN, SET, NOT_SET, "secret://", "***"))
_HEADER_LINE = re.compile(r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie|x-[\w-]*(?:auth|token|key|signature)[\w-]*)"
                          r"(\\?[\"']?[ \t]*[:=][ \t]*)[^\n]+")
_AUTH_SCHEME = re.compile(r"(?i)\b(bearer|basic|digest)[ \t]+(?=\S*[\d=._+/-]|\S{16})[^\s\"',;]+")
_PEM = re.compile(r"-----BEGIN [^-\n]+-----.*?(?:-----END [^-\n]+-----|\Z)|^[A-Za-z0-9+/=\n]+\n-----END [^-\n]+-----", re.S | re.M)
_BASE64_LINE = re.compile(r"(?m)^[ \t]*[A-Za-z0-9+/]{40,}={0,2}[ \t]*$")
_BASE64_WORD = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
_BASE64_PADDED = re.compile(r"(?<![A-Za-z0-9+/])(?=[A-Za-z+/]*\d|[A-Za-z0-9+/]*[A-Z])[A-Za-z0-9+/]{14,}={1,2}(?![A-Za-z0-9=])")
_TYPED_KEY = re.compile(r"(?<![A-Za-z0-9])(?:[A-Z2-7]{4}[ -]){5,}[A-Z2-7]{1,4}(?![A-Za-z0-9])")  # pc backup offsite key
_JWT = re.compile(r"\beyJ[\w-]{6,}(?:\.[\w-]*){1,4}")
_MASKED = re.compile(r"[^\s\"'/=:]{1,12}\*{3,}[^\s\"',]{0,12}")  # abc***xyz still shows a part
_TELEGRAM = re.compile(r"(?:bot)?\b\d{5,16}:[A-Za-z0-9_-]{16,}")
_UUID = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![0-9a-f])")
_LONG_RUN = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{16,}(?![A-Za-z0-9])|[A-Za-z0-9]{16,}")
_ALERT_TOPIC = re.compile(r"\bpc-[a-z0-9]{24}\b")
_LONG_NUMBER = re.compile(r"(?<![\d.])\d{15,}(?![\d.])")  # IMEI, SIM and account numbers

_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20})://([^\s\"'<>`|\\]+)")
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")
_FINGERPRINT = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){7,}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
_MAC = re.compile(r"(?<![0-9A-Fa-f:-])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?![0-9A-Fa-f:])")
_MAC_IN_NAME = re.compile(r"\b(enx|wlx|usbx)[0-9a-f]{12}\b")
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3})([.-])(\d{1,3})\2(\d{1,3})\2(\d{1,3})(?!\d|\.\d)")
_IPV6 = re.compile(r"(?<!\w)[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,8}(?!\w)(?:%[\w.-]+)?")
_BY_ID = re.compile(r"(/dev/(?:serial|disk|input)/by-[\w-]+/)[^\s\"',;)]+")
_SERIAL = re.compile(r"(?i)\b((?:usb_?)?serial(?:[ _-]?(?:number|no))?|serialno|imei|imsi|iccid|meid|android[_ ]id)"
                     r"(\\?[\"']?[ \t]*(?:[=:]|is)[ \t]*\\?[\"']?)([\w.:@-]{4,})")
_ADB_ROW = re.compile(r"(?m)^([ \t]*)(\S{6,64})([ \t]+(?:device|unauthorized|offline|recovery|sideload)\b)")
_WIFI_FOR = re.compile(r"(?i)\b((?:wpa\d?|wi-?fi|wlan)[\w -]{0,30}[ \t]for[ \t]+)(\"[^\"\n]*\"|'[^'\n]*')")
_WIFI = re.compile(r"(?i)\b([be]?ssid|wi-?fi name|wlan name|network name)(\\?[\"']?[ \t]*(?:[=:]|is|[ \t](?=[\"']))[ \t]*)"
                   r"(\\?\"[^\"\n]*\"|'[^'\n]*'|[^\n]+)")
_HOME = re.compile(r"(?<![\w.])((?:/var)?/home/|/Users/)([^/\s\"',;:)]+)")
_MEDIA = re.compile(r"(?<![\w.])((?:/run)?/media/|/mnt/)([^\s\"',;:)]+)")
_CONTROL = re.compile(
    "\x1b[\\]PX^_][^\x07\x1b\n]*(?:\x07|\x1b\\\\)?|(?:\x1b\\[|\x9b)[0-?]*[ -/]*[@-~]?|\x1b[ -/]*[0-~]?"
    "|[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")

# Hosts everybody uses. Every other name on the internet may be the owner's own and becomes <site-1>.
_PUBLIC_HOSTS = frozenset((
    "github.com raw.githubusercontent.com objects.githubusercontent.com codeload.github.com ghcr.io docker.io "
    "registry-1.docker.io auth.docker.io index.docker.io hub.docker.com quay.io lscr.io gcr.io mcr.microsoft.com "
    "registry.gitlab.com codeberg.org deb.debian.org security.debian.org archive.ubuntu.com ports.ubuntu.com "
    "packages.termux.dev packages-cf.termux.dev f-droid.org termux.dev pypi.org files.pythonhosted.org registry.npmjs.org huggingface.co "
    "ollama.com tailscale.com python.org docs.python.org phonecluster.local home.arpa").split())
_KEEP_PATH_HOSTS = _PUBLIC_HOSTS  # what could not be downloaded matters
_TLDS = ("com|net|org|info|biz|dev|app|io|xyz|online|site|cloud|tech|eu|sk|cz|de|at|ch|fr|es|pt|it|nl|be|lu|uk|ie|dk|se|no|fi|"
         "ee|lv|lt|hu|ro|bg|hr|gr|ua|ru|tr|us|ca|au|nz|jp|kr|cn|tw|br|mx|ar|za|il|lan|local|internal|fritz\\.box|home\\.arpa|home|localdomain")
_DOMAIN = re.compile(rf"(?i)(?<![\w.@/~<-])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_TLDS})(?![\w-]|\.\w)")
_PLAIN_ADDRESSES = frozenset(("0.0.0.0", "255.255.255.255", "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "::", "::1"))
_URL_WORDS = frozenset(("webhook webhooks services service notify notification notifications message messages alerts status "
                        "update updates backup backups ingest events control health metrics").split())
_COMMON_NAMES = frozenset((
    "root pi user admin ubuntu debian phablet termux system shell nobody daemon mobian alarm droidian kali fedora "
    "localhost raspberrypi raspberry master server linux android runner build test home node host phone worker docker "
    "podman phonecluster dashboard python python3 status none auto").split())


def _is_random(text: str) -> bool:
    """Looks like a key or an ID that a computer made up, not like a word, a file name or a date."""
    plain = text.replace("_", "").replace("-", "")
    digits = sum(c.isdigit() for c in plain)
    if digits == len(plain):
        return False
    if re.fullmatch(r"(?i)[0-9a-f]{16,}", plain) and "-" not in text and "_" not in text:
        return True
    kinds = ["0" if c.isdigit() else "a" if c.islower() else "A" for c in plain]
    changes = sum(a != b for a, b in zip(kinds, kinds[1:]))
    if any(len(run) >= 20 and any(c.isdigit() for c in run) for run in re.split(r"[_-]", text)):
        return True
    return len(plain) >= 16 and changes >= (0.25 if digits else 0.4) * len(plain)  # CamelCaseNames change less often


class Scrubber:
    """Removes what must not be sent. The same phone, address or ID gets the same stand-in everywhere."""

    def __init__(self) -> None:
        self._numbers: dict[str, dict[str, str]] = {}
        self._secrets: set[str] = set()
        self._names: dict[str, str] = {}
        self.phones: dict[str, str] = {}  # real name -> stand-in, for the owner's screen

    # --- what is known beforehand
    def stand_in(self, kind: str, value: str) -> str:
        seen = self._numbers.setdefault(kind, {})
        return seen.setdefault(value, f"<{kind}-{len(seen) + 1}>")

    def add_secret(self, value: Any, *, least: int = 4) -> None:
        """`value` must not appear, in none of the ways a program may write it."""
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return
        text = str(value).strip()
        if len(text) < least or text.lower() in _HARMLESS_VALUES or text.lower() in _NO_SECRET_WORDS \
                or text.startswith(("secret://", "{{secret:")):
            return
        if "://" in text:
            self.add_url(text)
        elif text.lower() in _COMMON_NAMES:
            return
        parts = {text, *(line.strip() for line in text.splitlines() if len(line.strip()) >= 8)}
        parts.update(p for p in re.split(r"[\s:,;|]+", text) if len(p) >= 8 and p.lower() not in _COMMON_NAMES
                     and "://" not in text)
        for part in parts:
            raw = part.encode("utf-8", "surrogatepass")
            self._secrets.update({
                part, json.dumps(part)[1:-1], json.dumps(part, ensure_ascii=False)[1:-1], repr(part)[1:-1],
                urllib.parse.quote(raw, safe=""), urllib.parse.quote(raw), urllib.parse.quote_plus(raw), html.escape(part)})
            if len(part) >= 6:
                self._secrets.update({raw.hex(), base64.b64encode(raw).decode(),
                                      base64.urlsafe_b64encode(raw).decode(), json.dumps(json.dumps(part)[1:-1])[1:-1]})

    def add_url(self, url: str, *, whole: bool = True) -> None:
        """The host becomes a stand-in. The login, and with `whole` also what the path names, is secret."""
        try:
            parts = urllib.parse.urlsplit(url)
            host, user, password = parts.hostname, parts.username, parts.password
        except ValueError:
            return
        self.add_secret(urllib.parse.unquote(password or user or ""))
        for piece in re.split(r"[/&=?]", f"{parts.path}?{parts.query}") if whole else ():
            if len(piece) >= 6 and piece.lower() not in _URL_WORDS:
                self.add_secret(urllib.parse.unquote(piece))
        if host:
            self.add_host(host)

    def add_host(self, host: Any) -> None:
        text = str(host or "").strip().strip("[]").rstrip(".")
        if len(text) < 3 or text.lower() in _PUBLIC_HOSTS or text.lower() in _COMMON_NAMES:
            return
        try:
            ipaddress.ip_address(text)
        except ValueError:
            self._names.setdefault(text, self.stand_in("site", text.lower()))

    def add_name(self, kind: str, name: Any, stand_in: str = "") -> None:
        text = str(name or "").strip()
        if len(text) >= 3 and text.lower() not in _COMMON_NAMES and not re.fullmatch(r"u\d+_a\d+", text):
            self._names.setdefault(text, stand_in or self.stand_in(kind, text))

    def add_phones(self, node_ids: Iterable[Any]) -> None:
        """Names such as node1 say nothing about anybody and stay, also those of one or two letters."""
        ids = list(dict.fromkeys(str(n).strip() for n in node_ids if str(n or "").strip()))
        for text in ids:
            if re.fullmatch(r"(?i)(?:node|phone|master|worker|pi)[-_]?\d{0,3}|[a-z0-9]{1,2}", text):
                self.phones[text] = text
        numbers = (f"phone-{i}" for i in itertools.count(1) if f"phone-{i}" not in ids)
        for text in ids:
            if text not in self.phones:
                self.phones[text] = self._names[text] = next(numbers)

    # --- cleaning
    def clean(self, text: str) -> str:
        text = _CONTROL.sub("", str(text).replace("\r\n", "\n").replace("\r", "\n"))
        text = "\n".join(_shorten(line, 4 * MAX_LINE_CHARS) for line in text.split("\n"))
        text = _PEM.sub(HIDDEN, text)
        text = self._known(text)
        text = _HEADER_LINE.sub(lambda m: m[1] + m[2] + HIDDEN, text)
        text = _URL.sub(self._url, text)
        text = _AUTH_SCHEME.sub(lambda m: f"{m[1]} {HIDDEN}", text)
        text = _WIFI_FOR.sub(lambda m: m[1] + "<wifi>", text)
        text = _WIFI.sub(lambda m: m[1] + m[2] + "<wifi>", text)
        text = _NAMED_SECRET.sub(_hide_named, text)
        text = _SECRET_OPTION.sub(lambda m: m[0] if m[2].lower() in _NO_SECRET_WORDS else m[1] + HIDDEN, text)
        text = _USER_OPTION.sub(lambda m: m[1] + HIDDEN, text)
        for pattern in (_SHORT_OPTION, _LOGIN_PAIR, _SECRET_FOR, _CODE_IS):
            text = pattern.sub(lambda m: m[0] if m[2].strip(".,;").lower() in _NO_SECRET_WORDS else m[1] + HIDDEN, text)
        text = _SPOKEN_SECRET.sub(_hide_spoken, text)
        for pattern in (_TYPED_KEY, _ALERT_TOPIC, _TELEGRAM, _JWT, _BASE64_LINE, _BASE64_WORD, _BASE64_PADDED, _MASKED):
            text = pattern.sub(lambda m: m[0] if pattern is _BASE64_WORD and _is_path(m[0]) else HIDDEN, text)
        text = _BY_ID.sub(lambda m: m[1] + self.stand_in("usb-device", m[0][len(m[1]):]), text)
        text = _SERIAL.sub(lambda m: m[1] + m[2] + self.stand_in("serial", m[3]), text)
        text = _ADB_ROW.sub(lambda m: m[1] + (self.stand_in("serial", m[2]) if any(c.isdigit() for c in m[2]) else m[2]) + m[3], text)
        text = _EMAIL.sub(lambda m: m[0] if m[0].endswith((".service", ".timer", ".socket")) else self._address_of(m[0]), text)
        text = _FINGERPRINT.sub(lambda m: self.stand_in("id", m[0].replace(":", "").lower()), text)
        text = _MAC.sub(lambda m: self.stand_in("mac", re.sub(r"[:.-]", "", m[0]).lower()), text)
        text = _MAC_IN_NAME.sub(lambda m: m[1] + self.stand_in("mac", m[0][len(m[1]):]), text)
        text = _IPV4.sub(self._ipv4, text)
        text = _IPV6.sub(self._ipv6, text)
        text = _HOME.sub(lambda m: m[1] + "<user>", text)
        text = _MEDIA.sub(lambda m: m[1] + self.stand_in("folder", m[2]), text)
        low = text.lower()
        for name in sorted(self._names, key=len, reverse=True):
            if name.lower() in low:
                text = re.sub(rf"(?i)(?<![A-Za-z0-9<]){re.escape(name)}(?![A-Za-z0-9])", lambda _m: self._names[name], text)
        text = _DOMAIN.sub(self._domain, text)
        text = _UUID.sub(lambda m: self.stand_in("id", m[0].lower()), text)
        text = _LONG_RUN.sub(lambda m: self.stand_in("id", m[0]) if _is_random(m[0]) else m[0], text)
        text = _LONG_NUMBER.sub(lambda m: self.stand_in("number", m[0]), text)
        return "\n".join(_shorten(line, MAX_LINE_CHARS) for line in text.split("\n"))

    def _known(self, text: str) -> str:
        values = sorted(self._secrets, key=len, reverse=True)
        for value in values:
            if value in text:
                text = text.replace(value, HIDDEN) if len(value) >= 8 else re.sub(
                    rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])", HIDDEN, text)
        for value in values:  # shortened by a table or an error message: its beginning or end is left
            if len(value) < 14 or "://" in value or value[:8].lower() in ("password", "phoneclu"):
                continue
            start, end = value[:12 if " " in value[:8] else 8], value[-(12 if " " in value[-8:] else 8):]
            if start in text:
                text = re.sub(r"(?<![A-Za-z0-9])" + re.escape(start) + r"[^\s\"',;]*", HIDDEN, text)
            if end in text:
                text = re.sub(r"[^\s\"',;=:]{0,200}" + re.escape(end) + r"(?![A-Za-z0-9])", HIDDEN, text)
        return text

    def _address_of(self, mail: str) -> str:
        return self.stand_in("email", mail.lower())

    def _host(self, host: str) -> str:
        """A stand-in only where the later steps would not see the name for what it is."""
        bare = host.strip("[]").rstrip(".").lower()
        if bare in _PUBLIC_HOSTS or "<" in bare or bare in ("localhost", ""):
            return host
        try:
            ip = ipaddress.ip_address(bare.split("%")[0])
        except ValueError:
            known = next((s for n, s in self._names.items() if n.lower() == bare), "")
            return known or (self.stand_in("site", bare) if "." in bare else host)
        return self._ip(ip, host)

    def _url(self, m: "re.Match[str]") -> str:
        scheme, rest = m[1], m[2]
        if scheme.lower() == "secret":
            return m[0]
        trail = ""
        while rest and rest[-1] in ".,;:)]}" and not (rest[-1] == "]" and "[" in rest):
            rest, trail = rest[:-1], rest[-1] + trail
        login = ""
        if "@" in rest:
            rest = rest.rsplit("@", 1)[1]
            login = f"{HIDDEN}@"
        cut = re.search(r"[/?#]", rest)
        netloc, path = (rest[:cut.start()], rest[cut.start():]) if cut else (rest, "")
        port_m = re.search(r":(\d{1,5}|\*)$", netloc)
        port = port_m[0] if port_m else ""
        host = netloc[:-len(port)] if port else netloc
        shown = self._host(host)
        path, query = re.split(r"[?#]", path, maxsplit=1)[0], bool(re.search(r"[?#]", path))
        own = shown.startswith(("<address-", "[<address-")) or host.lower() == "localhost" or host.startswith("127.") or "." not in host
        if path not in ("", "/") and not (own or host.lower() in _KEEP_PATH_HOSTS):
            path = "/..."
        path = re.sub(r"(?i)(/(?:webhooks?|hooks?|token|key|bot|share|invite|s)/)[^\s]+", r"\1...", path)
        return f"{scheme}://{login}{shown}{port}{path}{'?...' if query else ''}{trail}"

    def _ip(self, ip: Any, shown: str) -> str:
        mapped = getattr(ip, "ipv4_mapped", None)
        ip = mapped or ip
        if str(ip) in _PLAIN_ADDRESSES or ip.is_loopback or str(ip).startswith("255."):
            return shown
        return self.stand_in("public-address" if ip.is_global else "address", str(ip))

    def _ipv4(self, m: "re.Match[str]") -> str:
        octets = [int(m[i]) for i in (1, 3, 4, 5)]
        if max(octets) > 255:
            return m[0]
        return self._ip(ipaddress.ip_address(".".join(map(str, octets))), m[0])

    def _ipv6(self, m: "re.Match[str]") -> str:
        text, before, after = m[0], "", ""
        if text.startswith(":") and not text.startswith("::"):
            text, before = text[1:], ":"
        if text.endswith(":") and not text.endswith("::"):
            text, after = text[:-1], ":"
        try:
            return before + self._ip(ipaddress.IPv6Address(text.split("%")[0]), text) + after
        except ValueError:
            return m[0]

    def _domain(self, m: "re.Match[str]") -> str:
        return m[0] if m[0].lower() in _PUBLIC_HOSTS else self.stand_in("site", m[0].lower())


def _is_path(text: str) -> bool:
    """`usr/lib/python3/dist/packages/...` has only base64 characters too."""
    return not text.endswith("=") and text.count("/") >= 3 and max(map(len, text.split("/"))) < 20 \
        and not any(_is_random(p) for p in text.split("/")) and sum(c.isupper() for c in text) < len(text) / 8


# webhook_cooldown_sec: 900 is not a secret
_AMOUNT = re.compile(r"(?i)[_-](?:sec|seconds|ms|min|minutes|hours|days|count|port|pct|mb|kb|gb|bytes|size|length|version|limit|max)$")


def _hide_named(m: "re.Match[str]") -> str:
    value = m["value"].strip()
    if _AMOUNT.search(m["key"]) and re.fullmatch(r"\d{1,9}(?:\.\d+)?,?", value):
        return m[0]
    bare = value.strip("\\\"'`,; ").lower()
    if bare in _HARMLESS_VALUES or bare.startswith(("secret://", "{{secret:", HIDDEN)) and " " not in bare:
        return m[0]
    if value[0] in "\"'" or value.startswith("\\\"") or value.lstrip("-").isdigit():
        quote = "\\\"" if value.startswith("\\\"") else value[0] if value[0] in "\"'" else ""
        if len(value) > 1 or not quote:
            return f"{m['key']}{m['sep']}{quote}{HIDDEN}{quote if value.endswith(quote) else ''}" + (
                "" if not quote or value.endswith(quote) else "")
    if "=" in m["sep"] and not m["gap"] and not m["sep"].endswith((" ", "\t")):  # a=b c=d: only up to the next blank
        end = r"(?=[ \t]+[A-Za-z_][\w.-]*=|$)" if m["key"].isupper() else r"(?=[ \t])"
        rest = re.split(end, value, maxsplit=1)
        return f"{m['key']}{m['sep']}{HIDDEN}" + (_NAMED_SECRET.sub(_hide_named, rest[1]) if len(rest) > 1 else "")
    return f"{m['key']}{m['sep']}{HIDDEN}"


def _hide_spoken(m: "re.Match[str]") -> str:
    value = m["value"]
    word = value.strip("\"'`.!?():").lower()
    if not word or word in _NO_SECRET_WORDS or word in _HARMLESS_VALUES or word.startswith("<"):
        return m[0]
    if m["verb"] or value[0] in "\"'`" or any(c.isdigit() for c in word):
        return m["key"] + m["sep"] + HIDDEN
    return m[0]


def _shorten(line: str, limit: int) -> str:
    if len(line) <= limit:
        return line
    # Cut at a blank: half a password is not recognised any more.
    return line[:limit].rsplit(None, 1)[0][:limit] + " [... shortened]" if re.search(r"\s", line[:limit].strip()) \
        else "[one very long line, not shown]"


# --------------------------------------------------------------------------- the settings

# Names whose value may be shown as it is (numbers, yes/no and everything after `clean` has seen it).
_SHOWN_TEXT = frozenset((
    "id host usb_host wifi_host role pool chroot_path usb_iface mode bind_host proto app_name target_node canary_node "
    "schedule maintenance_window backup_target backup_storage_node min_severity lan_subnet provider kind type "
    "node_id sim_node_id return_action on_return cluster_domain policy fencing nut_ups app upstream_node").split())
_SHOWN_LISTS = frozenset((
    "allowed_ports quarantined_nodes allowed_master_ips critical_apps llama_rpc_clients allow_from allowed_domains blocked_domains "
    "pinned_apps exclude_apps standby_nodes").split())
_FREE_TEXT = frozenset(("notes", "tags", "cordon_reason", "maintenance_window"))  # words, not secrets
_MAPS_OF_OWN_NAMES = frozenset(("custom_services", "env", "nodes_by_id"))  # their keys are the owner's words
_NUMBER_IS_SECRET = re.compile(r"(?i)(?:^|_)(?:pin|passcode|pass|password|secret|token|chat|phone|otp)(?:$|_)")


def filter_settings(value: Any, key: str = "") -> Any:
    """`cluster.json` with only what a helper needs. A name that is not on the lists shows as set or not set."""
    if isinstance(value, dict):
        if key in _MAPS_OF_OWN_NAMES:
            return f"[{len(value)} entries, not shown]"
        return {(k if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,47}", str(k)) else "[unusual name]"): filter_settings(v, str(k))
                for k, v in value.items()}
    if isinstance(value, list):
        if key in _SHOWN_LISTS or (value and all(isinstance(v, dict) for v in value)):
            return [filter_settings(v, key if key in _SHOWN_LISTS else "") if isinstance(v, dict) else
                    v if isinstance(v, (str, int, float)) else SET for v in value]
        return [] if not value else f"[{len(value)} entries, not shown]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return SET if _NUMBER_IS_SECRET.search(key) else value
    if value == "":
        return ""
    return value if key in _SHOWN_TEXT and len(str(value)) <= 200 else SET


def _leaves(value: Any, key: str = "") -> Iterator[tuple[str, Any]]:
    """Every single value below `value` with the nearest name above it."""
    stack = [(key, value)]
    while stack:
        name, item = stack.pop()
        if isinstance(item, dict):
            stack.extend((str(k), v) for k, v in item.items())
        elif isinstance(item, list):
            stack.extend((name, v) for v in item)
        else:
            yield name, item


def _read_text(path: Path, limit: int = MAX_PART_BYTES) -> str:
    """The end of a file, from the start of a line."""
    with open(path, "rb") as fh:
        size = os.fstat(fh.fileno()).st_size
        if size > limit:
            fh.seek(-limit, os.SEEK_END)
            fh.readline()
        return fh.read(limit).decode("utf-8", errors="replace")


def _load_json(path: Path) -> tuple[Any, str]:
    """The content and what is wrong with it. Also works where the program itself refuses the file."""
    try:
        return json.loads(_read_text(path, 8_000_000)), ""
    except OSError as exc:
        return None, f"cannot be read: {exc.strerror or type(exc).__name__}"
    except (ValueError, RecursionError) as exc:
        return None, f"is damaged: {exc}"


def _read_config(path: Path) -> tuple[dict[str, Any] | None, str]:
    data, error = _load_json(path)
    if not error and not isinstance(data, dict):
        return None, "is damaged: it holds no settings"
    return data, error


_IN_DAMAGED_JSON = re.compile(r"\"([A-Za-z_][\w.-]*)\"\s*:\s*(\"(?:[^\"\\]|\\.)*\"?|\d+)")


def _is_public_address(text: str) -> bool:
    m = re.fullmatch(r"https://([a-z0-9.-]+)/[^\s?#@]*", text)
    return bool(m) and m[1] in _KEEP_PATH_HOSTS


def _known_from_settings(scrub: Scrubber, leaves: Iterable[tuple[str, Any]], saved_state: bool = False) -> None:
    for key, value in leaves:
        if isinstance(value, bool) or value in (None, ""):
            continue
        if isinstance(value, (int, float)):
            if _NUMBER_IS_SECRET.search(key):
                scrub.add_secret(value)
        elif key in ("host", "usb_host", "wifi_host", "cluster_domain", "hostname", "endpoint", "adguard_url"):
            text = str(value)
            scrub.add_url(text, whole=False) if "://" in text else scrub.add_host(re.sub(r":\d+$", "", text))
        elif key in ("id", "node_id", "target_node"):
            continue
        elif not _SECRET_KEY.search(key) and _is_public_address(str(value)):
            continue  # where updates come from: a failed update is no use without it
        elif key == "ssh_user":
            scrub.add_name("user", value, "<user>")
        elif key == "cluster_name":
            scrub.add_name("cluster-name", value, "<cluster-name>")
        elif "serial" in key:
            scrub.add_name("serial", value)
        elif _SECRET_KEY.search(key) or re.fullmatch(r"[A-Za-z][\w+.-]*://\S+", str(value)) and key not in _SHOWN_TEXT | _SHOWN_LISTS:
            if str(value).startswith(("/", "~")):
                continue  # where a key file is, not the key
            # In saved state a plain "key" is often just the name of an event. Names in capitals are app settings.
            if not saved_state or key.isupper() or re.search(rf"(?i){_SECRET_WORD}|private", key) or _is_random(str(value)):
                scrub.add_secret(value)
        elif not saved_state and isinstance(value, str) and key not in _SHOWN_TEXT | _SHOWN_LISTS | _FREE_TEXT \
                and not re.fullmatch(r"[a-z_-]*|[/~].*", value):
            scrub.add_secret(value, least=6)  # not shown as a setting, so not anywhere else either


def learn_secrets(scrub: Scrubber, config_path: Path) -> list[str]:
    """Tell `scrub` every secret this Master knows, so that it is found wherever it turns up. Returns problems."""
    problems: list[str] = []
    home = Path.home()
    data, error = _read_config(config_path)
    key_files = [home / ".phonecluster" / "secrets.key", home / ".local/share/phonecluster/secrets.key"]
    settings: list[tuple[str, Any]] = []
    if isinstance(data, dict):
        nodes = [n for n in data.get("nodes") or [] if isinstance(n, dict)] if isinstance(data.get("nodes"), list) else []
        scrub.add_phones(n.get("id") for n in nodes)
        settings = list(_leaves(data))
    elif config_path.is_file():
        try:
            settings = [(k, v.strip('"')) for k, v in _IN_DAMAGED_JSON.findall(_read_text(config_path, 8_000_000))]
        except OSError:
            pass
        scrub.add_phones(value for key, value in settings if key == "id")
    _known_from_settings(scrub, settings)
    key_files += [Path(value).expanduser() for key, value in settings
                  if key.endswith(("key_file", "keyfile_path", "keyfile")) and isinstance(value, str) and value]
    for folder in dict.fromkeys((config_path.parent, home / ".phonecluster")):
        for path in sorted(folder.glob("*.json"))[:60] if folder.is_dir() else []:
            if path == config_path or path.is_symlink():
                continue
            content, bad = _load_json(path)
            leaves = _leaves(content) if not bad else ((k, v.strip('"')) for k, v in _IN_DAMAGED_JSON.findall(_try_read(path)))
            _known_from_settings(scrub, leaves, saved_state=True)
            if path.name == "remote_access.json" and isinstance(content, dict):
                for device in content.get("devices") or []:
                    if isinstance(device, dict):
                        scrub.add_name("device", device.get("name"))
    try:
        from .secrets_store import EncryptedSecretsStore

        store = EncryptedSecretsStore(home / ".phonecluster")
        if store.vault_path.is_file():
            for entry in store._read_vault_locked()["secrets"].values():
                scrub.add_secret(entry.get("value") if isinstance(entry, dict) else entry, least=3)
    except Exception as exc:  # a damaged store must not stop the report
        problems.append(f"The secrets store could not be opened ({type(exc).__name__}), so its passwords are only recognised by their form.")
    for path in dict.fromkeys(key_files):
        try:
            if path.is_file() and path.stat().st_size <= 4096:
                raw = path.read_bytes()
                for text in (raw.hex(), base64.b64encode(raw).decode(), base64.b32encode(raw).decode()):
                    scrub.add_secret(text)
                scrub.add_secret(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError):
            pass
    for key, value in os.environ.items():
        if _SECRET_KEY.search(key) and not value.startswith("/"):
            scrub.add_secret(value)
        elif "://" in value:
            scrub.add_url(value, whole=False)
    for path in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        scrub.add_secret(_try_read(path).strip())
    _learn_owner(scrub)
    if error and config_path.exists():
        problems.append(f"cluster.json {error}")
    return problems


def _learn_owner(scrub: Scrubber) -> None:
    host = socket.gethostname()
    for name in (host, host.split(".")[0]):
        scrub.add_name("master-name", name, "<master-name>")
    names = {os.environ.get("USER", ""), os.environ.get("SUDO_USER", ""), Path.home().name}
    try:
        import pwd

        entry = pwd.getpwuid(os.getuid())
        names.add(entry.pw_name)
        full = entry.pw_gecos.split(",")[0].strip()
        names.update({full, *(word for word in full.split() if len(word) >= 4)})
    except (ImportError, KeyError):
        pass
    for name in names:
        scrub.add_name("user", name, "<user>")


def _try_read(path: Path) -> str:
    try:
        return _read_text(path)
    except OSError:
        return ""


# --------------------------------------------------------------------------- collecting

def run_text(argv: list[str], timeout: float, env: dict[str, str] | None = None) -> tuple[int | None, str]:
    """(exit code, output and errors together). The code is None when it did not finish or start."""
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env, start_new_session=True)
    except OSError as exc:
        return None, f"{Path(argv[0]).name} cannot be started: {exc.strerror}"
    try:
        out, _ = proc.communicate(timeout=max(0.1, timeout))
        return proc.returncode, out[-MAX_PART_BYTES:].decode("utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            out, _ = proc.communicate(timeout=2.0)
        except subprocess.TimeoutExpired:
            out = b""
        return None, out[-MAX_PART_BYTES:].decode("utf-8", errors="replace") + f"\n(stopped: no result after {timeout:.0f} s)"


def pc_command(config_path: Path, *args: str) -> list[str]:
    script = REPO_ROOT / "phonecluster_cli.py"
    program = [str(script)] if script.is_file() else ["-m", "phonecluster.cli"]
    return [sys.executable, *program, "--config", str(config_path), *args]


def run_pc(config_path: Path, args: Iterable[str], timeout: float = COMMAND_SEC) -> tuple[int | None, str]:
    env = {**os.environ, "NO_COLOR": "1", "TERM": "dumb", "COLUMNS": "200"}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(REPO_ROOT), env.get("PYTHONPATH"))))
    return run_text(pc_command(config_path, *args), timeout, env)


# (title, `pc` arguments). They only show things. `pc status` is not one of them: it also switches chargers and sends
# alerts where that is due, so the part about the phones asks them itself.
COMMANDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Apps", ("apps", "ps")),
    ("Failover", ("failover", "status")),
    ("Backups", ("backup", "status")),
    ("Offsite copies", ("backup", "offsite", "status")),
    ("Power cuts", ("ups", "status")),
    ("Scheduled jobs", ("cron", "list")),
    ("Ports shared by the Master", ("ingress", "list")),
    ("Connections (USB and Wi-Fi)", ("transport", "status")),
    ("Encryption between Master and phones", ("tls", "status")),
    ("Alerts sent", ("alerts", "history")),
    ("Remote access", ("remote", "status")),
    ("Release", ("update", "status")),
    ("Automatic updates", ("auto-update", "status")),
    ("Storage", ("storage-audit",)),
)


class Collector:
    """Fills the parts of the report, several at a time, and gives up on all of them at `deadline`."""

    def __init__(self, config_path: Path, total_sec: float = TOTAL_SEC) -> None:
        self.config_path = config_path
        self.deadline = time.monotonic() + total_sec

    def left(self, most: float = COMMAND_SEC) -> float:
        return max(0.1, min(most, self.deadline - time.monotonic() - 1.0))

    def parts(self) -> list[tuple[str, Callable[[], str]]]:
        return [
            ("This Master", self.master),
            ("Phones: versions and state", self.phones),
            ("pc doctor", self.doctor),
            ("Settings (cluster.json)", self.settings),
            ("Services on the Master", self.services),
            ("Free space on the Master", self.space),
            ("Saved state", self.state_files),
            ("Last pc selftest", self.selftest),
            ("Field test", self.fieldtest),
            *((title, lambda a=args: self.command(a)) for title, args in COMMANDS),
            ("Errors in the logs of the Master", self.master_logs),
            ("Errors in the logs of the phones", self.phone_logs),
            ("Errors in the logs of the apps", self.app_logs),
        ]

    def collect(self) -> list[tuple[str, str]]:
        parts = self.parts()
        answers: dict[int, str] = {}
        waiting = iter(enumerate(parts))
        lock = threading.Lock()

        def work() -> None:
            while True:
                with lock:
                    item = next(waiting, None)
                if item is None:
                    return
                index, (_title, fill) = item
                try:
                    text = fill() if time.monotonic() < self.deadline - 1 else "Not collected: the time was up."
                except Exception as exc:  # one broken part must not cost the others
                    text = f"This part failed: {type(exc).__name__}: {exc}"
                answers[index] = text

        # Daemon threads: one that hangs must not keep the program alive.
        threads = [threading.Thread(target=work, name="report", daemon=True) for _ in range(min(6, 2 + (os.cpu_count() or 1)))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0.0, self.deadline - time.monotonic()))
        return [(title, answers.get(i, "Not collected: no answer before the time was up.")) for i, (title, _f) in enumerate(parts)]

    # --- the parts
    def command(self, args: tuple[str, ...]) -> str:
        code, out = run_pc(self.config_path, args, self.left())
        note = "" if code == 0 else f"\n(pc {' '.join(args)} {'did not finish' if code is None else f'ended with code {code}'})"
        return f"$ pc {' '.join(args)}\n{out.strip() or '(no output)'}{note}"

    def doctor(self) -> str:
        code, out = run_pc(self.config_path, ("doctor", "--json"), self.left(90.0))
        try:
            report, _end = json.JSONDecoder().raw_decode(out, re.search(r"^\{", out, re.M).start())  # type: ignore[union-attr]
            checks = report["checks"]
        except (ValueError, KeyError, TypeError, AttributeError):
            return f"pc doctor gave no result (code {code}).\n{out.strip()}"
        order = {"fail": 0, "warn": 1, "info": 2, "ok": 3}
        lines = [f"Result: {report.get('overall')}"]
        for check in sorted(checks, key=lambda c: order.get(str(c.get("status")), 0)):
            lines.append(f"{str(check.get('status')).upper():<5} {check.get('name')} | {check.get('detail')}")
            if check.get("status") in ("fail", "warn") and check.get("fix_hint"):
                lines.append(f"      fix | {check['fix_hint']}")
        return "\n".join(lines)

    def master(self) -> str:
        os_release = dict(re.findall(r'(?m)^(\w+)="?([^"\n]*)"?$', _try_read(Path("/etc/os-release"))))
        uptime = _try_read(Path("/proc/uptime")).split()
        memory = dict(re.findall(r"(?m)^(\w+):\s+(\d+) kB", _try_read(Path("/proc/meminfo"))))
        code, commit = run_text(["git", "-C", str(REPO_ROOT), "log", "-1", "--format=%h (%cs)"], self.left(5)) \
            if (REPO_ROOT / ".git").exists() else (None, "not a git checkout")
        rows = [
            ("PhoneCluster", __version__),
            ("Commit", commit.strip() if code == 0 or not (REPO_ROOT / ".git").exists() else "unknown"),
            ("Python", platform.python_version()),
            ("System", os_release.get("PRETTY_NAME") or platform.system()),
            ("Kernel", f"{platform.release()} {platform.machine()}"),
            ("Device", _try_read(Path("/proc/device-tree/model")).strip("\x00\n ") or "PC or unknown"),
            ("Processors", os.cpu_count()),
            ("Memory", f"{int(memory.get('MemAvailable', 0)) // 1024} MB free of {int(memory.get('MemTotal', 0)) // 1024} MB"),
            ("Running since", f"{float(uptime[0]) / 3600:.1f} hours" if uptime else "unknown"),
            ("Load", " ".join(f"{v:.2f}" for v in os.getloadavg())),
            ("Time zone offset", time.strftime("%z")),
            ("Termux", "yes" if os.environ.get("TERMUX_VERSION") else "no"),
            ("Tools", ", ".join(t for t in ("adb", "docker", "podman", "git", "openssl", "ssh", "systemctl", "tailscale", "wg")
                                if shutil.which(t)) or "none found"),
            ("PHONECLUSTER_ variables", ", ".join(sorted(k for k in os.environ if k.startswith("PHONECLUSTER_"))) or "none"),
        ]
        return "\n".join(f"{name:<24} {value}" for name, value in rows)

    def _controller(self) -> Any:
        from .config import load_config
        from .master import MasterController

        return MasterController(load_config(self.config_path))

    def phones(self) -> str:
        """Only these fields: what a phone sends is long and can hold anything."""
        ctrl = self._controller()
        lines = []
        for snap in ctrl.poll_health():
            h = snap.health if isinstance(snap.health, dict) else {}
            lines.append(f"{snap.node.id} ({snap.node.role}, tier {snap.node.tier or 'auto'}, {snap.node.host}"
                         f"{', CORDONED' if snap.node.cordoned else ''}): "
                         + ("answers" if snap.online else f"NO ANSWER ({snap.error or 'unknown reason'})"))
            if not snap.online:
                continue
            services = [s for s in h.get("managed_services") or [] if isinstance(s, dict)]
            plat = h.get("platform") if isinstance(h.get("platform"), dict) else {}
            facts = h.get("host_facts") if isinstance(h.get("host_facts"), dict) else {}
            for name, value in (
                ("version", f"{h.get('phonecluster_version') or 'old, not reported'} {str(h.get('code_sha') or '')[:12]}"),
                ("system", " ".join(str(v) for v in (h.get("os_env"), h.get("runtime_env"), h.get("arch_normalized"),
                                                      plat.get("os_name"), plat.get("os_version")) if v)),
                ("ready for work", f"{h.get('ready_for_jobs')} {', '.join(map(str, h.get('not_ready_reasons') or []))}"),
                ("memory", f"{h.get('mem_available_mb')} of {h.get('mem_total_mb')} MB free"),
                ("free space", f"{h.get('disk_free_gb')} of {h.get('disk_total_gb')} GB"),
                ("battery", f"{h.get('battery_pct')}% {h.get('battery_status') or ''} {h.get('temp_c')} C"),
                ("load, processors", f"{h.get('load_1m')}, {h.get('cpu_cores')}"),
                ("answer time", f"{float(snap.latency_ms or 0):.0f} ms"),
                ("apps", ", ".join(f"{s.get('name')} ({s.get('status')})" for s in services) or "none"),
                ("system facts", json.dumps(facts, sort_keys=True, default=str) if facts else "none"),
            ):
                lines.append(f"    {name:<18} {value}")
        return "\n".join(lines) or "No phones in cluster.json."

    def settings(self) -> str:
        data, error = _read_config(self.config_path)
        if data is None:
            return f"cluster.json {error}"
        return ("Only harmless values are shown.\n" + json.dumps(filter_settings(data), indent=1, ensure_ascii=False))

    UNITS = ("phonecluster-dashboard.service", "phonecluster-master.service", "phonecluster-serial-bridge.service",
             "phonecluster-remote-sync.service", "phonecluster-usb-isolation.service", "phonecluster-auto-update.timer")
    USER_UNITS = ("phonecluster-worker.service", "phonecluster-auto-update.timer")

    def services(self) -> str:
        lines = []
        if not shutil.which("systemctl") or not Path("/run/systemd/system").is_dir():
            lines.append("No systemd here, so there are no services to look at.")
        else:
            fields = "Id,LoadState,ActiveState,SubState,Result,NRestarts,ActiveEnterTimestamp,UnitFileState"
            for scope, units in (((), self.UNITS), (("--user",), self.USER_UNITS)):
                code, out = run_text(["systemctl", *scope, "show", *units, f"--property={fields}"], self.left(10))
                if code != 0:
                    lines.append(f"systemctl {' '.join(scope)}: {out.strip()}")
                    continue
                for block in out.strip().split("\n\n"):
                    row = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
                    if row.get("LoadState") == "not-found":
                        lines.append(f"{row.get('Id')}: not installed")
                    else:
                        lines.append(f"{row.get('Id')}: {row.get('ActiveState')} ({row.get('SubState')}), at boot: {row.get('UnitFileState')}, "
                                     f"result: {row.get('Result', '-')}, restarts: {row.get('NRestarts', '-')}, since {row.get('ActiveEnterTimestamp') or 'never'}")
        data, _error = _read_config(self.config_path)
        port = (data or {}).get("dashboard_port", 8080)
        if isinstance(port, int) and 0 < port < 65536:
            from .cli import _phonecluster_dashboard_answers

            lines.append(f"Dashboard on port {port}: {'answers' if _phonecluster_dashboard_answers(port) else 'DOES NOT ANSWER'}")
        return "\n".join(lines)

    def space(self) -> str:
        lines, seen = [], set()
        for label, path in (("system", Path("/")), ("home folder", Path.home()), ("settings", self.config_path.parent),
                            ("program", REPO_ROOT), ("temporary files", Path("/tmp")), ("runtime", Path("/run"))):
            try:
                use, device = shutil.disk_usage(path), os.stat(path).st_dev
            except OSError as exc:
                lines.append(f"{label}: {exc.strerror}")
                continue
            same = " (same disk as above)" if device in seen else ""
            seen.add(device)
            lines.append(f"{label:<16} {use.free // 2**20} MB free of {use.total // 2**20} MB{same}")
        return "\n".join(lines)

    def state_files(self) -> str:
        """Which files exist and whether they can be read. Never what is in them."""
        now, lines = time.time(), []
        for label, folder in (("settings folder", self.config_path.parent), ("~/.phonecluster", Path.home() / ".phonecluster")):
            lines.append(f"{label}:")
            try:
                files = sorted(p for p in folder.iterdir() if p.suffix in (".json", ".vault", ".key"))
            except OSError as exc:
                lines.append(f"    cannot be read: {exc.strerror}")
                continue
            for path in files[:80]:
                try:
                    st = path.lstat()
                    state = "is a link" if path.is_symlink() else ""
                    if path.suffix == ".json" and not state:
                        state = _load_json(path)[1] or "ok"
                    lines.append(f"    {path.name:<32} {st.st_size:>9} bytes, mode {st.st_mode & 0o777:o}, "
                                 f"changed {(now - st.st_mtime) / 3600:.1f} hours ago {state}")
                except OSError as exc:
                    lines.append(f"    {path.name}: {exc.strerror}")
            if not files:
                lines.append("    empty")
        return "\n".join(lines)

    def selftest(self) -> str:
        from .selftest import StepResult, format_result, last_report_path

        path = last_report_path(self.config_path)
        if not path.is_file():
            return "It has not run yet on this Master (pc selftest)."
        data, error = _read_config(path)
        if data is None:
            return f"The saved result {error}"
        steps = [StepResult(**{k: str(r.get(k, "")) for k in ("step", "status", "node", "detail", "fix")})
                 for r in data.get("results") or [] if isinstance(r, dict)]
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(float(data.get("finished_at") or 0)))
        head = f"{when}, version {data.get('version')}: {'PASSED' if data.get('ok') else 'FAILED'}" + (
            " (dry run)" if data.get("dry_run") else "")
        return "\n".join([head, *map(format_result, steps)])

    def fieldtest(self) -> str:
        from .fieldtest import summary

        return summary(self.config_path)

    def master_logs(self) -> str:
        texts: list[str] = []
        if shutil.which("journalctl"):
            for scope, units in (((), self.UNITS[:4]), (("--user",), self.USER_UNITS[:1])):
                for unit in units:
                    _code, out = run_text(["journalctl", *scope, "--unit", unit, "--lines", "4000", "--no-pager",
                                           "--output", "short-iso", "--no-hostname", "--quiet"], self.left(20))
                    if out.strip():
                        texts.append(f"== {unit}\n{pick_errors(out)}")
        logs = [p for d in dict.fromkeys((REPO_ROOT / "logs", self.config_path.resolve().parent.parent / "logs",
                                          Path.home() / ".phonecluster" / "logs")) if d.is_dir()
                for p in d.glob("*.log") if p.is_file() and not p.is_symlink()]
        for path in sorted(logs, key=lambda p: p.stat().st_mtime, reverse=True)[:8]:
            texts.append(f"== {path.name}\n{pick_errors(_read_text(path, 1_000_000))}")
        return "\n\n".join(texts) or "No logs found: no systemd journal for PhoneCluster and no files in the logs folder."

    # Ends quickly and only reads. The logs lie where the scripts that start a worker put them.
    _PHONE_LOG_COMMAND = (
        'for d in ./logs "$HOME/phonecluster/logs" /root/phonecluster/logs; do set -- "$d"/worker*.log; [ -f "$1" ] && break; done; '
        'for f in "$@" "$HOME/.phonecluster/worker-boot.log"; do [ -f "$f" ] && echo "== $f" && tail -c 150000 "$f"; done; '
        'command -v journalctl >/dev/null 2>&1 && journalctl --user -u phonecluster-worker -n 1500 --no-pager -o short-iso '
        '--no-hostname -q 2>/dev/null; true')

    def phone_logs(self) -> str:
        from .master import JobSpec

        ctrl = self._controller()
        nodes = [n for n in ctrl.config.nodes if n.role != "master"]
        answers: dict[str, str] = {}

        def ask(node: Any) -> None:
            try:
                snap = ctrl.check_node_health(node)
                if not snap.online:
                    answers[node.id] = f"no answer ({snap.error or 'unknown reason'})"
                    return
                spec = JobSpec(index=0, job_id=f"pc-report-{os.getpid()}-{int(time.time())}", command=self._PHONE_LOG_COMMAND, timeout_sec=20.0)
                kind, data = ctrl.exec_on_node(node, spec)
                answers[node.id] = pick_errors(str(data.get("stdout") or "")) if kind == "ok" else (
                    f"The phone did not send its log: {data.get('error')} {data.get('reasons') or ''}")
            except Exception as exc:
                answers[node.id] = f"failed: {type(exc).__name__}: {exc}"

        threads = [threading.Thread(target=ask, args=(n,), daemon=True) for n in nodes]
        until = time.monotonic() + self.left(50.0)
        for start in range(0, len(threads), 16):
            for thread in threads[start:start + 16]:
                thread.start()
            for thread in threads[start:start + 16]:
                thread.join(max(0.0, until - time.monotonic()))
        return "\n\n".join(f"-- {n.id}\n{answers.get(n.id, 'no answer in time')}" for n in nodes) or "No phones in cluster.json."

    def app_logs(self) -> str:
        return self.command(("logs", "--all", "--level", "warn", "--tail", "200", "--limit", "300"))


_LOG_PREFIX = re.compile(r"^\d{4}-\d\d-\d\d[T ][\d:.,]+(?:[+-][\d:]+|Z)?\s+(?:[\w.@-]+\[\d+\]:\s?)?")
_NEW_ENTRY = re.compile(r"^(?:\[?\d{4}-\d\d-\d\d|\d\d:\d\d:\d\d|\[|==|[A-Z]+[: ])")


def pick_errors(text: str, limit: int = 250, tail: int = 15) -> str:
    """Warnings and errors with what belongs to them, plus the last lines whatever they say."""
    from .log_stream import classify_log_level

    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        return "(empty)"
    picked: list[int] = []
    keep = False
    for i, line in enumerate(lines):
        body = _LOG_PREFIX.sub("", line)
        if line.startswith("== "):
            keep = False
            picked.append(i)
        elif classify_log_level(body) in ("warn", "error"):
            keep = True
            picked.append(i)
        elif keep and not _NEW_ENTRY.match(body):
            picked.append(i)
        else:
            keep = False
    # A phone that is off writes the same line again and again: the last three tell it.
    seen: dict[str, int] = {}
    kept: list[int] = []
    for i in reversed(picked):
        same = re.sub(r"\d+", "0", _LOG_PREFIX.sub("", lines[i]))
        seen[same] = seen.get(same, 0) + 1
        if seen[same] <= 3 or lines[i][:1].isspace():
            kept.append(i)
    kept = sorted(kept[:limit])
    last = [i for i in range(max(0, len(lines) - tail), len(lines)) if i not in set(kept)]
    out = [f"({len(kept)} of {len(lines)} lines: warnings and errors, repeated ones shortened)", *(lines[i] for i in kept)]
    if last:
        out += ["... the last lines:", *(lines[i] for i in last)]
    return "\n".join(out)


# --------------------------------------------------------------------------- the file

def render(parts: Iterable[tuple[str, str]], scrub: Scrubber, max_bytes: int = MAX_REPORT_BYTES) -> str:
    """The only place where text for the file is made: everything passes `scrub` here, then it is shortened."""
    # Cleaning a megabyte takes a small Master many seconds. A cut key is still hidden: only whole lines are left out.
    parts = [(title, body if len(body) <= max_bytes // 2 else CUT + body[-max_bytes // 2:].split("\n", 1)[-1]) for title, body in parts]
    clean = [(scrub.clean(title), scrub.clean(body).replace("```", "'''").strip("\n")) for title, body in parts]
    limit = max_bytes
    while True:
        out = [
            "# PhoneCluster support report",
            "",
            f"Made on {time.strftime('%Y-%m-%d %H:%M %z')} by `pc report`, PhoneCluster {__version__}.",
            "Passwords, keys, addresses, e-mail addresses and names were replaced: the same stand-in, such as `phone-1` or",
            "`<address-2>`, always means the same thing. Look through this file before you send it.",
        ]
        for title, body in clean:
            raw = body.encode("utf-8", "replace")
            if len(raw) > limit:  # the end of a log is the newest
                body = CUT + raw[-limit:].decode("utf-8", "ignore").split("\n", 1)[-1]
            out += ["", f"## {title}", "", "```text", body or "(nothing)", "```"]
        text = "\n".join(out) + "\n"
        if len(text.encode("utf-8", "replace")) <= max_bytes or limit < 200:
            return text
        limit //= 2


def write_private(path: Path, text: str) -> None:
    from .state_vault import _atomic_write_bytes

    _atomic_write_bytes(path, text.encode("utf-8", "replace"), mode=0o600)


def default_output() -> Path:
    return Path.home() / f"phonecluster-report-{time.strftime('%Y%m%d-%H%M%S')}.md"


def create_report(config_path: Path, path: Path, total_sec: float = TOTAL_SEC) -> tuple[Path, Scrubber]:
    scrub = Scrubber()
    problems = learn_secrets(scrub, config_path)
    parts = Collector(config_path, total_sec).collect()
    if problems:
        parts.insert(0, ("Problems while making this report", "\n".join(problems)))
    write_private(path, render(parts, scrub))
    return path, scrub


def cmd_report(args: Any) -> int:
    from .config import resolve_config_path

    output = Path(args.output).expanduser() if args.output else default_output()
    if output.is_dir():
        output = output / default_output().name
    if output.is_symlink() or not os.access(output.parent, os.W_OK):
        print(f"Error: cannot write to {output}. Choose a file in a folder of your own with --output.", file=sys.stderr)
        return 2
    print("Collecting information from this Master and the phones. This takes up to two minutes ...", flush=True)
    path, scrub = create_report(resolve_config_path(args.config).absolute(), output)
    print(f"\nSaved: {path} ({max(1, path.stat().st_size // 1024)} KB)")
    print("Look through it before you send it. Passwords, keys and addresses were removed, but only you can recognise\n"
          "everything private, for example a name in a message of an app. Nothing was sent anywhere.")
    renamed = {real: name for real, name in scrub.phones.items() if real != name}
    if renamed:
        print("Your phones have other names in the file:")
        for real, name in renamed.items():
            print(f"  {name:<10} {real}")
    return 0
