"""Isolated per-host forward-auth gate for PhoneCluster hostname HTTPS routes.

Zero external dependencies (Python 3.9+ stdlib only).

Security properties:
- Host-only cookies (`__Host-pc_app_auth`, `Path=/; HttpOnly; Secure; SameSite=Lax`,
  strictly NO `Domain=` attribute) prevent wildcard parent-domain cookie sharing.
- Cryptographic per-host key derivation (`HMAC-SHA256(master_secret, "pc-fwd-auth-v1:" + host)`)
  ensures a cookie minted for `grafana.home.arpa` is invalid on `homeassistant.home.arpa`
  and never embeds the raw Master Dashboard bearer token.
- Strict open-redirect validation (`validate_redirect_path`) and per-host HMAC CSRF nonces
  (`hmac.compare_digest`) protect `/_pc_auth/login` and `/_pc_auth/callback`.
- Warns operators against enabling interactive forward-auth on non-browser API / native-client
  apps (`radicale`, `obsidian-livesync`, `restic-rest-server`, raw TCP services).
"""

from __future__ import annotations

import hashlib
import hmac
import html
import re
import secrets
import time
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

from .auth import AuthRateLimiter, ReplayCache, verify_token

AUTH_COOKIE_NAME = "__Host-pc_app_auth"
AUTH_PATH_PREFIX = "/_pc_auth"
AUTH_LOGIN_PATH = "/_pc_auth/login"
AUTH_CALLBACK_PATH = "/_pc_auth/callback"
AUTH_LOGOUT_PATH = "/_pc_auth/logout"

DEFAULT_COOKIE_TTL_SEC = 28800  # 8 hours
DEFAULT_CSRF_TTL_SEC = 600  # 10 minutes
DEFAULT_CALLBACK_TTL_SEC = 120  # 2 minutes
MAX_LOGIN_FORM_BYTES = 8 * 1024

NON_BROWSER_API_APPS: frozenset[str] = frozenset(
    {
        "radicale",
        "obsidian-livesync",
        "restic-rest-server",
        "mosquitto",
        "postgres-db",
        "redis-cache",
        "minecraft-paper",
        "mediamtx-cam-hub",
        "go2rtc-camera-hub",
    }
)

_NON_BROWSER_REASONS: dict[str, str] = {
    "radicale": "CalDAV/CardDAV sync clients",
    "obsidian-livesync": "Obsidian LiveSync / CouchDB replication clients",
    "restic-rest-server": "Restic backup CLI clients",
    "mosquitto": "MQTT raw TCP/TLS clients",
    "postgres-db": "PostgreSQL wire-protocol clients",
    "redis-cache": "Redis RESP protocol clients",
    "minecraft-paper": "Minecraft game clients (raw TCP)",
    "mediamtx-cam-hub": "RTSP/RTMP/SRT camera streams",
    "go2rtc-camera-hub": "RTSP/WebRTC camera streams",
}

_ASCII_UINT_RE = re.compile(r"^[0-9]{1,12}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_AUTH_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def forward_auth_warning_for_app(app_name: str) -> str | None:
    """Warn against enabling `require_cluster_login` on non-browser API or raw TCP apps."""
    clean = str(app_name or "").strip().lower()
    if not clean or clean not in NON_BROWSER_API_APPS:
        return None
    client_desc = _NON_BROWSER_REASONS.get(clean, "non-browser native/API clients")
    return (
        f"Warning: '{clean}' serves {client_desc} that cannot complete an interactive "
        "browser login cookie flow. Keep `require_cluster_login=False` and protect this "
        "route with app-native credentials plus a narrow `allow_from` IP allowlist instead."
    )


def _normalize_auth_hostname(hostname: str) -> str:
    if not isinstance(hostname, str):
        raise ValueError("hostname must be a string")
    if not hostname or any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in hostname):
        raise ValueError(f"Invalid hostname for forward-auth: {hostname!r}")
    clean = hostname.lower()
    if clean.endswith("."):
        clean = clean[:-1]
    if not clean or len(clean) > 253 or not _AUTH_HOST_RE.fullmatch(clean):
        raise ValueError(f"Invalid hostname for forward-auth: {hostname!r}")
    return clean


def validate_redirect_path(raw_next: str) -> str:
    """Strictly validate a post-login redirect target (relative single-`/` paths ONLY).

    Rejects protocol-relative URLs (`//evil.com`), absolute URLs (`https://evil.com`),
    backslash tricks (`/\\evil.com`), whitespace/control/CRLF characters, and auth
    endpoint redirect loops (`/_pc_auth/...`).
    """
    if not isinstance(raw_next, str):
        raise ValueError("redirect path must be a string")
    if not raw_next or len(raw_next) > 2048:
        raise ValueError("redirect path must be 1..2048 characters")
    if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in raw_next):
        raise ValueError("redirect path contains forbidden whitespace or control characters")
    if not raw_next.startswith("/") or raw_next.startswith("//") or "\\" in raw_next:
        raise ValueError(f"Unsafe redirect path rejected: {raw_next!r}")
    try:
        parsed = urllib.parse.urlsplit(raw_next)
    except ValueError as exc:
        raise ValueError(f"Malformed redirect path: {raw_next!r}") from exc
    if parsed.scheme or parsed.netloc:
        raise ValueError(f"External redirect target rejected: {raw_next!r}")
    if not parsed.path.startswith("/") or parsed.path.startswith("//"):
        raise ValueError(f"Unsafe redirect path rejected: {raw_next!r}")
    if parsed.path == AUTH_PATH_PREFIX or parsed.path.startswith(AUTH_PATH_PREFIX + "/"):
        raise ValueError("Redirecting back into /_pc_auth is not allowed")
    return raw_next


def safe_redirect_path(raw_next: str | None, default: str = "/") -> str:
    """Return validated `raw_next` or fall back safely to `default` (`/`)."""
    if not raw_next:
        return default
    try:
        return validate_redirect_path(raw_next)
    except ValueError:
        return default


def strip_auth_cookie_from_header(cookie_header: str) -> str:
    """Remove `__Host-pc_app_auth` from a `Cookie:` header before forwarding upstream."""
    if not cookie_header:
        return ""
    kept: list[str] = []
    for part in cookie_header.split(";"):
        piece = part.strip()
        if not piece:
            continue
        name = piece.split("=", 1)[0].strip()
        if name == AUTH_COOKIE_NAME:
            continue
        kept.append(piece)
    return "; ".join(kept)


def build_clear_cookie_header() -> str:
    """Return a host-only Set-Cookie header value that immediately clears `__Host-pc_app_auth`."""
    return f"{AUTH_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"


def render_login_page_html(
    hostname: str,
    next_path: str,
    csrf_nonce: str,
    *,
    error: str = "",
) -> bytes:
    """Render a self-contained, zero-CDN, HTML-escaped login page for forward-auth."""
    safe_host = html.escape(str(hostname or ""), quote=True)
    safe_next = html.escape(safe_redirect_path(next_path), quote=True)
    safe_csrf = html.escape(str(csrf_nonce or ""), quote=True)
    err_block = ""
    if error:
        err_block = f'<div class="err" role="alert">{html.escape(str(error), quote=True)}</div>'

    doc = (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8" />\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1" />\n'
        f"<title>Sign in — {safe_host} — PhoneCluster</title>\n"
        "<style>\n"
        ":root{--bg:#101920;--panel:#18242d;--field:#0c141a;--text:#e7eef2;--muted:#9bafbb;--border:#2a3b46;"
        "--accent:#86c3e6;--fill:#c2d264;--fill-fg:#161d0a;--bad:#ff7d70;--shell:#2c3f4c;--edge:#46606f;--lcd:#b9c95f;--ink:#1b250d;}\n"
        "@media (prefers-color-scheme:light){:root{--bg:#dfe6ea;--panel:#f7fafb;--field:#ffffff;--text:#14212a;"
        "--muted:#4d616d;--border:#c6d2d9;--accent:#1a5f86;--fill:#1f4257;--fill-fg:#ffffff;--bad:#ad2b20;"
        "--shell:#2f4a5b;--edge:#58788b;--lcd:#b3bf83;}}\n"
        "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;"
        "background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;}\n"
        ".card{width:100%;max-width:400px;background:var(--panel);border:1px solid var(--border);border-radius:22px;padding:26px;}\n"
        ".phone{width:46px;height:76px;border-radius:11px;background:var(--lcd);border:solid var(--shell);border-width:9px 5px 11px;"
        "outline:1px solid var(--edge);display:grid;place-items:center;margin:0 0 16px;color:var(--ink);}\n"
        "h1{margin:0 0 8px;font-size:1.3rem;}p{margin:0 0 18px;color:var(--muted);font-size:.94rem;line-height:1.5;}\n"
        ".host{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--accent);word-break:break-all;}\n"
        "label{display:block;font-weight:600;margin:0 0 6px;font-size:.9rem;}\n"
        "input[type=password]{width:100%;padding:12px;border-radius:11px;"
        "border:1px solid var(--border);background:var(--field);color:var(--text);font-size:1rem;}\n"
        "button{margin-top:14px;width:100%;padding:13px;border:0;border-radius:12px;box-shadow:inset 0 -2px 0 rgba(0,0,0,.25);"
        "background:var(--fill);color:var(--fill-fg);font-weight:700;font-size:1rem;cursor:pointer;}\n"
        "button:active{transform:translateY(1px);box-shadow:none;}:focus-visible{outline:3px solid var(--accent);outline-offset:2px;}\n"
        ".err{margin:0 0 14px;padding:10px 12px;border-radius:11px;border:1px solid var(--bad);"
        "color:var(--bad);font-size:.9rem;}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '<main class="card">\n'
        '<div class="phone" aria-hidden="true"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.4">'
        '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg></div>\n'
        "<h1>PhoneCluster Sign In</h1>\n"
        f'<p>Authenticate with your cluster token to access <span class="host">{safe_host}</span>.</p>\n'
        f"{err_block}\n"
        f'<form method="post" action="{AUTH_LOGIN_PATH}" autocomplete="off">\n'
        f'<input type="hidden" name="csrf_nonce" value="{safe_csrf}" />\n'
        f'<input type="hidden" name="next" value="{safe_next}" />\n'
        '<label for="pc-token">Cluster Token</label>\n'
        '<input id="pc-token" name="token" type="password" required autofocus autocomplete="current-password" />\n'
        '<button type="submit">Unlock App</button>\n'
        "</form>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )
    return doc.encode("utf-8")


@dataclass(frozen=True)
class ForwardAuthResponse:
    """Self-contained HTTP response produced by the forward-auth gate."""

    status: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    body: bytes = b""


class ForwardAuthManager:
    """Host-isolated forward-auth cookie, CSRF, and login/callback manager."""

    def __init__(
        self,
        master_secret: str | bytes,
        *,
        cookie_ttl_sec: int = DEFAULT_COOKIE_TTL_SEC,
        csrf_ttl_sec: int = DEFAULT_CSRF_TTL_SEC,
        callback_ttl_sec: int = DEFAULT_CALLBACK_TTL_SEC,
        rate_limiter: AuthRateLimiter | None = None,
        token_verifier: Callable[[str], bool] | None = None,
    ) -> None:
        if isinstance(master_secret, bytes):
            raw_secret = master_secret
            secret_text = master_secret.decode("utf-8", errors="strict")
        elif isinstance(master_secret, str):
            secret_text = master_secret.strip()
            raw_secret = secret_text.encode("utf-8")
        else:
            raise ValueError("master_secret must be a non-empty string or bytes")
        if not raw_secret:
            raise ValueError("master_secret must be non-empty")

        self._secret: bytes = raw_secret
        self._expected_token: str = secret_text
        self._cookie_ttl_sec = max(1, int(cookie_ttl_sec))
        self._csrf_ttl_sec = max(1, int(csrf_ttl_sec))
        self._callback_ttl_sec = max(1, int(callback_ttl_sec))
        self._rate_limiter = rate_limiter if rate_limiter is not None else AuthRateLimiter()
        self._token_verifier = token_verifier
        self._csrf_replay = ReplayCache(ttl_sec=float(max(60, self._csrf_ttl_sec)), max_entries=4096)
        self._code_replay = ReplayCache(ttl_sec=float(max(60, self._callback_ttl_sec)), max_entries=4096)

    def _derive_host_key(self, hostname: str, purpose: str) -> bytes:
        host = _normalize_auth_hostname(hostname)
        label = f"pc-fwd-{purpose}-v1:{host}".encode("ascii")
        return hmac.new(self._secret, label, hashlib.sha256).digest()

    def verify_master_token(self, candidate: str) -> bool:
        """Verify an operator-submitted Master cluster token in constant time."""
        if not isinstance(candidate, str) or not candidate:
            return False
        if any(c.isspace() or ord(c) < 32 or ord(c) >= 127 for c in candidate):
            return False
        if self._token_verifier is not None:
            return bool(self._token_verifier(candidate))
        return verify_token({"Authorization": f"Bearer {candidate}"}, self._expected_token)

    def issue_host_cookie(
        self,
        hostname: str,
        *,
        ttl_sec: int | None = None,
        now: float | None = None,
    ) -> tuple[str, str]:
        """Issue a host-only `__Host-pc_app_auth` cookie bound strictly to `hostname`.

        Returns `(token_value, set_cookie_header_value)`. Never sets a `Domain=` attribute.
        """
        host = _normalize_auth_hostname(hostname)
        ttl = self._cookie_ttl_sec if ttl_sec is None else int(ttl_sec)
        if ttl < 1:
            raise ValueError("ttl_sec must be >= 1")
        cur = time.time() if now is None else float(now)
        exp_ts = int(cur) + ttl
        nonce_hex = secrets.token_hex(16)
        payload = f"v1|{host}|{exp_ts}|{nonce_hex}".encode("ascii")
        key = self._derive_host_key(host, "auth")
        sig_hex = hmac.new(key, payload, hashlib.sha256).hexdigest()
        token = f"v1.{exp_ts}.{nonce_hex}.{sig_hex}"
        set_cookie = (
            f"{AUTH_COOKIE_NAME}={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={ttl}"
        )
        return token, set_cookie

    def _verify_cookie_token(self, host: str, token: str, *, cur: float) -> bool:
        parts = token.split(".")
        if len(parts) != 4:
            return False
        ver, exp_str, nonce_hex, sig_hex = parts
        if ver != "v1":
            return False
        if not _ASCII_UINT_RE.fullmatch(exp_str):
            return False
        if not _HEX32_RE.fullmatch(nonce_hex.lower()) or not _HEX64_RE.fullmatch(sig_hex.lower()):
            return False
        exp_ts = int(exp_str)
        if exp_ts <= cur:
            return False
        payload = f"v1|{host}|{exp_ts}|{nonce_hex.lower()}".encode("ascii")
        key = self._derive_host_key(host, "auth")
        expected_sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig_hex.lower(), expected_sig)

    def verify_host_cookie(
        self,
        hostname: str,
        cookie_header: str,
        *,
        now: float | None = None,
    ) -> bool:
        """Verify that `cookie_header` carries a valid unexpired host-only cookie for `hostname`."""
        if not cookie_header or not isinstance(cookie_header, str):
            return False
        try:
            host = _normalize_auth_hostname(hostname)
        except ValueError:
            return False
        cur = time.time() if now is None else float(now)
        for segment in cookie_header.split(";"):
            item = segment.strip()
            if "=" not in item:
                continue
            name, val = item.split("=", 1)
            if name.strip() == AUTH_COOKIE_NAME:
                if self._verify_cookie_token(host, val.strip(), cur=cur):
                    return True
        return False

    def issue_csrf_nonce(
        self,
        hostname: str,
        *,
        ttl_sec: int | None = None,
        now: float | None = None,
    ) -> str:
        """Issue a time-bounded, hostname-bound HMAC CSRF nonce for `/_pc_auth/login`."""
        host = _normalize_auth_hostname(hostname)
        ttl = self._csrf_ttl_sec if ttl_sec is None else int(ttl_sec)
        if ttl < 1:
            raise ValueError("ttl_sec must be >= 1")
        cur = time.time() if now is None else float(now)
        exp_ts = int(cur) + ttl
        nonce_hex = secrets.token_hex(16)
        payload = f"c1|{host}|{exp_ts}|{nonce_hex}".encode("ascii")
        key = self._derive_host_key(host, "csrf")
        sig_hex = hmac.new(key, payload, hashlib.sha256).hexdigest()
        return f"c1.{exp_ts}.{nonce_hex}.{sig_hex}"

    def verify_csrf_nonce(
        self,
        hostname: str,
        nonce: str,
        *,
        now: float | None = None,
        consume: bool = False,
    ) -> bool:
        """Verify a CSRF nonce bound to `hostname` using constant-time digest comparison."""
        if not nonce or not isinstance(nonce, str):
            return False
        try:
            host = _normalize_auth_hostname(hostname)
        except ValueError:
            return False
        parts = nonce.strip().split(".")
        if len(parts) != 4:
            return False
        ver, exp_str, nonce_hex, sig_hex = parts
        if ver != "c1":
            return False
        if not _ASCII_UINT_RE.fullmatch(exp_str):
            return False
        nonce_l = nonce_hex.lower()
        sig_l = sig_hex.lower()
        if not _HEX32_RE.fullmatch(nonce_l) or not _HEX64_RE.fullmatch(sig_l):
            return False
        cur = time.time() if now is None else float(now)
        exp_ts = int(exp_str)
        if exp_ts <= cur:
            return False
        payload = f"c1|{host}|{exp_ts}|{nonce_l}".encode("ascii")
        key = self._derive_host_key(host, "csrf")
        expected_sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig_l, expected_sig):
            return False
        if consume and not self._csrf_replay.check_and_record(f"{host}:{nonce_l}"):
            return False
        return True

    def issue_callback_code(
        self,
        hostname: str,
        next_path: str,
        *,
        ttl_sec: int | None = None,
        now: float | None = None,
    ) -> str:
        """Issue a short-lived hostname- & path-bound callback handoff code for `/_pc_auth/callback`."""
        host = _normalize_auth_hostname(hostname)
        clean_next = validate_redirect_path(next_path)
        ttl = self._callback_ttl_sec if ttl_sec is None else int(ttl_sec)
        if ttl < 1:
            raise ValueError("ttl_sec must be >= 1")
        cur = time.time() if now is None else float(now)
        exp_ts = int(cur) + ttl
        nonce_hex = secrets.token_hex(16)
        next_hash = hashlib.sha256(clean_next.encode("ascii")).hexdigest()
        payload = f"k1|{host}|{exp_ts}|{nonce_hex}|{next_hash}".encode("ascii")
        key = self._derive_host_key(host, "code")
        sig_hex = hmac.new(key, payload, hashlib.sha256).hexdigest()
        return f"k1.{exp_ts}.{nonce_hex}.{sig_hex}"

    def verify_callback_code(
        self,
        hostname: str,
        code: str,
        next_path: str,
        *,
        now: float | None = None,
        consume: bool = False,
    ) -> bool:
        """Verify a callback handoff code bound to `hostname` and validated `next_path`."""
        if not code or not isinstance(code, str):
            return False
        try:
            host = _normalize_auth_hostname(hostname)
            clean_next = validate_redirect_path(next_path)
        except ValueError:
            return False
        parts = code.strip().split(".")
        if len(parts) != 4:
            return False
        ver, exp_str, nonce_hex, sig_hex = parts
        if ver != "k1":
            return False
        if not _ASCII_UINT_RE.fullmatch(exp_str):
            return False
        nonce_l = nonce_hex.lower()
        sig_l = sig_hex.lower()
        if not _HEX32_RE.fullmatch(nonce_l) or not _HEX64_RE.fullmatch(sig_l):
            return False
        cur = time.time() if now is None else float(now)
        exp_ts = int(exp_str)
        if exp_ts <= cur:
            return False
        next_hash = hashlib.sha256(clean_next.encode("ascii")).hexdigest()
        payload = f"k1|{host}|{exp_ts}|{nonce_l}|{next_hash}".encode("ascii")
        key = self._derive_host_key(host, "code")
        expected_sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig_l, expected_sig):
            return False
        if consume and not self._code_replay.check_and_record(f"{host}:{nonce_l}"):
            return False
        return True

    @staticmethod
    def _security_headers(*, content_type: str = "text/html; charset=utf-8") -> list[tuple[str, str]]:
        return [
            ("Content-Type", content_type),
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            (
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            ),
        ]

    @staticmethod
    def _extract_cookie_header(headers: Sequence[tuple[str, str]] | Mapping[str, str]) -> str:
        if isinstance(headers, Mapping):
            parts = [str(v) for k, v in headers.items() if k.lower() == "cookie"]
        else:
            parts = [str(v) for k, v in headers if k.lower() == "cookie"]
        return "; ".join(p for p in parts if p)

    def check_request(
        self,
        *,
        hostname: str,
        method: str,
        target: str,
        headers: Sequence[tuple[str, str]] | Mapping[str, str],
        is_websocket: bool = False,
        now: float | None = None,
    ) -> ForwardAuthResponse | None:
        """Return `None` when request is authenticated, or a redirect/401 `ForwardAuthResponse`."""
        cookie_hdr = self._extract_cookie_header(headers)
        if self.verify_host_cookie(hostname, cookie_hdr, now=now):
            return None
        upper_m = str(method or "GET").upper()
        if is_websocket or upper_m not in {"GET", "HEAD"}:
            return ForwardAuthResponse(
                status=401,
                reason="Unauthorized",
                headers=(
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Cache-Control", "no-store"),
                    ("WWW-Authenticate", 'Bearer realm="PhoneCluster"'),
                ),
                body=b"Unauthorized\n",
            )
        next_target = safe_redirect_path(target)
        loc = f"{AUTH_LOGIN_PATH}?next={urllib.parse.quote(next_target, safe='/')}"
        return ForwardAuthResponse(
            status=302,
            reason="Found",
            headers=(
                ("Location", loc),
                ("Cache-Control", "no-store"),
                ("Content-Type", "text/plain; charset=utf-8"),
            ),
            body=b"Redirecting to login\n",
        )

    def handle_auth_endpoint(
        self,
        *,
        hostname: str,
        method: str,
        target: str,
        headers: Sequence[tuple[str, str]] | Mapping[str, str],
        body: bytes = b"",
        client_ip: str = "",
        now: float | None = None,
    ) -> ForwardAuthResponse:
        """Handle `/_pc_auth/login`, `/_pc_auth/callback`, and `/_pc_auth/logout`."""
        host = _normalize_auth_hostname(hostname)
        split = urllib.parse.urlsplit(target)
        path = split.path
        qs = urllib.parse.parse_qs(split.query, keep_blank_values=True)
        upper_m = str(method or "GET").upper()

        if path == AUTH_LOGIN_PATH:
            if upper_m == "GET":
                raw_next = (qs.get("next") or ["/"])[0]
                next_safe = safe_redirect_path(raw_next)
                csrf = self.issue_csrf_nonce(host, now=now)
                page = render_login_page_html(host, next_safe, csrf)
                return ForwardAuthResponse(
                    status=200,
                    reason="OK",
                    headers=tuple(self._security_headers()),
                    body=page,
                )
            if upper_m == "POST":
                blocked, retry_after = self._rate_limiter.is_blocked(client_ip)
                if blocked:
                    return ForwardAuthResponse(
                        status=429,
                        reason="Too Many Requests",
                        headers=(
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("Cache-Control", "no-store"),
                            ("Retry-After", str(retry_after)),
                        ),
                        body=b"Too many failed login attempts\n",
                    )
                if len(body) > MAX_LOGIN_FORM_BYTES:
                    return ForwardAuthResponse(
                        status=413,
                        reason="Payload Too Large",
                        headers=(("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")),
                        body=b"Login payload too large\n",
                    )
                try:
                    form_text = body.decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    return ForwardAuthResponse(
                        status=400,
                        reason="Bad Request",
                        headers=(("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")),
                        body=b"Invalid UTF-8 form body\n",
                    )
                form = urllib.parse.parse_qs(form_text, keep_blank_values=True)
                raw_next = (form.get("next") or [""])[0]
                if raw_next:
                    try:
                        next_target = validate_redirect_path(raw_next)
                    except ValueError:
                        return ForwardAuthResponse(
                            status=400,
                            reason="Bad Request",
                            headers=(("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")),
                            body=b"Invalid redirect target\n",
                        )
                else:
                    next_target = "/"

                csrf_val = (form.get("csrf_nonce") or [""])[0]
                if not self.verify_csrf_nonce(host, csrf_val, now=now, consume=True):
                    fresh_csrf = self.issue_csrf_nonce(host, now=now)
                    page = render_login_page_html(
                        host, next_target, fresh_csrf, error="Invalid or expired CSRF token. Please retry."
                    )
                    return ForwardAuthResponse(
                        status=403,
                        reason="Forbidden",
                        headers=tuple(self._security_headers()),
                        body=page,
                    )

                token_val = (form.get("token") or [""])[0]
                if not self.verify_master_token(token_val):
                    self._rate_limiter.record_failure(client_ip)
                    fresh_csrf = self.issue_csrf_nonce(host, now=now)
                    page = render_login_page_html(
                        host, next_target, fresh_csrf, error="Invalid cluster token."
                    )
                    return ForwardAuthResponse(
                        status=401,
                        reason="Unauthorized",
                        headers=tuple(self._security_headers()),
                        body=page,
                    )

                self._rate_limiter.record_success(client_ip)
                _tok, set_cookie = self.issue_host_cookie(host, now=now)
                return ForwardAuthResponse(
                    status=303,
                    reason="See Other",
                    headers=(
                        ("Location", next_target),
                        ("Set-Cookie", set_cookie),
                        ("Cache-Control", "no-store"),
                        ("Content-Type", "text/plain; charset=utf-8"),
                    ),
                    body=b"Authenticated\n",
                )
            return ForwardAuthResponse(
                status=405,
                reason="Method Not Allowed",
                headers=(("Allow", "GET, POST"), ("Cache-Control", "no-store")),
                body=b"Method Not Allowed\n",
            )

        if path == AUTH_CALLBACK_PATH:
            if upper_m != "GET":
                return ForwardAuthResponse(
                    status=405,
                    reason="Method Not Allowed",
                    headers=(("Allow", "GET"), ("Cache-Control", "no-store")),
                    body=b"Method Not Allowed\n",
                )
            raw_next = (qs.get("next") or ["/"])[0]
            try:
                next_target = validate_redirect_path(raw_next)
            except ValueError:
                return ForwardAuthResponse(
                    status=400,
                    reason="Bad Request",
                    headers=(("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")),
                    body=b"Invalid redirect target\n",
                )
            code_val = (qs.get("code") or [""])[0]
            if not self.verify_callback_code(host, code_val, next_target, now=now, consume=True):
                return ForwardAuthResponse(
                    status=403,
                    reason="Forbidden",
                    headers=(("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")),
                    body=b"Invalid or expired callback code\n",
                )
            _tok, set_cookie = self.issue_host_cookie(host, now=now)
            return ForwardAuthResponse(
                status=303,
                reason="See Other",
                headers=(
                    ("Location", next_target),
                    ("Set-Cookie", set_cookie),
                    ("Cache-Control", "no-store"),
                    ("Content-Type", "text/plain; charset=utf-8"),
                ),
                body=b"Authenticated\n",
            )

        if path == AUTH_LOGOUT_PATH:
            if upper_m != "POST":
                return ForwardAuthResponse(
                    status=405,
                    reason="Method Not Allowed",
                    headers=(("Allow", "POST"), ("Cache-Control", "no-store")),
                    body=b"Method Not Allowed\n",
                )
            return ForwardAuthResponse(
                status=303,
                reason="See Other",
                headers=(
                    ("Location", AUTH_LOGIN_PATH),
                    ("Set-Cookie", build_clear_cookie_header()),
                    ("Cache-Control", "no-store"),
                    ("Content-Type", "text/plain; charset=utf-8"),
                ),
                body=b"Signed out\n",
            )

        return ForwardAuthResponse(
            status=404,
            reason="Not Found",
            headers=(("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")),
            body=b"Not Found\n",
        )
