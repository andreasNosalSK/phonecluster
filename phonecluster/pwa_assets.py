"""100% offline-first LAN Mobile PWA assets for the PhoneCluster Control Center.

Zero external dependencies (Python 3.9+ stdlib only) and zero external CDN URLs.

Security & offline invariants:
- `SERVICE_WORKER_JS` is STRICTLY network-only for `/api/*`, `/_pc_auth/*`, any non-GET
  method (`POST`/`PUT`/`DELETE`/`PATCH`), CSRF/auth routes, and requests bearing an
  `Authorization` header. It caches ONLY static shell assets (`/pwa/manifest.json`,
  `/pwa/icon.svg`, `/pwa/mobile.css`) — never CSRF tokens or live cluster telemetry.
- `PWA_REGISTER_JS` is guarded by `window.isSecureContext && 'serviceWorker' in navigator`
  so plain-HTTP LAN loads emit zero console errors, and uses zero `innerHTML`.
- `MOBILE_PWA_CSS` works across Midnight Dark (`dark`), Daylight Light (`light`), and
  High-Contrast (`contrast`) themes using `var(--bg)`, `var(--panel)`, `var(--text)`,
  `var(--border)`, and `var(--accent)`.
"""

from __future__ import annotations

import functools
import json
import math
import re
import struct
import zlib

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{5})?$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

PWA_MANIFEST_PATH = "/pwa/manifest.json"
PWA_ICON_PATH = "/pwa/icon.svg"
PWA_CSS_PATH = "/pwa/mobile.css"
PWA_SW_PATH = "/pwa/sw.js"
PWA_REGISTER_PATH = "/pwa/register.js"
PWA_OFFLINE_PATH = "/pwa/offline.html"
# PNG icons for home-screen installs (Android wants 192/512 PNGs; iOS only reads apple-touch-icon PNGs).
PWA_PNG_ICONS: dict[str, tuple[int, str]] = {
    "/pwa/icon-192.png": (192, "rounded"),
    "/pwa/icon-512.png": (512, "rounded"),
    "/pwa/icon-maskable-512.png": (512, "maskable"),
    "/pwa/apple-touch-icon.png": (180, "square"),
}
PWA_THEME_COLOR = "#0f1012"

PWA_STATIC_CACHE_PATHS: tuple[str, ...] = (
    PWA_MANIFEST_PATH,
    PWA_ICON_PATH,
    PWA_CSS_PATH,
    *PWA_PNG_ICONS,
    PWA_OFFLINE_PATH,
)

# Long-press shortcuts on the installed app's icon; the dashboard opens the tab named in ?tab=.
PWA_SHORTCUTS: tuple[tuple[str, str, str], ...] = (
    ("Apps", "apps", "Running apps, backups and USB radios"),
    ("Deploy", "deploy", "Install an app or stack"),
    ("Logs", "logs", "Logs and logins"),
    ("Remote access", "network", "Devices on the VPN"),
)

PWA_ROUTES: tuple[str, ...] = (
    PWA_MANIFEST_PATH,
    PWA_ICON_PATH,
    PWA_CSS_PATH,
    PWA_SW_PATH,
    PWA_REGISTER_PATH,
    *PWA_PNG_ICONS,
    PWA_OFFLINE_PATH,
)


def _sanitize_hex_color(raw: str, default: str) -> str:
    clean = str(raw or "").strip()
    return clean if _HEX_COLOR_RE.fullmatch(clean) else default


def _sanitize_cluster_name(raw: str) -> str:
    clean = _CTRL_CHARS_RE.sub("", str(raw or "")).strip()
    return clean[:64] if clean else "PhoneCluster"


def build_web_manifest(
    cluster_name: str = "PhoneCluster",
    *,
    theme_color: str = PWA_THEME_COLOR,
    background_color: str = PWA_THEME_COLOR,
) -> bytes:
    """Build a valid offline `application/manifest+json` payload referencing `/pwa/icon.svg`."""
    name = _sanitize_cluster_name(cluster_name)
    short_name = name if len(name) <= 16 else name[:15].rstrip() + "."
    theme = _sanitize_hex_color(theme_color, PWA_THEME_COLOR)
    bg = _sanitize_hex_color(background_color, PWA_THEME_COLOR)

    manifest = {
        "id": "/",
        "name": name,
        "short_name": short_name,
        "description": "Watch and control your PhoneCluster from your phone's home screen.",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "display_override": ["standalone", "minimal-ui"],
        "orientation": "any",
        "background_color": bg,
        "theme_color": theme,
        "categories": ["utilities", "productivity"],
        "icons": [
            {"src": PWA_ICON_PATH, "sizes": "any", "type": "image/svg+xml", "purpose": "any"},
            {"src": "/pwa/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/pwa/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/pwa/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
        "shortcuts": [
            {"name": label, "short_name": label, "description": desc, "url": f"/?tab={tab}",
             "icons": [{"src": "/pwa/icon-192.png", "sizes": "192x192", "type": "image/png"}]}
            for label, tab, desc in PWA_SHORTCUTS
        ],
    }
    return (json.dumps(manifest, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


# The icon: three phones linked into one cluster on the dashboard's coral badge.
# Coordinates are on a 128 x 128 grid; the PNG renderer below draws the same shapes.
_ICON_BG_TOP = (0xE2, 0x57, 0x4C)
_ICON_BG_BOTTOM = (0xB5, 0x36, 0x2C)
_ICON_LINK = (0xFF, 0xD8, 0xD2)
_ICON_PHONE = (0xFF, 0xFF, 0xFF)
_ICON_SCREEN = (0x1A, 0x1B, 0x1E)
# (x, y, w, h) of each phone body; screens are inset.
_ICON_PHONES = ((16, 26, 28, 46), (84, 26, 28, 46), (50, 62, 28, 46))
_ICON_LINKS = (((30, 49), (98, 49)), ((30, 49), (64, 85)), ((98, 49), (64, 85)))
_ICON_DOTS = (((30, 49), (0x50, 0xE0, 0x8F)), ((98, 49), (0xF2, 0xC1, 0x4E)), ((64, 85), (0x50, 0xE0, 0x8F)))


def _hex(rgb: tuple[int, int, int]) -> str:
    return "#%02x%02x%02x" % rgb


def _icon_svg() -> bytes:
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" role="img" aria-label="PhoneCluster">',
        '<defs><linearGradient id="pc-bg" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0" stop-color="{_hex(_ICON_BG_TOP)}"/><stop offset="1" stop-color="{_hex(_ICON_BG_BOTTOM)}"/>'
        "</linearGradient></defs>",
        '<rect width="128" height="128" rx="28" fill="url(#pc-bg)"/>',
    ]
    for (x1, y1), (x2, y2) in _ICON_LINKS:
        parts.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{_hex(_ICON_LINK)}" stroke-width="5" stroke-linecap="round"/>')
    for x, y, w, h in _ICON_PHONES:
        parts.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="7" fill="{_hex(_ICON_PHONE)}"/>')
        parts.append(f'<rect x="{x + 4}" y="{y + 5}" width="{w - 8}" height="{h - 16}" rx="3" fill="{_hex(_ICON_SCREEN)}"/>')
    for (cx, cy), rgb in _ICON_DOTS:
        parts.append(f'<circle cx="{cx}" cy="{cy - 3}" r="4" fill="{_hex(rgb)}"/>')
    parts.append("</svg>\n")
    return "\n".join(parts).encode("utf-8")


APP_ICON_SVG: bytes = _icon_svg()


def _sd_round_rect(px: float, py: float, x: float, y: float, w: float, h: float, r: float) -> float:
    """Signed distance from (px, py) to a rounded rectangle (negative inside)."""
    qx = abs(px - (x + w / 2)) - (w / 2 - r)
    qy = abs(py - (y + h / 2)) - (h / 2 - r)
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def _sd_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float, half_w: float) -> float:
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy)) - half_w


@functools.lru_cache(maxsize=8)
def render_icon_png(size: int, shape: str = "rounded") -> bytes:
    """Rasterise the app icon to an RGBA PNG (stdlib only, anti-aliased with signed distances).

    shape: "rounded" (transparent corners), "square" (full bleed, for iOS which rounds it itself) or
    "maskable" (full bleed with the drawing inside the 80% safe zone Android masks to).
    """
    size = max(16, min(1024, int(size)))
    scale = size / 128.0                     # pixels per icon unit
    inner = 0.72 if shape == "maskable" else 1.0
    off = 64 * (1 - inner)                   # icon units
    px_unit = 1.0 / (scale * inner)          # one pixel, in drawing units
    rows = []
    # (signed-distance function, colour, bounding box x0, y0, x1, y1 in drawing units), painted in order
    shapes: list[tuple[object, tuple[int, int, int], tuple[float, float, float, float]]] = []
    for (x1, y1), (x2, y2) in _ICON_LINKS:
        shapes.append(((lambda px, py, a=(x1, y1, x2, y2): _sd_segment(px, py, *a, 2.5)), _ICON_LINK,
                       (min(x1, x2) - 4, min(y1, y2) - 4, max(x1, x2) + 4, max(y1, y2) + 4)))
    for x, y, w, h in _ICON_PHONES:
        shapes.append(((lambda px, py, a=(x, y, w, h): _sd_round_rect(px, py, *a, 7)), _ICON_PHONE, (x - 1, y - 1, x + w + 1, y + h + 1)))
        shapes.append(((lambda px, py, a=(x + 4, y + 5, w - 8, h - 16): _sd_round_rect(px, py, *a, 3)), _ICON_SCREEN,
                       (x + 3, y + 4, x + w - 3, y + h - 10)))
    for (cx, cy), rgb in _ICON_DOTS:
        shapes.append(((lambda px, py, c=(cx, cy - 3): math.hypot(px - c[0], py - c[1]) - 4), rgb, (cx - 5, cy - 8, cx + 5, cy + 2)))
    for j in range(size):
        uy = (j + 0.5) / scale               # icon units
        t = uy / 128.0
        bg = tuple(round(_ICON_BG_TOP[k] + (_ICON_BG_BOTTOM[k] - _ICON_BG_TOP[k]) * t) for k in range(3))
        dy = (uy - off) / inner              # drawing units
        row_shapes = [s for s in shapes if s[2][1] <= dy <= s[2][3]]
        row = bytearray(b"\x00")             # PNG filter type 0
        for i in range(size):
            ux = (i + 0.5) / scale
            if shape == "rounded" and (ux < 28 or ux > 100) and (uy < 28 or uy > 100):
                cov = max(0.0, min(1.0, 0.5 - _sd_round_rect(ux, uy, 0, 0, 128, 128, 28) * scale))
            else:
                cov = 1.0
            r, g, b = bg
            if cov > 0.0 and row_shapes:
                dx = (ux - off) / inner
                for fn, rgb, box in row_shapes:
                    if not box[0] <= dx <= box[2]:
                        continue
                    d = fn(dx, dy)  # type: ignore[operator]
                    if d < px_unit:
                        a = max(0.0, min(1.0, 0.5 - d / px_unit))
                        r = r + (rgb[0] - r) * a
                        g = g + (rgb[1] - g) * a
                        b = b + (rgb[2] - b) * a
            row += bytes((round(r), round(g), round(b), round(255 * cov)))
        rows.append(bytes(row))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b"")


MOBILE_PWA_CSS: str = """/* PhoneCluster offline-first responsive mobile PWA styles */
:root,
[data-theme="dark"],
[data-theme="light"],
[data-theme="contrast"] {
  --panel: var(--surface, #111824);
  --text: var(--fg, #eaf1fb);
}

.pwa-card {
  background: var(--panel);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px;
}

.pwa-card-accent {
  border-left: 3px solid var(--accent);
}

@media (display-mode: standalone) {
  body {
    background: var(--bg);
    color: var(--text);
    padding-top: env(safe-area-inset-top, 0px);
    padding-bottom: env(safe-area-inset-bottom, 0px);
  }
}

@media (max-width: 720px) {
  body {
    background: var(--bg);
    color: var(--text);
    overflow-x: hidden;
  }

  .wrap {
    padding: 10px;
  }

  header.topbar {
    flex-direction: column;
    align-items: stretch;
    gap: 10px;
    background: var(--panel);
    border: 1px solid var(--border);
  }

  nav.tabs {
    display: flex;
    flex-wrap: nowrap;
    overflow-x: auto;
    gap: 6px;
    padding-bottom: 4px;
    -webkit-overflow-scrolling: touch;
  }

  nav.tabs button[role="tab"],
  button,
  input:not([type="checkbox"]):not([type="radio"]),
  select {
    min-height: 44px;
  }

  .pwa-mobile-stack {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 12px;
  }

  .card,
  .pwa-card {
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 12px;
    min-width: 0;
  }

  .card h2,
  .card h3,
  .pwa-card h2,
  .pwa-card h3 {
    color: var(--text);
    font-size: 1rem;
  }

  .card a,
  .pwa-card a {
    color: var(--accent);
  }

  table {
    display: block;
    width: 100%;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    border-color: var(--border);
  }

  th,
  td {
    white-space: nowrap;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
  }

  #shortcuts-modal table {
    display: table;
    overflow-x: visible;
  }

  #shortcuts-modal th,
  #shortcuts-modal td {
    white-space: normal;
  }
}
"""


SERVICE_WORKER_JS: bytes = """/* PhoneCluster offline-safe Service Worker (static shell cache ONLY).
 * Network-only for /api/*, /_pc_auth/*, non-GET requests, CSRF/auth endpoints,
 * and requests with Authorization headers. Never caches telemetry or tokens.
 */
'use strict';

const CACHE_NAME = 'phonecluster-pwa-static-v3';
const OFFLINE_PAGE = '/pwa/offline.html';
const STATIC_ASSETS = [
  '/pwa/offline.html',
  '/pwa/manifest.json',
  '/pwa/icon.svg',
  '/pwa/mobile.css',
  '/pwa/icon-192.png',
  '/pwa/icon-512.png',
  '/pwa/icon-maskable-512.png',
  '/pwa/apple-touch-icon.png'
];

self.addEventListener('install', function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME).then(function (cache) {
      return cache.addAll(STATIC_ASSETS);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

self.addEventListener('activate', function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(
        keys.filter(function (k) { return k !== CACHE_NAME; }).map(function (k) {
          return caches.delete(k);
        })
      );
    }).then(function () {
      return self.clients.claim();
    })
  );
});

function isNetworkOnlyRequest(req, url) {
  if (req.method !== 'GET') {
    return true;
  }
  if (url.origin !== self.location.origin) {
    return true;
  }
  var path = url.pathname;
  if (path === '/api' || path.indexOf('/api/') === 0) {
    return true;
  }
  if (path === '/_pc_auth' || path.indexOf('/_pc_auth/') === 0) {
    return true;
  }
  if (path.indexOf('csrf') !== -1 || path.indexOf('auth') !== -1) {
    return true;
  }
  if (req.headers && (req.headers.has('Authorization') || req.headers.has('X-CSRF-Token'))) {
    return true;
  }
  return STATIC_ASSETS.indexOf(path) === -1;
}

self.addEventListener('fetch', function (event) {
  var req = event.request;
  var url;
  try {
    url = new URL(req.url);
  } catch (_err) {
    return;
  }
  // Opening the app while the Master is out of reach (away without the VPN, Master off): show a
  // friendly page instead of the browser's error. The dashboard itself is never served from cache.
  if (req.mode === 'navigate' && req.method === 'GET' && url.origin === self.location.origin) {
    event.respondWith(
      fetch(req).catch(function () {
        return caches.match(OFFLINE_PAGE).then(function (page) {
          return page || new Response('PhoneCluster: the Master cannot be reached.', {
            status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' }
          });
        });
      })
    );
    return;
  }
  if (isNetworkOnlyRequest(req, url)) {
    return;
  }
  event.respondWith(
    caches.match(req).then(function (cached) {
      if (cached) {
        return cached;
      }
      return fetch(req).then(function (resp) {
        if (resp && resp.ok && resp.type === 'basic') {
          var copy = resp.clone();
          caches.open(CACHE_NAME).then(function (cache) {
            cache.put(req, copy);
          }).catch(function () {});
        }
        return resp;
      });
    })
  );
});
""".encode("utf-8")


OFFLINE_HTML: bytes = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<meta http-equiv="refresh" content="20" />
<meta name="theme-color" content="#0f1012" />
<title>PhoneCluster: can't reach the Master</title>
<style>
  :root { color-scheme: dark light; --bg: #0f1012; --panel: #18191c; --text: #ececef; --muted: #a3a3ad; --accent-fill: #c53d34; }
  @media (prefers-color-scheme: light) { :root { --bg: #f6f6f7; --panel: #ffffff; --text: #17181b; --muted: #5c5d66; } }
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--bg); color: var(--text);
         font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
         padding: env(safe-area-inset-top, 0) 16px env(safe-area-inset-bottom, 0); box-sizing: border-box; }
  main { max-width: 420px; background: var(--panel); border-radius: 16px; padding: 24px; }
  img { width: 56px; height: 56px; }
  h1 { font-size: 1.25rem; margin: 12px 0 8px; }
  p, li { color: var(--muted); }
  ul { padding-left: 1.2em; }
  code { font-family: ui-monospace, Menlo, Consolas, monospace; color: var(--text); }
  a.btn { display: inline-block; margin-top: 8px; background: var(--accent-fill); color: #fff; text-decoration: none;
          padding: 10px 18px; border-radius: 10px; font-weight: 600; }
</style>
</head>
<body>
<main>
  <img src="/pwa/icon.svg" alt="" />
  <h1>Can't reach the Master</h1>
  <p>Your cluster may be fine. This device just can't get to the Master right now.</p>
  <ul>
    <li>Away from home? Turn on your VPN (WireGuard or Tailscale).</li>
    <li>At home? Check you are on the home Wi-Fi.</li>
    <li>Still nothing? Check the Master is powered on. On it, <code>pc remote status</code> shows remote access.</li>
  </ul>
  <a class="btn" href="/">Try again</a>
  <p>Retrying by itself every 20 seconds.</p>
</main>
</body>
</html>
""".encode("utf-8")


PWA_REGISTER_JS: str = (
    "if (window.isSecureContext && 'serviceWorker' in navigator) {\n"
    "  navigator.serviceWorker.register('/pwa/sw.js', { scope: '/' }).catch(function () {});\n"
    "}\n"
)


def build_pwa_head_tags(*, theme_color: str = PWA_THEME_COLOR) -> str:
    """Return offline-safe `<link>` and `<meta>` tags for Dashboard HTML `<head>`."""
    theme = _sanitize_hex_color(theme_color, PWA_THEME_COLOR)
    return (
        f'<link rel="manifest" href="{PWA_MANIFEST_PATH}" />\n'
        f'<link rel="icon" type="image/svg+xml" href="{PWA_ICON_PATH}" />\n'
        f'<link rel="stylesheet" href="{PWA_CSS_PATH}" />\n'
        f'<meta name="theme-color" content="{theme}" />\n'
        '<link rel="apple-touch-icon" href="/pwa/apple-touch-icon.png" />\n'
        '<meta name="apple-mobile-web-app-capable" content="yes" />\n'
        '<meta name="mobile-web-app-capable" content="yes" />\n'
        '<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />\n'
    )


def get_pwa_asset(
    path: str,
    *,
    cluster_name: str = "PhoneCluster",
    theme_color: str = PWA_THEME_COLOR,
    background_color: str = PWA_THEME_COLOR,
) -> tuple[bytes, str, dict[str, str]] | None:
    """Resolve a `/pwa/*` HTTP path to `(body_bytes, content_type, extra_headers)` or `None`."""
    clean_path = str(path or "").split("?", 1)[0]
    if clean_path == PWA_MANIFEST_PATH:
        return (
            build_web_manifest(
                cluster_name=cluster_name,
                theme_color=theme_color,
                background_color=background_color,
            ),
            "application/manifest+json; charset=utf-8",
            {"Cache-Control": "public, max-age=3600"},
        )
    if clean_path == PWA_ICON_PATH:
        return (
            APP_ICON_SVG,
            "image/svg+xml; charset=utf-8",
            {"Cache-Control": "public, max-age=86400"},
        )
    if clean_path in PWA_PNG_ICONS:
        size, shape = PWA_PNG_ICONS[clean_path]
        return (render_icon_png(size, shape), "image/png", {"Cache-Control": "public, max-age=86400"})
    if clean_path == PWA_CSS_PATH:
        return (
            MOBILE_PWA_CSS.encode("utf-8"),
            "text/css; charset=utf-8",
            {"Cache-Control": "public, max-age=3600"},
        )
    if clean_path == PWA_SW_PATH:
        return (
            SERVICE_WORKER_JS,
            "application/javascript; charset=utf-8",
            {"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"},
        )
    if clean_path == PWA_OFFLINE_PATH:
        return (OFFLINE_HTML, "text/html; charset=utf-8", {"Cache-Control": "public, max-age=3600"})
    if clean_path == PWA_REGISTER_PATH:
        return (
            PWA_REGISTER_JS.encode("utf-8"),
            "application/javascript; charset=utf-8",
            {"Cache-Control": "public, max-age=3600"},
        )
    return None
