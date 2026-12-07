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

import json
import re

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{3}(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{5})?$")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

PWA_MANIFEST_PATH = "/pwa/manifest.json"
PWA_ICON_PATH = "/pwa/icon.svg"
PWA_CSS_PATH = "/pwa/mobile.css"
PWA_SW_PATH = "/pwa/sw.js"
PWA_REGISTER_PATH = "/pwa/register.js"

PWA_STATIC_CACHE_PATHS: tuple[str, ...] = (
    PWA_MANIFEST_PATH,
    PWA_ICON_PATH,
    PWA_CSS_PATH,
)

PWA_ROUTES: tuple[str, ...] = (
    PWA_MANIFEST_PATH,
    PWA_ICON_PATH,
    PWA_CSS_PATH,
    PWA_SW_PATH,
    PWA_REGISTER_PATH,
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
    theme_color: str = "#0b111c",
    background_color: str = "#0b111c",
) -> bytes:
    """Build a valid offline `application/manifest+json` payload referencing `/pwa/icon.svg`."""
    name = _sanitize_cluster_name(cluster_name)
    short_name = name if len(name) <= 16 else name[:15].rstrip() + "."
    theme = _sanitize_hex_color(theme_color, "#0b111c")
    bg = _sanitize_hex_color(background_color, "#0b111c")

    manifest = {
        "name": name,
        "short_name": short_name,
        "description": "PhoneCluster offline-first LAN cluster control center",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "any",
        "background_color": bg,
        "theme_color": theme,
        "icons": [
            {
                "src": PWA_ICON_PATH,
                "sizes": "any",
                "type": "image/svg+xml",
                "purpose": "any maskable",
            }
        ],
    }
    return (json.dumps(manifest, indent=2, ensure_ascii=True) + "\n").encode("utf-8")


APP_ICON_SVG: bytes = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128" '
    'role="img" aria-label="PhoneCluster">\n'
    "  <defs>\n"
    '    <linearGradient id="pc-grad" x1="0" y1="0" x2="1" y2="1">\n'
    '      <stop offset="0%" stop-color="#58a6ff"/>\n'
    '      <stop offset="100%" stop-color="#a371f7"/>\n'
    "    </linearGradient>\n"
    "  </defs>\n"
    '  <rect x="4" y="4" width="120" height="120" rx="28" fill="#0b111c" stroke="#263348" stroke-width="4"/>\n'
    '  <line x1="42" y1="48" x2="86" y2="48" stroke="url(#pc-grad)" stroke-width="5" stroke-linecap="round"/>\n'
    '  <line x1="42" y1="80" x2="86" y2="80" stroke="url(#pc-grad)" stroke-width="5" stroke-linecap="round"/>\n'
    '  <line x1="42" y1="48" x2="86" y2="80" stroke="#58a6ff" stroke-width="3" stroke-opacity="0.7"/>\n'
    '  <rect x="24" y="26" width="28" height="44" rx="6" fill="#111824" stroke="url(#pc-grad)" stroke-width="4"/>\n'
    '  <circle cx="38" cy="61" r="2.5" fill="#58a6ff"/>\n'
    '  <rect x="76" y="26" width="28" height="44" rx="6" fill="#111824" stroke="url(#pc-grad)" stroke-width="4"/>\n'
    '  <circle cx="90" cy="61" r="2.5" fill="#a371f7"/>\n'
    '  <rect x="50" y="60" width="28" height="44" rx="6" fill="#111824" stroke="#3fb950" stroke-width="4"/>\n'
    '  <circle cx="64" cy="95" r="2.5" fill="#3fb950"/>\n'
    "</svg>\n"
).encode("utf-8")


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
  input,
  select {
    min-height: 44px;
  }

  .cards,
  .grid,
  .node-grid,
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
}
"""


SERVICE_WORKER_JS: bytes = """/* PhoneCluster offline-safe Service Worker (static shell cache ONLY).
 * Network-only for /api/*, /_pc_auth/*, non-GET requests, CSRF/auth endpoints,
 * and requests with Authorization headers. Never caches telemetry or tokens.
 */
'use strict';

const CACHE_NAME = 'phonecluster-pwa-static-v1';
const STATIC_ASSETS = [
  '/pwa/manifest.json',
  '/pwa/icon.svg',
  '/pwa/mobile.css'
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


PWA_REGISTER_JS: str = (
    "if (window.isSecureContext && 'serviceWorker' in navigator) {\n"
    "  navigator.serviceWorker.register('/pwa/sw.js', { scope: '/' }).catch(function () {});\n"
    "}\n"
)


def build_pwa_head_tags(*, theme_color: str = "#0b111c") -> str:
    """Return offline-safe `<link>` and `<meta>` tags for Dashboard HTML `<head>`."""
    theme = _sanitize_hex_color(theme_color, "#0b111c")
    return (
        f'<link rel="manifest" href="{PWA_MANIFEST_PATH}" />\n'
        f'<link rel="icon" type="image/svg+xml" href="{PWA_ICON_PATH}" />\n'
        f'<link rel="stylesheet" href="{PWA_CSS_PATH}" />\n'
        f'<meta name="theme-color" content="{theme}" />\n'
        '<meta name="apple-mobile-web-app-capable" content="yes" />\n'
    )


def get_pwa_asset(
    path: str,
    *,
    cluster_name: str = "PhoneCluster",
    theme_color: str = "#0b111c",
    background_color: str = "#0b111c",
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
    if clean_path == PWA_REGISTER_PATH:
        return (
            PWA_REGISTER_JS.encode("utf-8"),
            "application/javascript; charset=utf-8",
            {"Cache-Control": "public, max-age=3600"},
        )
    return None
