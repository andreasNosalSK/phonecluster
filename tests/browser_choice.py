"""Which browser the optional browser checks run in.

PC_BROWSER=firefox or PC_BROWSER=webkit; Chromium when it is not set.
PC_PLAYWRIGHT_BUNDLED=1 uses Playwright's own pinned Chromium instead of a `chromium` on PATH. Firefox and WebKit
are always Playwright's own: it cannot drive the ones a system installs.
"""

from __future__ import annotations

import os
import shutil

BROWSER = os.environ.get("PC_BROWSER") or "chromium"


def launch(driver: object) -> object:
    if BROWSER not in ("chromium", "firefox", "webkit"):
        raise SystemExit(f"PC_BROWSER={BROWSER} is not known. Use chromium, firefox or webkit.")
    own = BROWSER != "chromium" or os.environ.get("PC_PLAYWRIGHT_BUNDLED")
    return getattr(driver, BROWSER).launch(executable_path=None if own else shutil.which("chromium"))
