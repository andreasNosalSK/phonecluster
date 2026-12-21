"""App catalog categories: their order, names and icons, kept in one place.

Every profile has exactly one category, chosen by what the app is for; tags carry the detail. The
dashboard, `pc apps`, compose import, scaffolding and the Homepage export all read this list, so a
new category only needs a line here.

Names from earlier releases still load and are mapped to their new home, so custom profiles and
saved commands keep working. "homelab" and "it" were catch-alls with no single new home: profiles
that still use them land in "other" until they pick a category. Standard library only.
"""

from __future__ import annotations

from typing import Any, NamedTuple, Optional


class Category(NamedTuple):
    id: str
    label: str  # headings, `pc apps` and Homepage groups
    short: str  # dashboard filter button
    icon: str
    about: str  # what belongs here


CATEGORIES: tuple[Category, ...] = (
    Category("media", "Media & Creative", "Media", "🎬",
             "Movies, TV, music, books, photos, downloads, and photo and video editors"),
    Category("files", "Files, Sync & Backup", "Files & Backup", "🗂️",
             "File servers and shares, sync, object storage and backups"),
    Category("notes", "Notes, Wikis & Reading", "Notes & Reading", "📝",
             "Notes, wikis, bookmarks, read-later apps and feed readers"),
    Category("office", "Office & Documents", "Office & Docs", "📄",
             "Office suites, PDF tools, document archives, diagrams and desktops in the browser"),
    Category("home", "Home & Family", "Home & Family", "🏡",
             "Budgets, chores, recipes, inventory, calendars, tasks, family chat and wall displays"),
    Category("smarthome", "Smart Home & IoT", "Smart Home", "💡",
             "Home Assistant, MQTT, Zigbee, ESPHome, cameras and voice assistants"),
    Category("network", "Network & Security", "Network & Security", "🛡️",
             "DNS and ad blocking, HTTPS certificates, passwords, sign-in and network tests"),
    Category("monitoring", "Monitoring & Alerts", "Monitoring", "📈",
             "Uptime and status pages, metrics, logs, dashboards and push notifications"),
    Category("dev", "Developer & Web Tools", "Dev & Web", "🛠️",
             "Code editors, Git and CI, package registries, API and test tools, web hosting"),
    Category("databases", "Databases & Messaging", "Databases", "🗄️",
             "SQL, key-value and time-series databases, admin UIs and message brokers"),
    Category("ai", "Local AI & Search", "Local AI", "🧠",
             "Local LLMs and chat, vector databases, search engines and translation"),
    Category("gaming", "Game Servers", "Game Servers", "🎮",
             "Dedicated game servers, Minecraft, voice chat and LAN party packs"),
    Category("retro", "Emulators & Retro", "Emulators", "🕹️",
             "Console and arcade emulators that run in the browser"),
    Category("printfarm", "3D Printing & Design", "3D Printing", "🖨️",
             "Print farm control, slicers, CAD, model libraries and print-room safety"),
    Category("engineering", "Engineering & Science", "Engineering", "🔬",
             "Embedded and FPGA work, electronics, robotics, simulation and compute workers"),
    Category("other", "Other", "Other", "📦",
             "Anything else; custom profiles land here until they pick a category"),
)

CATEGORY_IDS: tuple[str, ...] = tuple(c.id for c in CATEGORIES)
DEFAULT_CATEGORY = "other"
CUSTOM_LABEL = "Your Custom Profiles"

# Category names from earlier releases and where their profiles live now.
LEGACY_CATEGORIES: dict[str, str] = {
    "homelab": "other",
    "it": "other",
    "embedded": "engineering",
    "mechatronics": "engineering",
    "electrical": "engineering",
    "materials": "engineering",
    "compute": "engineering",
}

_BY_ID = {c.id: c for c in CATEGORIES}


def normalize_category(value: Any) -> Optional[str]:
    """The current id for a category name: old names mapped, empty -> default, unknown -> None."""
    key = str(value or "").strip().lower()
    if not key:
        return DEFAULT_CATEGORY
    if key in _BY_ID:
        return key
    return LEGACY_CATEGORIES.get(key)


def category_label(value: Any) -> str:
    if str(value or "").strip().lower() == "custom":
        return CUSTOM_LABEL
    cat = _BY_ID.get(normalize_category(value) or "")
    return cat.label if cat else str(value or "").strip().title() or _BY_ID[DEFAULT_CATEGORY].label


def legacy_hint(value: Any) -> str:
    """A one-line note when `value` is an old category name, else ''."""
    key = str(value or "").strip().lower()
    new = LEGACY_CATEGORIES.get(key)
    if not new:
        return ""
    if new == DEFAULT_CATEGORY:
        return (f"'{key}' was split into clearer categories: "
                + ", ".join(c for c in CATEGORY_IDS if c != DEFAULT_CATEGORY) + ".")
    return f"'{key}' is now part of '{new}' ({_BY_ID[new].label})."


def categories_for_ui() -> list[dict[str, str]]:
    """The list as plain dicts, in display order (dashboard and JSON output)."""
    return [c._asdict() for c in CATEGORIES]


__all__ = [
    "CATEGORIES", "CATEGORY_IDS", "CUSTOM_LABEL", "Category", "DEFAULT_CATEGORY", "LEGACY_CATEGORIES",
    "categories_for_ui", "category_label", "legacy_hint", "normalize_category",
]
