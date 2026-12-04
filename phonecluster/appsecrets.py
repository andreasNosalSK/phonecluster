"""Master-generated credentials for catalog apps (MQTT, Redis, code-server, Grafana, ...).

App and stack profiles never ship a shared default password. Instead, an env value can be a
full-value placeholder that names a secret label::

    "env_defaults": {"PASSWORD": "{{secret:code-server}}"}

At deploy time the Master replaces every placeholder with a value derived from the Master-only
``app_secret_key`` stored in ``cluster.json``::

    HMAC-SHA256(app_secret_key, "phonecluster-app-secret-v1:<label>") -> first 32 hex chars

The same label always yields the same value, so apps that must agree on a credential (the
Mosquitto broker and its MQTT clients all use the label ``mqtt``) get matching values without
the Master storing a password per app. The key is generated on the first deploy that needs it,
never leaves the Master (workers only receive the derived values for the apps they run), and is
independent of ``auth_token``, so ``pc token --rotate`` does not invalidate app logins.

Values are lowercase hex on purpose: they are safe inside shell double quotes, YAML, docker
``-e`` flags, and ``mosquitto_passwd`` arguments without any escaping.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable, Mapping
from typing import Any

SECRET_REF_RE = re.compile(r"^\{\{secret:([a-z0-9][a-z0-9._-]{0,63})\}\}$")
# Publicly known defaults that older profiles (and copies of them in apps/custom/) shipped.
LEGACY_DEFAULT_PASSWORDS = frozenset({"change-me-phonecluster"})
APP_SECRET_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_USERNAME_KEY_RE = re.compile(r"(?:^|_)(?:USER|USERNAME|USER_NAME|SUPERUSER_NAME)$")

MQTT_SECRET_LABEL = "mqtt"
MQTT_USERNAME = "phonecluster"


def generate_app_secret_key() -> str:
    """Return a fresh 256-bit Master-only key for deriving app credentials."""
    return secrets.token_hex(32)


def validate_app_secret_key(raw: Any) -> str:
    """Validate the optional `app_secret_key` config field ("" means not generated yet)."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError("app_secret_key must be a string")
    key = raw.strip()
    if key and not APP_SECRET_KEY_RE.fullmatch(key):
        raise ValueError("app_secret_key must be 32-128 characters of A-Z, a-z, 0-9, '_' or '-'")
    return key


def derive_app_secret(key: str, label: str) -> str:
    """Derive the credential for `label` (deterministic for a given Master key)."""
    if not key:
        raise ValueError("app_secret_key is not set")
    return hmac.new(
        key.encode("utf-8"),
        f"phonecluster-app-secret-v1:{label}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:32]


def secret_label_for(app_name: str, env_key: str, value: Any) -> str | None:
    """Return the secret label an env value refers to, or None for an ordinary literal value."""
    if not isinstance(value, str):
        return None
    match = SECRET_REF_RE.fullmatch(value)
    if match:
        return match.group(1)
    if value in LEGACY_DEFAULT_PASSWORDS:
        return f"{app_name}.{env_key.lower()}"
    return None


def is_unresolved_secret_ref(value: Any) -> bool:
    """True when `value` is still a placeholder (e.g. it reached a worker without resolution)."""
    return isinstance(value, str) and (bool(SECRET_REF_RE.fullmatch(value)) or value in LEGACY_DEFAULT_PASSWORDS)


def collect_secret_refs(app_name: str, env: Mapping[str, Any]) -> dict[str, str]:
    """Map env keys whose values are secret placeholders to their labels."""
    refs: dict[str, str] = {}
    for env_key, value in env.items():
        label = secret_label_for(app_name, str(env_key), value)
        if label is not None:
            refs[str(env_key)] = label
    return refs


def resolve_secret_refs(
    app_name: str,
    env: Mapping[str, str],
    key_provider: Callable[[], str],
) -> tuple[dict[str, str], list[str]]:
    """Replace placeholders in `env` with derived secrets.

    `key_provider` is only called when at least one placeholder exists, so profiles without
    generated credentials never force a Master key to be created. Returns the resolved env and
    the sorted list of env keys that received a generated value.
    """
    refs = collect_secret_refs(app_name, env)
    resolved = dict(env)
    if not refs:
        return resolved, []
    key = key_provider()
    for env_key, label in refs.items():
        resolved[env_key] = derive_app_secret(key, label)
    return resolved, sorted(refs)


def profile_secret_env(profile: Mapping[str, Any]) -> dict[str, str]:
    """Union of `env_defaults` and every adapter `env` block for credential lookups."""
    merged: dict[str, str] = {}
    adapters = profile.get("adapters") if isinstance(profile.get("adapters"), Mapping) else {}
    for ad_cfg in adapters.values():
        ad_env = ad_cfg.get("env") if isinstance(ad_cfg, Mapping) else None
        if isinstance(ad_env, Mapping):
            merged.update({str(k): str(v) for k, v in ad_env.items()})
    env_defaults = profile.get("env_defaults")
    if isinstance(env_defaults, Mapping):
        merged.update({str(k): str(v) for k, v in env_defaults.items()})
    return merged


def describe_app_credentials(profile: Mapping[str, Any], key: str) -> dict[str, str]:
    """Return the generated credentials (plus companion username values) for one app profile."""
    name = str(profile.get("name") or "")
    env = profile_secret_env(profile)
    refs = collect_secret_refs(name, env)
    if not refs:
        return {}
    out: dict[str, str] = {}
    for env_key, value in sorted(env.items()):
        if env_key in refs:
            out[env_key] = derive_app_secret(key, refs[env_key])
        elif _USERNAME_KEY_RE.search(env_key) and value and not value.startswith("{{"):
            out[env_key] = value
    return out


def mqtt_client_env(key: str) -> dict[str, str]:
    """Credentials injected into jobs so they can publish to the cluster's authenticated broker."""
    if not key:
        return {}
    return {
        "PHONECLUSTER_MQTT_USERNAME": MQTT_USERNAME,
        "PHONECLUSTER_MQTT_PASSWORD": derive_app_secret(key, MQTT_SECRET_LABEL),
    }
