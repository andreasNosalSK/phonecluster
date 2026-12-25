"""Master-generated credentials for catalog apps (MQTT, Redis, code-server, Grafana, ...).

App and stack profiles never ship a shared default password. Instead, an env value can be a
placeholder that names a secret label, as the whole value or inside a connection string::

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
env files, and ``mosquitto_passwd`` input without any escaping.

An app that needs a fixed token shape names a format after the label, for example
``{{secret:ntfy-alerts-token:ntfy-token}}`` -> ``tk_`` + the first 29 characters of that label's value
(ntfy access tokens are exactly 32 characters), ``:sk-key`` gives ``sk-`` + the value, and
``:strong`` gives ``Pc1-`` + the value for apps that insist on capitals and symbols.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Callable, Mapping
from typing import Any

# `{{secret:<label>}}` or `{{secret:<label>:<format>}}`; see SECRET_FORMATS.
SECRET_REF_RE = re.compile(r"^\{\{secret:([a-z0-9][a-z0-9._-]{0,63}(?::(?:ntfy-token|sk-key|strong))?)\}\}$")
# The same placeholder inside a longer value, for connection strings: postgres://app:{{secret:db}}@host/app
_SECRET_IN_TEXT_RE = re.compile(SECRET_REF_RE.pattern.strip("^$"))
# Publicly known defaults that older profiles (and copies of them in apps/custom/) shipped.
LEGACY_DEFAULT_PASSWORDS = frozenset({"change-me-phonecluster"})
APP_SECRET_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")
_USERNAME_KEY_RE = re.compile(r"(?:^|_)(?:USER|USERNAME|USER_NAME|SUPERUSER_NAME|EMAIL)$")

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


# Token shapes some apps require, applied to the label's 32-hex value.
SECRET_FORMATS: dict[str, Callable[[str], str]] = {
    "ntfy-token": lambda raw: "tk_" + raw[:29],
    # OpenAI-style keys (LiteLLM refuses a master key without the `sk-` prefix)
    "sk-key": lambda raw: "sk-" + raw,
    # Apps that refuse a password without a capital letter and a symbol (OpenObserve)
    "strong": lambda raw: "Pc1-" + raw,
}


def derive_secret_value(key: str, ref: str) -> str:
    """Derive the value of a placeholder reference: `<label>` or `<label>:<format>`."""
    label, _, fmt = ref.partition(":")
    raw = derive_app_secret(key, label)
    return SECRET_FORMATS[fmt](raw) if fmt else raw


def secret_label_for(app_name: str, env_key: str, value: Any) -> str | None:
    """Return the secret reference (`<label>` or `<label>:<format>`) of an env value, or None for a literal."""
    if not isinstance(value, str):
        return None
    match = SECRET_REF_RE.fullmatch(value)
    if match:
        return match.group(1)
    if value in LEGACY_DEFAULT_PASSWORDS:
        return f"{app_name}.{env_key.lower()}"
    return None


def is_generated_ref(value: str) -> bool:
    """True when `value` is a placeholder, or a connection string whose only password is one.

    Such a value can be stored and shown: it names a generated login without containing it."""
    if SECRET_REF_RE.fullmatch(value):
        return True
    rest = _SECRET_IN_TEXT_RE.sub("", value)
    return rest != value and "://" in rest and not re.search(r"://[^/@\s]*:[^/@\s]+@", rest)


def is_unresolved_secret_ref(value: Any) -> bool:
    """True when `value` is still a placeholder (e.g. it reached a worker without resolution)."""
    return isinstance(value, str) and (bool(_SECRET_IN_TEXT_RE.search(value)) or value in LEGACY_DEFAULT_PASSWORDS)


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
    texts = [k for k, v in env.items() if k not in refs and isinstance(v, str) and _SECRET_IN_TEXT_RE.search(v)]
    resolved = dict(env)
    if not refs and not texts:
        return resolved, []
    key = key_provider()
    for env_key in texts:
        resolved[env_key] = _SECRET_IN_TEXT_RE.sub(lambda m: derive_secret_value(key, m.group(1)), env[env_key])
    for env_key, ref in refs.items():
        resolved[env_key] = derive_secret_value(key, ref)
    return resolved, sorted([*refs, *texts])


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


def _looks_like_username(value: str) -> bool:
    """A literal user name (not a placeholder, nor a command-line template such as FRESHRSS_USER)."""
    return bool(value) and not value.startswith("{{") and "$" not in value and not any(c.isspace() for c in value)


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
            out[env_key] = derive_secret_value(key, refs[env_key])
        elif _USERNAME_KEY_RE.search(env_key) and _looks_like_username(value):
            out[env_key] = value
    return out


# Bundled services whose write API requires `APP_API_TOKEN`: app name -> secret label of that token.
BUNDLED_APP_TOKEN_LABELS: dict[str, str] = {
    "air-quality-ai-guardian": "air-quality-hub",
    "canbus-automotive-lab": "canbus-automotive-lab",
    "printfarm-ai-node": "printfarm-ai-node",
    "printfarm-ai-watcher": "printfarm-ai-watcher",
    "printfarm-hub": "printfarm-hub",
    "vibration-fft-analyzer": "vibration-fft-analyzer",
}


def app_tokens_env(key: str) -> dict[str, str]:
    """`PHONECLUSTER_APP_TOKENS` JSON for jobs that call the bundled services' write APIs.

    Injected only when a job is dispatched (never into the dashboard's public `/api/services`).
    """
    if not key:
        return {}
    tokens = {app: derive_app_secret(key, label) for app, label in sorted(BUNDLED_APP_TOKEN_LABELS.items())}
    return {"PHONECLUSTER_APP_TOKENS": json.dumps(tokens, separators=(",", ":"), sort_keys=True)}


def mqtt_client_env(key: str) -> dict[str, str]:
    """Credentials injected into jobs so they can publish to the cluster's authenticated broker."""
    if not key:
        return {}
    return {
        "PHONECLUSTER_MQTT_USERNAME": MQTT_USERNAME,
        "PHONECLUSTER_MQTT_PASSWORD": derive_app_secret(key, MQTT_SECRET_LABEL),
    }
