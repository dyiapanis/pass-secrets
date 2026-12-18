"""pass (password-store) plugin for Hermes — one plugin, two capabilities.

    source.py   resolves the GPG store into environment variables at process
                startup (the SecretSource contract: "you fetch; the orchestrator
                applies"). Nothing here ever sees chat traffic.

    chat.py     the `/secret` command: stores a secret from chat straight into the
                store via `pass insert`. The `pre_gateway_dispatch` hook fires at
                ingress, before auth and before any session exists, and returns
                "skip" — the value never reaches the agent loop or state.db.
                Only senders in `chat_allowed_users` may store (empty = off).

They share the store on disk and nothing else: the source reads, the chat lane
writes, and neither goes through the other.

Config in config.yaml:
    secrets:
      sources: [pass]
      pass:
        enabled: true
        store_path: ~/.password-store
        subdirs: [shared, work]
    plugins:
      entries:
        pass-secrets:
          settings:
            chat_allowed_users: ["telegram:123456789"]   # who may use /secret
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Dict

from . import chat
from .chat import on_dispatch
from .source import PassSource, _secrets_prompt_note

# Resolved secret values (name -> plaintext) the source fetched this process.
# transform_llm_output scrubs any of these out of replies before they are
# persisted or delivered. Values shorter than _MIN_REDACT_LEN are skipped:
# a short string is too likely to false-positive in normal prose.
_SECRET_VALUES: Dict[str, str] = {}
_MIN_REDACT_LEN = 8


def _record_secrets(secrets: Dict[str, str]) -> None:
    for name, value in (secrets or {}).items():
        if isinstance(value, str) and len(value) >= _MIN_REDACT_LEN:
            _SECRET_VALUES[name] = value


def _redact_values(text: str, values=None) -> str:
    """Replace any resolved secret value with [REDACTED:<NAME>] (exact substring)."""
    values = _SECRET_VALUES if values is None else values
    for name, value in values.items():
        if value in text:
            text = text.replace(value, "[REDACTED:" + name + "]")
    return text


def _redact_llm_output(response_text=None, **_kwargs):
    if not response_text or not _SECRET_VALUES:
        return None
    out = _redact_values(response_text)
    return out if out != response_text else None


# ---------------------------------------------------------------------------
# Per-chat-call settings / store path resolution
# ---------------------------------------------------------------------------


def _plugin_setting(key: str, default=None):
    """Read ``plugins.entries.pass-secrets.settings.<key>`` for the current profile.

    ``register()`` is called once per profile load, so a bound ``ctx.get_config``
    would leave the last-loaded profile owning a module-global. This reads the
    effective config again on every call, which Hermes resolves for the
    currently-running profile.
    """
    from hermes_cli.config import load_config_readonly
    from hermes_cli.plugins_state import (
        _nested_plugin_value, _plugin_relative_segments, _plugin_settings_entry)
    entry = _plugin_settings_entry(load_config_readonly(), "pass-secrets")
    if entry is None:
        return default
    segments = _plugin_relative_segments(key)
    return _nested_plugin_value(entry.get("settings") or {}, segments, default)


def _store_path():
    """``secrets.pass.store_path`` for the currently-running profile, or ``None``."""
    try:
        from hermes_cli.config import load_config_readonly
        cfg = load_config_readonly().get("secrets", {}).get("pass", {}) or {}
        return cfg.get("store_path") if isinstance(cfg, dict) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Plugin registration
# ---------------------------------------------------------------------------


def register(ctx):
    """Wire the secret source and chat lane.

    The framework re-pulls enabled secret sources immediately after discovery,
    so the source applies through the orchestrator with proper precedence and
    provenance. Gateway hooks go live on registration (no restart).
    """
    ctx.register_secret_source(PassSource())
    ctx.register_system_prompt_section(
        "pass-secrets-resolution",
        _secrets_prompt_note,
    )
    chat._get_setting = _plugin_setting
    chat._store_path = _store_path
    ctx.register_hook("transform_llm_output", _redact_llm_output, hold_stream=True)
    ctx.register_hook("pre_gateway_dispatch", on_dispatch)
