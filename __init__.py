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
# Dynamic per-call env injection (tool)
# ---------------------------------------------------------------------------

_TOOL_MAX_OUTPUT = 10000
_TOOL_MAX_TIMEOUT = 300


def _resolve_run_env(names) -> tuple:
    """Resolve each name from env first, then the pass store. Returns (env, missing)."""
    from .source import run_secret_cli, _audit_profile  # lazy: avoids cycles

    env, missing = {}, []
    pass_bin = shutil.which("pass") or ""
    for name in names:
        if os.environ.get(name):
            continue  # already injected: nothing to resolve
        resolved = None
        for path in ("shared/" + name, _audit_profile(Path(".")) + "/" + name):
            try:
                proc = run_secret_cli([pass_bin, "show", "--", path],
                                      allow_env=["GNUPGHOME", "GPG_AGENT_INFO",
                                                 "DBUS_SESSION_BUS_ADDRESS"], timeout=10)
            except RuntimeError:
                continue
            if proc.returncode == 0 and (proc.stdout or "").strip():
                resolved = proc.stdout.strip()
                break
        if resolved:
            env[name] = resolved
        else:
            missing.append(name)
    return env, missing


def _audit_home():
    """Hermes home for audit attribution (HERMES_HOME is set in the runtime env)."""
    return Path(os.environ.get("HERMES_HOME") or Path.home() / ".hermes")


def _pass_run_env(names=None, command=None, timeout=120, **_kwargs):
    """Run `command` with `names` resolved into its env for THIS call only."""
    import subprocess as _subprocess
    from .source import _audit, _audit_profile  # lazy: avoids cycles

    if not isinstance(names, list) or not names or \
            not all(isinstance(n, str) and n and n.replace("_", "").isalnum() for n in names):
        return {"error": "names must be a non-empty list of UPPER_SNAKE env names"}
    if not isinstance(command, list) or not command or \
            not all(isinstance(a, str) for a in command):
        return {"error": "command must be a non-empty list of strings (no shell string)"}
    try:
        timeout = max(1, min(int(timeout), _TOOL_MAX_TIMEOUT))
    except (TypeError, ValueError):
        timeout = 120

    env, missing = _resolve_run_env(names)
    if missing:
        return {"error": "unresolved secrets (not in env, not in pass store): "
                + ", ".join(missing)
                + " — add them to the store as shared/<NAME> or to terminal.env_passthrough"}
    run_env = dict(os.environ)
    run_env.update(env)
    try:
        proc = _subprocess.run(command, env=run_env, capture_output=True, text=True,
                               timeout=timeout)
    except _subprocess.TimeoutExpired:
        return {"error": f"timed out after {timeout}s"}
    except FileNotFoundError:
        return {"error": f"command not found: {command[0]}"}
    except Exception as exc:  # noqa: BLE001 — tool contract: return, never raise
        return {"error": f"failed to run {command[0]}: {exc}"}
    _audit(_audit_home(), "pass_run_env", names=list(env))
    return {"returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:_TOOL_MAX_OUTPUT],
            "stderr": (proc.stderr or "")[:_TOOL_MAX_OUTPUT]}


_PASS_RUN_ENV_SCHEMA = {
    "type": "object",
    "parameters": {
        "type": "object",
        "properties": {
            "names": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Env var names (UPPER_SNAKE) to resolve into the command's environment. Already-injected names are passed through unchanged; others resolve live from the pass store (shared/<NAME>, then <profile>/<NAME>).",
            },
            "command": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Command as an argv list (no shell string), e.g. [\"python3\", \"script.py\"].",
            },
            "timeout": {
                "type": "integer",
                "description": "Seconds before the command is killed (1-300, default 120).",
                "default": 120,
            },
        },
        "required": ["names", "command"],
    },
}


def register(ctx):
    """Wire both halves.

    The framework re-pulls enabled secret sources immediately after discovery,
    so the source applies through the orchestrator with proper precedence and
    provenance. Gateway hooks go live on registration (no restart).
    """
    ctx.register_secret_source(PassSource())
    ctx.register_system_prompt_section(
        "pass-secrets-resolution",
        _secrets_prompt_note,
    )
    chat._get_setting = ctx.get_config
    chat._store_path = _pass_store_path()
    ctx.register_hook("transform_llm_output", _redact_llm_output, hold_stream=True)
    ctx.register_hook("pre_gateway_dispatch", on_dispatch)
    ctx.register_tool(
        name="pass_run_env",
        toolset="pass-secrets",
        schema=_PASS_RUN_ENV_SCHEMA,
        handler=_pass_run_env,
        description="Run a command with specific secrets injected into its environment for this call only (dynamic per-call env injection).",
        emoji="🔑",
    )


def _pass_store_path():
    """secrets.pass.store_path, so /secret writes to the store the source reads."""
    try:
        from hermes_cli.config import load_config
        cfg = (load_config() or {}).get("secrets", {}).get("pass", {}) or {}
        return cfg.get("store_path") if isinstance(cfg, dict) else None
    except Exception:  # noqa: BLE001 — fall back to pass' own default store
        return None
