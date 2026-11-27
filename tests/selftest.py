#!/usr/bin/env python3
"""Self-check for pass-secrets — runs from a checkout, no Hermes install needed.

    python3 tests/selftest.py

Covers registration wiring, the source contract against the local pass store
(skipped when no store is present), and the !secret chat lane's parsing rules.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))

spec = importlib.util.spec_from_file_location(
    "ps_self", HERE / "__init__.py", submodule_search_locations=[str(HERE)]
)
assert spec is not None and spec.loader is not None
m = importlib.util.module_from_spec(spec)
m.__package__ = "ps_self"
m.__path__ = [str(HERE)]
sys.modules["ps_self"] = m
spec.loader.exec_module(m)
chat = m.chat


def check_registration() -> None:
    """register() wires the source, the prompt note and the dispatch hook."""
    calls = []

    class Ctx:
        def register_secret_source(self, source):
            calls.append(("source", source.name))

        def register_system_prompt_section(self, index, fn):
            calls.append(("prompt", index))

        def register_tool(self, name, toolset, schema, handler, **_kwargs):
            calls.append(("tool", name))

        def register_hook(self, name, cb, **_kwargs):
            calls.append(("hook", name, cb.__name__))

        def get_config(self, key, default=None):
            return default

    m.register(Ctx())
    assert calls == [
        ("source", "pass"),
        ("prompt", "pass-secrets-resolution"),
        ("hook", "transform_llm_output", "_redact_llm_output"),
        ("hook", "pre_gateway_dispatch", "on_dispatch"),
        ("tool", "pass_run_env"),
    ], calls
    print("  PASS  registration")


def check_redaction() -> None:
    """transform_llm_output scrubs recorded values, skips short values, no-ops clean."""
    m._SECRET_VALUES.clear()
    assert m._redact_llm_output(response_text="hello world") is None  # nothing recorded
    m._record_secrets({"TOKEN_A": "s3cr3t-value-xyz", "SHORT": "abc", "NONSTR": 123})
    assert set(m._SECRET_VALUES) == {"TOKEN_A"}  # short / non-string skipped
    out = m._redact_llm_output(response_text="key is s3cr3t-value-xyz please rotate")
    assert out == "key is [REDACTED:TOKEN_A] please rotate", out
    assert m._redact_llm_output(response_text="nothing here") is None
    assert m._redact_llm_output(response_text="") is None
    assert m._redact_values("multi s3cr3t-value-xyz and s3cr3t-value-xyz", m._SECRET_VALUES) == \
        "multi [REDACTED:TOKEN_A] and [REDACTED:TOKEN_A]"
    m._SECRET_VALUES.clear()
    print("  PASS  redaction")


def check_source() -> None:
    """The source returns {ENV_VAR: value} and never raises."""
    if not shutil.which("pass"):
        print("  SKIP  source: no pass binary on PATH")
        return
    store = pathlib.Path("~/.password-store").expanduser()
    if not store.is_dir():
        print("  SKIP  source: no pass store at ~/.password-store")
        return
    import tempfile
    home = pathlib.Path(tempfile.mkdtemp())  # audit lines land here, not the real home
    result = m.PassSource().fetch(
        {"store_path": str(store), "subdirs": ["shared"]}, home
    )
    assert result.error is None, result.error
    assert isinstance(result.secrets, dict)
    assert all(k.isupper() for k in result.secrets), "non UPPER_SNAKE key leaked through"
    globals()["_LAST_FETCH_SECRETS"] = result.secrets
    globals()["_AUDIT_HOME"] = home
    assert (home / "plugin-data" / "pass-secrets" / "audit.log").is_file()
    print(f"  PASS  source: {len(result.secrets)} entries under shared/")


def check_audit() -> None:
    """Audit lines: one per fetch, names only, never values."""
    import tempfile

    tmp = pathlib.Path(tempfile.mkdtemp())
    src = sys.modules["ps_self.source"]  # _audit lives in source.py, not __init__
    src._audit(tmp, "resolved", names=["B_TOKEN", "A_KEY"], warnings=1, ms=42)
    src._audit(tmp, "store_missing", error="no store at /x")
    lines = (tmp / "plugin-data" / "pass-secrets" / "audit.log").read_text().splitlines()
    assert len(lines) == 2, lines
    assert "event=resolved" in lines[0] and "entries=2" in lines[0], lines[0]
    assert "warnings=1" in lines[0] and "ms=42" in lines[0], lines[0]
    assert "names=A_KEY,B_TOKEN" in lines[0], lines[0]  # sorted
    assert "event=store_missing" in lines[1] and "error=" in lines[1], lines[1]
    # Live fetch must also have audited (check_source ran first) — and no value may appear.
    audit_home = globals().get("_AUDIT_HOME")
    if audit_home is None:
        print("  SKIP  audit: no source fetch this run")
        return
    live = audit_home / "plugin-data" / "pass-secrets" / "audit.log"
    assert live.is_file(), live
    last = live.read_text().splitlines()[-1]
    assert "event=resolved" in last, last
    if globals().get("_LAST_FETCH_SECRETS"):
        assert not any(v in last for v in _LAST_FETCH_SECRETS.values()), "VALUE LEAKED INTO AUDIT"
    print("  PASS  audit")


def check_prompt_note() -> None:
    """Unattended fail-closed paragraph only in scheduled/single-query sessions."""
    src = sys.modules["ps_self.source"]
    original = (src._unattended_session, src._pass_enabled)
    assert original[0]() is False  # no session context outside Hermes -> attended
    setattr(src, "_pass_enabled", lambda: True)  # config gate is Hermes-side; force on
    attended = src._secrets_prompt_note({})
    setattr(src, "_unattended_session", lambda: True)
    try:
        unatt = src._secrets_prompt_note({})
        assert "fail closed on missing secrets" in unatt, unatt[-200:]
        assert unatt.startswith(attended) and len(unatt) > len(attended), (len(attended), len(unatt))
    finally:
        setattr(src, "_unattended_session", original[0])
        setattr(src, "_pass_enabled", original[1])
    print("  PASS  prompt note")


def check_run_env() -> None:
    """pass_run_env: validation, missing-name fail-fast, live resolution + injection."""
    m._SECRET_VALUES.clear()
    # validation
    r = m._pass_run_env(names=[], command=["true"])
    assert "names must be" in r["error"], r
    r = m._pass_run_env(names=["A"], command="ls -la")  # shell string refused
    assert "command must be" in r["error"], r
    r = m._pass_run_env(names=["A"], command=["ls", 1])  # non-string argv element
    assert "command must be" in r["error"], r
    # missing name fails fast, lists the name, runs nothing
    out = m._pass_run_env(names=["SELFTEST_DEFINITELY_MISSING_XYZ"], command=["true"])
    assert "SELFTEST_DEFINITELY_MISSING_XYZ" in out.get("error", ""), out
    # already-injected name: no pass lookup, value reaches the child env
    os.environ["RUN_ENV_PROBE"] = "probe-value-for-runenv"
    try:
        out = m._pass_run_env(names=["RUN_ENV_PROBE"], command=["python3", "-c",
                              "import os; print(os.environ.get('RUN_ENV_PROBE', ''))"])
        assert out.get("returncode") == 0 and out.get("stdout").strip() == \
            "probe-value-for-runenv", out
        # and it does NOT leak into the audit log
        audit_home = globals().get("_AUDIT_HOME")
        if audit_home is not None:
            log = (audit_home / "plugin-data" / "pass-secrets" / "audit.log")
            text = log.read_text(encoding="utf-8") if log.is_file() else ""
            assert "probe-value-for-runenv" not in text, "VALUE LEAKED INTO AUDIT"
    finally:
        os.environ.pop("RUN_ENV_PROBE", None)
    # live pass-store resolution (needs the real store; skipped when absent)
    secrets = globals().get("_LAST_FETCH_SECRETS")
    if secrets:
        name = sorted(secrets)[0]
        out = m._pass_run_env(names=[name], command=["python3", "-c",
                              "import os,sys; v=os.environ.get(sys.argv[1]);"
                              "print('RESOLVED' if v else 'MISSING')", name])
        assert out.get("returncode") == 0 and "RESOLVED" in out.get("stdout", ""), out
    print("  PASS  run env")


def check_usage() -> None:
    """Usage text is generic and teaches both scopes."""
    text = chat._run("!secret")
    assert "!secret <name> <value>" in text, text
    assert "!secret shared/MY_API_KEY" in text, text
    assert "!secret agentname/MY_API_KEY" in text, text
    assert "`agentname/` = this agent only" in text, text
    print("  PASS  usage text")


def check_name_rules() -> None:
    """A name must be a path; bare words and traversal are refused."""
    assert chat._valid("shared/KEY")
    assert chat._valid("work/NESTED/KEY")
    for bad in ("get", "", "../etc/passwd", "shared/../x", "breakglass/K", "shared/", "/leading"):
        assert not chat._valid(bad), bad
    assert not chat._is_secret_command("/suggest")
    assert not chat._is_secret_command("!secrets leak")  # prefix must not swallow a longer word
    assert not chat._is_secret_command("!secretx")
    assert chat._is_secret_command("!secret x")
    assert chat._is_secret_command("!secret")
    assert chat._is_secret_command("/secret x")   # alias, where the platform passes it through
    assert not chat._is_secret_command("!secrets leak")
    assert not chat._is_secret_command("!secretx")
    print("  PASS  name rules")


def check_injection_hint() -> None:
    """Non UPPER_SNAKE leaves warn that the value will not become an env var."""
    assert "will not be injected" in chat._run("!secret shared/sc_lower v")
    assert "will not be injected" not in chat._run("!secret shared/SC_UPPER v")
    for name in ("shared/sc_lower", "shared/SC_UPPER"):
        subprocess.run(["pass", "rm", "-f", name], capture_output=True)
    print("  PASS  injection hint")


def _dispatch(user_id, allowed):
    """Run on_dispatch for one !secret message; returns (hook result, reply sent)."""

    class Src:
        platform = "telegram"
        chat_id = "100"
        profile = ""

    Src.user_id = user_id

    class Ev:
        source = Src()
        text = "!secret shared/SELFTEST_ANY v"

    class Adapter:
        sent = None

        async def send(self, _chat_id, text):
            self.sent = text

    adapter = Adapter()

    class Gw:
        adapters = {"telegram": adapter}

    original = (chat._run, chat._get_setting)
    chat._run = lambda _text: "STORED"
    chat._get_setting = lambda key, default=None: allowed if key == "chat_allowed_users" else default
    try:
        result = asyncio.run(chat.on_dispatch(event=Ev(), gateway=Gw()))
    finally:
        chat._run, chat._get_setting = original
    return result, adapter.sent


def check_sender_gate() -> None:
    """The hook runs before Hermes' auth, so only a listed sender may store."""
    result, sent = _dispatch("999", [])
    assert result["action"] == "skip" and sent is None, (result, sent)  # off by default
    result, sent = _dispatch("999", ["telegram:123"])
    assert result["action"] == "skip" and sent is None, (result, sent)  # stranger
    result, sent = _dispatch("123", ["telegram:123"])
    assert result["action"] == "skip" and sent == "STORED", (result, sent)
    print("  PASS  sender gate")


def check_reply_routing() -> None:
    """The reply goes through the router when there is one.

    gateway.adapters only holds the primary profile's adapters; a multiplex
    profile must reply through _delivery_adapter_for or the reply is dropped.
    """
    from types import SimpleNamespace

    primary, mine = object(), object()

    class Routed:
        adapters = {"telegram": primary}

        def _delivery_adapter_for(self, source):
            return mine

    class Plain:
        adapters = {"telegram": primary}

    src = SimpleNamespace(platform="telegram", chat_id="c", user_id="1")
    assert chat._reply_adapter(Routed(), src) is mine
    assert chat._reply_adapter(Plain(), src) is primary
    print("  PASS  reply routing")


def main() -> int:
    check_registration()
    check_redaction()
    check_source()
    check_audit()
    check_prompt_note()
    check_run_env()
    check_usage()
    check_name_rules()
    check_injection_hint()
    check_sender_gate()
    check_reply_routing()
    print("\nALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
