"""Effective loading of the privacy plugin (release closure) — same file in Pro and Community. A user opencode.jsonc
with its own "plugin" key replaces the shipped list: darkmoon-privacy.ts is then not loaded by OpenCode, the launch
prompt reaches the model untokenised, and nothing limited the campaign (a line in opencode.json proves nothing).

The MCP judges the EFFECT: every user message of a run goes through its pre-model socket when the plugin is loaded.
A run whose root session was created after the server started and for which the socket received nothing since is
refused the tools that open or carry a campaign (dashboard_init_campaign, execute_command, run_workflow, typed tools).
Served as before: plugin loaded; privacy switched off on purpose (DARKMOON_PRIVACY, DARKMOON_PROMPT_TOKENIZE=0); socket
not started; no OpenCode store (manual MCP client); a run older than the server process (restart)."""
import sqlite3
import time

import pytest

from api import json_storage as js
from test_campaign_identity_scenarios import (SESSION_ARG, Store, call, cid_of, env, init, mcp_session, push,  # noqa: F401
                                              refused, titles)

ROOT_A, SUB_A, ROOT_B = "ses_pp000001rootAAAAAAAAAAAA", "ses_pp000002subAAAAAAAAAAAAA", "ses_pp000003rootBBBBBBBBBBBB"


@pytest.fixture
def gate(env):
    """The server as it runs in the container: privacy on, pre-model socket up, started a while ago."""
    env.mp.setattr(env.srv, "PRIVACY_ENABLED", True)
    env.mp.setattr(env.srv, "_privacy_socket_up", [True])
    env.mp.setattr(env.srv, "_privacy_plugin_last_seen_ms", [None])
    env.mp.setattr(env.srv, "_mcp_started_ms", time.time() * 1000 - 3600_000)
    env.mp.delenv("DARKMOON_PROMPT_TOKENIZE", raising=False)
    return env


def plugin_posts(e, text="TARGET: https://a.example", session=None, parent=None, agent="pentest"):
    """What darkmoon-privacy.ts does for a user message (chat.message) when it is loaded."""
    kw = {} if session is None or parent is None else {"parent": parent}
    return e.srv._privacy_socket_tokenize(text, None, **kw)


def keyless_init(e, host="a.example"):
    return call(e, None, "dashboard_init_campaign", session_id=mcp_session(e), target_host=host, target_ip=host)


def not_active(res):
    return refused(res) and e_msg(res).startswith("privacy gateway not active for this run")


def e_msg(res):
    return str(res.get("error") or "")


# ------------------------------------------------------------------------------------------------ refused (was served)

def test_pp_run_without_the_privacy_plugin_cannot_open_a_campaign(gate):
    oc = Store(gate.dir / "opencode.db")
    a = oc.session(ROOT_A)                                          # an OpenCode run starts; nothing reaches the socket
    res = init(gate, a, "a.example") if SESSION_ARG else keyless_init(gate)
    assert not_active(res) and "darkmoon-privacy.ts" in e_msg(res) and "DARKMOON_PROMPT_TOKENIZE=0" in e_msg(res)
    assert js.load_campaigns() == []
    assert not_active(keyless_init(gate))                           # nor a call without session (run-context absent too)


def test_pp_execution_tools_are_refused_before_anything_runs(gate):
    oc = Store(gate.dir / "opencode.db")
    a = oc.session(ROOT_A)
    gate.mp.setattr(gate.srv.executor, "execute", lambda *x, **k: pytest.fail("a command reached the toolbox"))
    assert not_active(call(gate, a, "execute_command", command="id"))
    assert not_active(call(gate, a, "run_workflow", workflow_name="port_scan", method_name="execute", params={"target": "a.example"}))


def test_pp_a_previous_run_with_the_plugin_does_not_vouch_for_the_next_one(gate):
    oc = Store(gate.dir / "opencode.db")
    a = oc.session(ROOT_A)
    time.sleep(0.02)
    plugin_posts(gate, session=a, parent="")
    cida = cid_of(init(gate, a, "a.example") if SESSION_ARG else keyless_init(gate))
    time.sleep(0.02)
    b = oc.session(ROOT_B)                                          # the plugin list was replaced before this run
    res = init(gate, b, "b.example") if SESSION_ARG else keyless_init(gate, "b.example")
    assert not_active(res) and [c["id"] for c in js.load_campaigns()] == [cida]


def test_pp_the_refusal_is_logged(gate, caplog):
    import logging
    from api import run_context as rc
    oc = Store(gate.dir / "opencode.db")
    oc.session(ROOT_A)
    caplog.set_level(logging.WARNING, logger=rc.LOGGER)
    assert not_active(keyless_init(gate))
    assert any("privacy-plugin absent tool=dashboard_init_campaign" in r.getMessage() and ROOT_A in r.getMessage()
               for r in caplog.records)


# ------------------------------------------------------------------------------------------------ served

def test_pp_run_with_the_plugin_loaded_is_served(gate):
    oc = Store(gate.dir / "opencode.db")
    a = oc.session(ROOT_A)
    sub = oc.session(SUB_A, parent=a, agent="php")
    time.sleep(0.02)
    plugin_posts(gate, session=a, parent="")
    cida = cid_of(init(gate, a, "a.example") if SESSION_ARG else keyless_init(gate))
    assert not push(gate, sub, cida, "from-sub-agent").get("error") and titles(cida) == ["from-sub-agent"]
    assert cid_of(init(gate, sub, "a.example") if SESSION_ARG else keyless_init(gate)) == cida   # a sub-agent of that run


def test_pp_the_re_tokenisation_before_a_provider_request_counts(gate):
    oc = Store(gate.dir / "opencode.db")
    a = oc.session(ROOT_A)
    time.sleep(0.02)
    plugin_posts(gate)                                               # messages.transform: no agent, no session
    assert not refused(init(gate, a, "a.example") if SESSION_ARG else keyless_init(gate))


def test_pp_writes_of_an_open_campaign_are_not_gated(gate):
    oc = Store(gate.dir / "opencode.db")
    a = oc.session(ROOT_A)
    time.sleep(0.02)
    plugin_posts(gate, session=a, parent="")
    cida = cid_of(init(gate, a, "a.example") if SESSION_ARG else keyless_init(gate))
    gate.mp.setattr(gate.srv, "_privacy_plugin_last_seen_ms", [None])     # as after a restart of the MCP
    assert not push(gate, a, cida, "still-recorded").get("error")


@pytest.mark.parametrize("mode", ["privacy-off", "tokenize-0", "tokenize-off", "socket-down", "run-older-than-the-server"])
def test_pp_supported_modes_are_served_as_before(gate, mode):
    oc = Store(gate.dir / "opencode.db")
    a = oc.session(ROOT_A)
    if mode == "privacy-off":
        gate.mp.setattr(gate.srv, "PRIVACY_ENABLED", False)
    elif mode.startswith("tokenize-"):
        gate.mp.setenv("DARKMOON_PROMPT_TOKENIZE", mode.split("-", 1)[1])
    elif mode == "socket-down":
        gate.mp.setattr(gate.srv, "_privacy_socket_up", [False])
    else:
        gate.mp.setattr(gate.srv, "_mcp_started_ms", time.time() * 1000 + 60_000)   # the MCP restarted after the run began
    assert not refused(init(gate, a, "a.example") if SESSION_ARG else keyless_init(gate))


def test_pp_client_without_an_opencode_store_is_served(gate):
    assert not refused(keyless_init(gate, "manual.example"))        # manual MCP client: nothing to judge


def test_pp_store_without_creation_times_is_not_judged(gate):
    conn = sqlite3.connect(str(gate.dir / "opencode.db"))
    conn.execute("CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, time_updated INTEGER)")
    conn.execute("INSERT INTO session VALUES (?, NULL, ?)", (ROOT_A, int(time.time() * 1000)))
    conn.commit()
    conn.close()
    assert not refused(keyless_init(gate))
