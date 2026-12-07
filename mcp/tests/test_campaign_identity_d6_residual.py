"""Kept from the D6 residual tests after the simplification (the D6 keyless refusals on an undated or idle session
store were reverted). These tests protect what stays: identified calls and inits are never restricted, and the
keyless path stays served without a store, with a single root, for successive runs on an undated store and when the
latest root is idle without a campaign. Same file in Pro and Community; test bodies unchanged."""

import sqlite3
import pytest
from api import run_context as rc
from test_campaign_identity_scenarios import (SESSION_ARG, Store, cid_of, env, finalize, init, push, titles)  # noqa: F401
from test_campaign_identity_d6 import keyless_init, keyless_push, works
from test_campaign_identity_d6_writes import silent_for

A, A1, B = "ses_d6r00001rootAAAAAAAAAAAA", "ses_d6r00002subAAAAAAAAAAAAA", "ses_d6r00003rootBBBBBBBBBBBB"


def undated_store(path, *sessions):
    """An older-format store: no ``time_updated``. ``sessions`` = (id, parent or None), created in that order."""
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE IF NOT EXISTS session (id TEXT PRIMARY KEY, parent_id TEXT, time_created INTEGER)")
    n = conn.execute("SELECT COUNT(*) FROM session").fetchone()[0]
    conn.executemany("INSERT INTO session VALUES (?, ?, ?)", [(s, p, n + i + 1) for i, (s, p) in enumerate(sessions)])
    conn.commit()
    conn.close()


def test_d6r_undated_store_successive_runs_and_a_single_root_are_served(env):
    p = env.dir / "opencode.db"
    undated_store(p, (A, None), (A1, A))
    cida = cid_of(keyless_init(env, "a.example"))                       # one root (and its sub-agent): served
    assert not keyless_push(env, cida, "run-a-1").get("error")
    undated_store(p, (B, None))                                         # the next run: A has a campaign
    cidb = cid_of(keyless_init(env, "b.example"))
    assert cidb != cida and not keyless_push(env, cidb, "run-b-1").get("error")
    assert finalize(env, None, cidb).get("status") == "completed"
    assert titles(cida) == ["run-a-1"] and titles(cidb) == ["run-b-1"]


def test_d6r_idle_latest_root_without_campaign_does_not_restrict(env):
    """The latest root is silent but has no campaign: there is nothing of another run to hand, the init is served."""
    oc = Store(env.dir / "opencode.db")
    a = oc.session(A)
    cida = cid_of(keyless_init(env, "a.example"))
    assert finalize(env, None, cida).get("status") == "completed"
    b = oc.session(B)                                                   # a session that never opened a campaign
    silent_for(oc, b, rc.ACTIVE_WINDOW_MS / 1000 + 60)
    silent_for(oc, a, rc.ACTIVE_WINDOW_MS / 1000 + 60)
    works(oc, a)
    cid2 = cid_of(keyless_init(env, "a2.example"))
    assert cid2 != cida and not keyless_push(env, cid2, "run-a-2").get("error")


def test_d6r_no_store_at_all_is_served_as_before(env):
    """A manual MCP client (no OpenCode store): one campaign per MCP process, as in every previous version."""
    cid = cid_of(keyless_init(env, "manual.example"))
    assert cid_of(keyless_init(env, "manual.example")) == cid
    assert not keyless_push(env, cid, "manual-1").get("error") and finalize(env, None, cid).get("status") == "completed"


@pytest.mark.skipif(not SESSION_ARG, reason="the run identification plugin is not shipped")
def test_d6r_identified_calls_are_not_restricted(env):
    """Plugin loaded: neither rule is reached, on an undated store nor with an idle latest root."""
    p = env.dir / "opencode.db"
    undated_store(p, (A, None), (A1, A), (B, None))
    cida, cidb = cid_of(init(env, A, "a.example")), cid_of(init(env, B, "b.example"))
    assert cida != cidb and cid_of(init(env, A1, "a.example")) == cida
    assert not push(env, A1, cida, "run-a").get("error") and not push(env, B, cidb, "run-b").get("error")
    assert titles(cida) == ["run-a"] and titles(cidb) == ["run-b"]


@pytest.mark.skipif(not SESSION_ARG, reason="the run identification plugin is not shipped")
def test_d6r_identified_init_with_an_idle_latest_root_is_served(env):
    oc = Store(env.dir / "opencode.db")
    a = oc.session(A)
    a1 = oc.session(A1, parent=a, agent="php")
    cida = cid_of(init(env, a, "a.example"))
    b = oc.session(B)
    cidb = cid_of(init(env, b, "b.example"))
    silent_for(oc, b, rc.ACTIVE_WINDOW_MS / 1000 + 60)
    works(oc, a1)
    assert cid_of(init(env, a1, "a.example")) == cida and cidb != cida
