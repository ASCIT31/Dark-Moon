"""Kept from the D6 tests after the simplification (the D6 layer « keyless calls refused when the caller is ambiguous »
was reverted: behaviour of rc5 before D6). These tests protect what stays: the run identification plugin path
(identified runs are attributed exactly) and the historical keyless path of AN-07 (successive runs without the plugin
are all served, a finished silent root blocks nothing). Same file in Pro and Community; test bodies unchanged."""

import sqlite3
import pytest
from api import json_storage as js
from api import run_context as rc
from test_campaign_identity_scenarios import (SESSION_ARG, Store, call, cid_of, env, finalize, init,  # noqa: F401
                                              mcp_session, push, refused, titles)


def keyless_init(e, host):
    """dashboard_init_campaign as it arrives when the run identification plugin is not loaded: no session."""
    return call(e, None, "dashboard_init_campaign", session_id=mcp_session(e), target_host=host, target_ip=host)


def keyless_push(e, cid, title):
    return call(e, None, "dashboard_push_finding", campaign_id=cid, title=title, severity="high", cvss_score=8.0,
                category="sql_injection", status="confirmed", description="d", endpoint="/" + title,
                discovered_by_agent="php")


def works(oc, sid):
    """OpenCode records activity of ``sid`` now (it rewrites the session row at every step): later than every
    session created so far."""
    c = sqlite3.connect(str(oc.path))
    c.execute("UPDATE session SET time_updated = (SELECT max(max(time_created), max(time_updated)) FROM session) + 1 "
              "WHERE id = ?", (sid,))
    c.commit()
    c.close()


def test_d6_seven_sequential_keyless_runs_are_all_served(env):
    """The AN-07 case: runs launched one after the other without the plugin, each within the 15 min window of the
    previous one. Every run opens, feeds (root and sub-agent), re-inits and finalises its own campaign."""
    oc = Store(env.dir / "opencode.db")
    seen = []
    for i in range(1, 8):
        root = oc.session(f"ses_d64{i:05d}rootRRRRRRRRRRRR")
        res = keyless_init(env, f"r{i}.example")
        assert not refused(res), (i, res)
        cid = cid_of(res)
        assert cid not in seen and cid.endswith(rc.historical_key(root))
        seen.append(cid)
        child = oc.session(f"ses_d64{i:05d}subRRRRRRRRRRRRR", parent=root, agent="php")
        works(oc, child)
        works(oc, root)
        assert not keyless_push(env, cid, f"run-{i}").get("error")
        assert cid_of(keyless_init(env, f"r{i}.example")) == cid          # a retried init: same campaign
        assert finalize(env, None, cid).get("status") == "completed"
        works(oc, root)                                                   # the run's closing message, then it exits
    assert len(js.load_campaigns()) == 7
    assert [titles(c) for c in seen] == [[f"run-{i}"] for i in range(1, 8)]


def test_d6_a_finished_silent_root_blocks_nothing(env):
    oc = Store(env.dir / "opencode.db")
    a = oc.session("ses_d6500001rootAAAAAAAAAAAA")
    oc.session("ses_d6500002subAAAAAAAAAAAAA", parent=a, agent="php")
    cida = cid_of(keyless_init(env, "a.example"))
    assert finalize(env, None, cida).get("status") == "completed"
    b = oc.session("ses_d6500003rootBBBBBBBBBBBB")
    cidb = cid_of(keyless_init(env, "b.example"))
    works(oc, b)
    assert cid_of(keyless_init(env, "b.example")) == cidb and cidb != cida   # B's own re-init, A silent: served


@pytest.mark.skipif(not SESSION_ARG, reason="the run identification plugin is not shipped")
def test_d6_identified_runs_are_not_affected_by_the_keyless_rule(env):
    """With the plugin every call names its session: a finished root that still works blocks nobody."""
    oc = Store(env.dir / "opencode.db")
    a = oc.session("ses_d6600001rootAAAAAAAAAAAA")
    cida = cid_of(init(env, a, "a.example"))
    assert finalize(env, a, cida).get("status") == "completed"
    b = oc.session("ses_d6600002rootBBBBBBBBBBBB")
    works(oc, a)
    cidb = cid_of(init(env, b, "b.example"))
    cida2 = cid_of(init(env, a, "a2.example"))              # A's second mission: its own new campaign
    assert len({cida, cidb, cida2}) == 3
    assert cidb.endswith(rc.run_key(b)) and cida2.endswith(rc.run_key(a))
    assert not push(env, b, cidb, "run-b").get("error") and refused(push(env, a, cidb, "run-a-into-b"))
    assert titles(cidb) == ["run-b"]
