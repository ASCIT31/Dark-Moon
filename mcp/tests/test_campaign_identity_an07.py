"""AN-07 (counter-audit, campaign identity, PR 5) — same file in Pro and Community. A call WITHOUT a session (the run
identification plugin not loaded) may open a campaign under the historical key of the latest root as long as no OTHER
active root may be the caller: a root whose campaign is finished no longer blocks (a second campaign after a finished
one was refused as « ambiguous »); a root with an open campaign, or with none yet, still does — otherwise the campaign
would be attached to the wrong run and the two runs merged (the production defect W15 fixed)."""
import time

from api import json_storage as js
from api import run_context as rc
from test_campaign_identity_scenarios import Store, call, cid_of, env, finalize, mcp_session, refused, titles  # noqa: F401,E501

TERMINAL = frozenset({"completed", "aborted", "stopped", "failed", "error"})


def keyless_init(e, host):
    """dashboard_init_campaign as it arrives when the run identification plugin is not loaded: no session."""
    return call(e, None, "dashboard_init_campaign", session_id=mcp_session(e), target_host=host, target_ip=host)


# ------------------------------------------------------------------------------------------------ AN-07 (pure rule)

def test_blocking_roots_rule():
    a, b, c = "ses_aaaa0001rootAAAAAAAAAAAA", "ses_bbbb0002rootBBBBBBBBBBBB", "ses_cccc0003rootCCCCCCCCCCCC"
    hk = rc.historical_key
    assert hk(a) == "aaaa0001" and hk("ses_ab") == "ab"
    done = [{"session_id": hk(a), "status": "completed"}]
    assert rc.blocking_roots({a, b}, hk(b), done, TERMINAL) == []                       # A finished: B may open
    assert rc.blocking_roots({a, b}, hk(b), [{"session_id": hk(a), "status": "running"}], TERMINAL) == [a]
    assert rc.blocking_roots({a, b}, hk(b), [], TERMINAL) == [a]                         # A has no campaign yet
    assert rc.blocking_roots({a, b}, hk(b), done + [{"session_id": hk(a), "status": "running"}], TERMINAL) == [a]
    assert rc.blocking_roots({a, b}, hk(b), [{"session_id": hk(a), "status": "completed", "is_subagent": True}],
                             TERMINAL) == [a]                                            # a sub-agent record is not A's
    assert rc.blocking_roots({a, b}, hk(b), [{"session_id": rc.run_key(a), "status": "aborted"}], TERMINAL) == []
    assert rc.blocking_roots({a, b}, hk(b), [{"session_id": rc.run_key(a)}], TERMINAL) == [a]  # no status = running
    assert rc.blocking_roots({a, b, c}, hk(c), done, TERMINAL) == [b]                    # one blocking root suffices
    assert rc.blocking_roots({b}, hk(b), [], TERMINAL) == []


def test_active_root_ids_are_the_counted_roots(tmp_path):
    oc = Store(tmp_path / "opencode.db")
    a = oc.session("ses_aaaa0001rootAAAAAAAAAAAA")
    oc.session("ses_aaaa0002subAAAAAAAAAAAAA", parent=a, agent="php")
    b = oc.session("ses_bbbb0003rootBBBBBBBBBBBB")
    now = time.time() * 1000
    assert rc.active_root_ids(oc.path, now) == {a, b}
    assert rc.active_root_ids(oc.path, now + rc.ACTIVE_WINDOW_MS * 2) == set()
    assert rc.active_root_ids(tmp_path / "absent.db", now) is None


# ------------------------------------------------------------------------------------------------ AN-07 (end to end)

def test_an07_keyless_second_campaign_after_a_finished_one_is_opened(env):
    oc = Store(env.dir / "opencode.db")
    ra = oc.session("ses_ab070001rootAAAAAAAAAAAA")
    cida = cid_of(keyless_init(env, "a.example"))
    call(env, None, "dashboard_push_finding", campaign_id=cida, title="run-a", severity="high", cvss_score=8.0,
         category="sql_injection", status="confirmed", description="d", endpoint="/a", discovered_by_agent="php")
    assert finalize(env, None, cida).get("status") == "completed"
    oc.session("ses_ab070002rootBBBBBBBBBBBB")              # run B starts, A is still "active" (15 min window)
    cidb = cid_of(keyless_init(env, "b.example"))           # was refused as ambiguous (AN-07)
    assert cidb != cida and cidb.endswith(rc.historical_key("ses_ab070002rootBBBBBBBBBBBB"))
    assert js.load_campaign(cida)["status"] == "completed" and js.load_campaign(cidb)["status"] == "running"
    assert titles(cida) == ["run-a"] and titles(cidb) == []
    assert ra


def test_an07_keyless_init_still_refused_while_another_run_may_be_the_caller(env):
    oc = Store(env.dir / "opencode.db")
    oc.session("ses_ab071001rootAAAAAAAAAAAA")
    oc.session("ses_ab071002rootBBBBBBBBBBBB")
    res = keyless_init(env, "a.example")                    # A (no campaign yet) or B: unknown -> refused
    assert refused(res) and rc.AMBIGUOUS_ERROR in res["error"] and js.load_campaigns() == []


def test_an07_an_open_campaign_of_another_run_blocks(env):
    oc = Store(env.dir / "opencode.db")
    oc.session("ses_ab072001rootAAAAAAAAAAAA")
    cida = cid_of(keyless_init(env, "a.example"))           # alone: the historical path opens A's campaign
    oc.session("ses_ab072002rootBBBBBBBBBBBB")
    res = keyless_init(env, "b.example")                    # A still running: never attached by guess
    assert refused(res) and rc.AMBIGUOUS_ERROR in res["error"]
    assert [c["id"] for c in js.load_campaigns()] == [cida]


def test_an07_a_finished_root_does_not_unblock_a_third_unknown_one(env):
    oc = Store(env.dir / "opencode.db")
    oc.session("ses_ab073001rootAAAAAAAAAAAA")
    cida = cid_of(keyless_init(env, "a.example"))
    assert finalize(env, None, cida).get("status") == "completed"
    oc.session("ses_ab073002rootBBBBBBBBBBBB")              # B: no campaign, may be the caller
    oc.session("ses_ab073003rootCCCCCCCCCCCC")
    assert refused(keyless_init(env, "c.example")) and len(js.load_campaigns()) == 1
