"""AN-18 (counter-audit, campaign identity, PR 5) — same file in Pro and Community. A CLI/TUI run resumed after the update
(-s) adopts, at its init, the still-open campaign its own root opened before W15 (historical key, unbound) instead of
opening a second one and leaving the first « running » for ever; no other run can adopt it, a finished one is never
re-opened, and the writes stay bound to the run."""
import pytest

from api import json_storage as js
from api import run_binding as RB
from api import run_context as rc
from test_campaign_identity_scenarios import (SESSION_ARG, Store, call, cid_of, env, finalize, init,  # noqa: F401
                                              mcp_session, push, refused, titles)


def keyless_init(e, host):
    """dashboard_init_campaign as it arrives when the run identification plugin is not loaded: no session."""
    return call(e, None, "dashboard_init_campaign", session_id=mcp_session(e), target_host=host, target_ip=host)


# ------------------------------------------------------------------------------------------------ AN-18

def _legacy_campaign(e, oc, root, host):
    """The campaign the code before W15 opened for ``root``: keyless, historical key, unbound."""
    cid = cid_of(keyless_init(e, host))
    c = js.load_campaign(cid)
    assert c["session_id"] == rc.historical_key(root) and not c.get(RB.BOUND_FIELD)
    call(e, None, "dashboard_push_finding", campaign_id=cid, title="before-update", severity="high", cvss_score=8.0,
         category="sql_injection", status="confirmed", description="d", endpoint="/u", discovered_by_agent="php")
    return cid


@pytest.mark.skipif(not SESSION_ARG, reason="run identification plugin not shipped")
def test_an18_resumed_run_adopts_its_own_open_campaign(env):
    oc = Store(env.dir / "opencode.db")
    ra = oc.session("ses_ab180001rootAAAAAAAAAAAA")
    cid = _legacy_campaign(env, oc, ra, "a.example")
    assert refused(push(env, ra, cid, "before-reinit"))     # unchanged: writes are bound, the init adopts
    assert cid_of(init(env, ra, host="a.example")) == cid   # adopted, not a second campaign
    sub = oc.session("ses_ab180002subAAAAAAAAAAAAA", parent=ra, agent="php")
    assert not refused(push(env, sub, cid, "after-update"))
    assert finalize(env, ra, cid).get("status") == "completed"
    c = js.load_campaign(cid)
    assert c["session_id"] == rc.run_key(ra) and c[RB.BOUND_FIELD] and c["root_session_id"] == ra
    assert c["legacy_session_id"] == rc.historical_key(ra)
    assert titles(cid) == ["after-update", "before-update"] and len(js.load_campaigns()) == 1


@pytest.mark.skipif(not SESSION_ARG, reason="run identification plugin not shipped")
def test_an18_no_other_run_adopts_and_a_finished_campaign_is_not_reopened(env):
    oc = Store(env.dir / "opencode.db")
    ra = oc.session("ses_ab181001rootAAAAAAAAAAAA")
    cida = _legacy_campaign(env, oc, ra, "a.example")
    rb = oc.session("ses_ab181002rootBBBBBBBBBBBB")
    cidb = cid_of(init(env, rb, host="b.example"))          # another run: its own campaign
    assert cidb != cida and refused(push(env, rb, cida, "B-into-A"))
    a = js.load_campaign(cida)
    assert a["session_id"] == rc.historical_key(ra) and not a.get(RB.BOUND_FIELD) and "legacy_session_id" not in a
    a["status"] = "completed"
    js.save_campaign(a)
    cid2 = cid_of(init(env, ra, host="a.example"))          # A finished before the update: never re-opened
    assert cid2 != cida and js.load_campaign(cida)["status"] == "completed" and titles(cida) == ["before-update"]
