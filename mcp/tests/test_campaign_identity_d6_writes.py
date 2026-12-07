"""Kept from the D6 write tests after the simplification (the D6 refusal of keyless writes while the caller is
ambiguous, and of keyless calls on an unreadable store, were reverted). These tests protect what stays: identified
concurrent runs and launcher keys are attributed exactly, and keyless writes stay served for one session, for
successive runs, out of the activity window and without a store (historical path). Same file in Pro and Community;
test bodies unchanged."""

import sqlite3
import pytest
from api import json_storage as js
from api import run_binding as RB
from api import run_context as rc
from test_campaign_identity_scenarios import (SESSION_ARG, Store, call, cid_of, env, finalize, init,  # noqa: F401
                                              mcp_session, push, refused, titles)
from test_campaign_identity_d6 import keyless_init, keyless_push, works


def keyless_node(e, cid, label):
    return call(e, None, "dashboard_push_infra_node", campaign_id=cid, node_type="service", label=label,
                host="victim.example", technology="nginx")


def nodes(cid):
    data = js._read_json(js.INFRASTRUCTURE_DIR / f"{cid}.json")
    return sorted(str(n.get("label")) for n in data if isinstance(n, dict)) if isinstance(data, list) else []


def silent_for(oc, sid, seconds):
    """``sid`` (and its sub-agents) has shown no activity for ``seconds``."""
    c = sqlite3.connect(str(oc.path))
    c.execute("UPDATE session SET time_updated = time_updated - ? WHERE id = ? OR parent_id = ?",
              (int(seconds * 1000), sid, sid))
    c.commit()
    c.close()


def test_d6w_seven_successive_keyless_runs_write_and_finalise_everything(env):
    oc = Store(env.dir / "opencode.db")
    seen = []
    for i in range(1, 8):
        root = oc.session(f"ses_d6d{i:05d}rootRRRRRRRRRRRR")
        cid = cid_of(keyless_init(env, f"r{i}.example"))
        child = oc.session(f"ses_d6d{i:05d}subRRRRRRRRRRRRR", parent=root, agent="php")
        works(oc, child); works(oc, root)
        assert not keyless_push(env, cid, f"run-{i}-root").get("error")
        assert not keyless_push(env, cid, f"run-{i}-sub").get("error")
        assert not keyless_node(env, cid, f"node-{i}").get("error")
        assert finalize(env, None, cid).get("status") == "completed"
        works(oc, root)
        seen.append(cid)
    assert len(set(seen)) == 7 and len(js.load_campaigns()) == 7
    assert [titles(c) for c in seen] == [[f"run-{i}-root", f"run-{i}-sub"] for i in range(1, 8)]
    assert all(f"node-{i}" in nodes(c) for i, c in enumerate(seen, 1))


def test_d6w_one_session_alone_is_served(env):
    oc = Store(env.dir / "opencode.db")
    a = oc.session("ses_d6e00001rootAAAAAAAAAAAA")
    a1 = oc.session("ses_d6e00002subAAAAAAAAAAAAA", parent=a, agent="php")
    cida = cid_of(keyless_init(env, "a.example"))
    works(oc, a1)
    assert not keyless_push(env, cida, "run-a-1").get("error") and not keyless_node(env, cida, "node-a").get("error")
    assert finalize(env, None, cida).get("status") == "completed"


def test_d6w_another_run_out_of_the_window_does_not_restrict(env):
    oc = Store(env.dir / "opencode.db")
    a = oc.session("ses_d6g00001rootAAAAAAAAAAAA")
    cida = cid_of(keyless_init(env, "a.example"))                       # A crashed: its campaign stays open
    silent_for(oc, a, rc.ACTIVE_WINDOW_MS / 1000 + 60)
    oc.session("ses_d6g00002rootBBBBBBBBBBBB")
    cidb = cid_of(keyless_init(env, "b.example"))
    assert cidb != cida and not keyless_push(env, cidb, "run-b-1").get("error")


@pytest.mark.skipif(not SESSION_ARG, reason="the run identification plugin is not shipped")
def test_d6w_identified_concurrent_runs_are_not_restricted(env):
    oc = Store(env.dir / "opencode.db")
    a = oc.session("ses_d6i00001rootAAAAAAAAAAAA")
    b = oc.session("ses_d6i00002rootBBBBBBBBBBBB")
    a1 = oc.session("ses_d6i00003subAAAAAAAAAAAAA", parent=a, agent="php")
    cida, cidb = cid_of(init(env, a, "a.example")), cid_of(init(env, b, "b.example"))
    works(oc, a1)
    assert not push(env, a1, cida, "run-a-sub").get("error") and not push(env, b, cidb, "run-b").get("error")
    assert refused(push(env, a1, cidb, "run-a-into-b"))                  # the binding refusal, as before
    assert finalize(env, a, cida).get("status") == "completed" and finalize(env, b, cidb).get("status") == "completed"
    assert titles(cida) == ["run-a-sub"] and titles(cidb) == ["run-b"]


def test_d6w_a_launcher_key_is_never_keyless(env):
    """API-launched runs carry X-Darkmoon-Campaign-Frag: two of them at the same time are served, each in its campaign."""
    import fastmcp.server.dependencies as deps
    oc = Store(env.dir / "opencode.db")
    oc.session("ses_d6j00001rootAAAAAAAAAAAA")
    oc.session("ses_d6j00002rootBBBBBBBBBBBB")
    env.mp.setattr(deps, "get_http_headers", lambda include_all=False: {RB.RUN_KEY_HEADER: "aaaa1111"})
    cida = cid_of(call(env, None, "dashboard_init_campaign", session_id=mcp_session(env), target_host="a.example", target_ip="a.example"))
    env.mp.setattr(deps, "get_http_headers", lambda include_all=False: {RB.RUN_KEY_HEADER: "bbbb2222"})
    cidb = cid_of(call(env, None, "dashboard_init_campaign", session_id=mcp_session(env), target_host="b.example", target_ip="b.example"))
    assert cida != cidb and not keyless_push(env, cidb, "run-b").get("error")
    assert refused(keyless_push(env, cida, "run-b-into-a"))
    env.mp.setattr(deps, "get_http_headers", lambda include_all=False: {RB.RUN_KEY_HEADER: "aaaa1111"})
    assert not keyless_push(env, cida, "run-a").get("error")
    assert titles(cida) == ["run-a"] and titles(cidb) == ["run-b"]


def test_d6w_store_absent_is_the_historical_path(env):
    """No OpenCode store at all (manual MCP client, store not created yet): nothing says an OpenCode run exists; the
    historical single-campaign path is kept (documented limit when a store is DELETED under running OpenCode runs)."""
    oc = Store(env.dir / "opencode.db")
    oc.session("ses_d6l00001rootAAAAAAAAAAAA")
    for p in env.dir.glob("opencode.db*"):
        p.unlink()
    cid = cid_of(keyless_init(env, "a.example"))
    assert not keyless_push(env, cid, "no-store").get("error")
