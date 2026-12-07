"""W15 — deterministic identification of concurrent Community campaigns, end to end through the real MCP (in-memory
FastMCP client, so the middleware runs exactly as on the streamable-http server).

The calls are made the way OpenCode makes them: when the Darkmoon OpenCode plugin ``conf/plugins/darkmoon-run-context.ts``
is shipped, it adds the calling session's id to every ``darkmoon_*`` call (``tool.execute.before``), so the harness
adds it too, under the literal read from that file; when the plugin is not shipped (the code before W15) the calls
carry nothing, as they did in production. The OpenCode store is a SQLite file with OpenCode's ``session`` columns,
in the data dir layout of the container (``opencode.db``, historical ``opencode-dev.db``).

Scenarios (report ~/dm-minimal/reviews/W15-campaign-identification.md): S1 one store / one campaign, S2 two successive
campaigns, S3 two concurrent campaigns, S4 several stores, S5 historical opencode-dev.db + current opencode.db,
S6 several root sessions of one TUI, S7 nested sub-agents, S8 ``-s`` resume (another day), S9 MCP restart, S10 store
temporarily unavailable, S11 context absent / ambiguous / malformed, S12 no mixing of findings, reports, finalisation.
"""
import asyncio
import importlib
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from unittest import mock

import pytest

from api import json_storage as js
from api import live_push as lp
from api import run_binding as RB
from tests.exec_store import isolate

_PLUGIN = Path(__file__).resolve().parents[2] / "conf" / "plugins" / "darkmoon-run-context.ts"
_m = re.search(r'const SESSION_ARG = "([^"]+)"', _PLUGIN.read_text("utf-8")) if _PLUGIN.exists() else None
SESSION_ARG = _m.group(1) if _m else None          # None: no plugin shipped, calls carry no session (pre-W15)

DAY = "20261202"
REPORT_MIN = "# Report\n\n" + "Finding details. " * 200


class Store:
    """An OpenCode session store (the columns the MCP reads)."""

    def __init__(self, path: Path):
        self.path = path
        c = sqlite3.connect(str(path))
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("CREATE TABLE IF NOT EXISTS session (id TEXT PRIMARY KEY, parent_id TEXT, title TEXT, agent TEXT, "
                  "time_created INTEGER, time_updated INTEGER, time_archived INTEGER)")
        c.commit()
        c.close()
        self._n = 0

    def session(self, sid, parent=None, agent="pentest", age_s=0):
        self._n += 1
        now = int(time.time() * 1000) - age_s * 1000 + self._n   # strictly increasing creation order
        c = sqlite3.connect(str(self.path))
        c.execute("INSERT INTO session VALUES (?,?,?,?,?,?,NULL)", (sid, parent, sid, agent, now, now))
        c.commit()
        c.close()
        return sid


@pytest.fixture
def env(monkeypatch, tmp_path):
    from api import coverage_signals as cs
    pytest.importorskip("fastmcp")
    import docker
    monkeypatch.setattr(docker, "from_env", lambda *a, **k: mock.MagicMock())
    monkeypatch.delenv(cs.KIND_ENV, raising=False)
    monkeypatch.delenv(RB.RUN_KEY_ENV, raising=False)
    monkeypatch.delenv("DARKMOON_OPENCODE_DB", raising=False)
    monkeypatch.delenv("OPENCODE_DB", raising=False)
    original_subagent = lp._is_subagent_session
    isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(lp, "_is_subagent_session", original_subagent)   # the real (historical) detection
    data_dir = tmp_path / "opencode"                                       # ~/.local/share/opencode of the container
    data_dir.mkdir()
    if hasattr(lp, "_opencode_db"):                                       # resolved store (155df38 and later)
        monkeypatch.setattr(lp, "_OPENCODE_DB", None)
        monkeypatch.setattr(lp, "_OPENCODE_DATA_DIR", data_dir)
    else:                                                                  # prod bb1b70c: hard-coded file name
        monkeypatch.setattr(lp, "_OPENCODE_DB", data_dir / "opencode-dev.db")
    monkeypatch.setattr(lp, "_today_compact", lambda: DAY)
    sys.modules.pop("src.server", None)
    srv = importlib.import_module("src.server")
    yield type("Env", (), {"srv": srv, "dir": data_dir, "mp": monkeypatch})
    sys.modules.pop("src.server", None)


def _restart(e):
    """A new MCP server process: module state (SESSION_ID, caches) gone, same data dir and OpenCode store."""
    sys.modules.pop("src.server", None)
    e.srv = importlib.import_module("src.server")


def call(e, session, tool, **args):
    """One darkmoon_* MCP call made by OpenCode session ``session`` (the plugin's argument when it is shipped)."""
    from fastmcp import Client
    if SESSION_ARG and session is not None:
        args[SESSION_ARG] = session

    async def go():
        async with Client(e.srv.mcp) as c:
            r = await c.call_tool(tool, args, raise_on_error=False)
            if r.is_error:
                return {"error": " ".join(getattr(b, "text", "") for b in r.content)}
            return r.structured_content if isinstance(r.structured_content, dict) else {"text": str(r.data)}
    return asyncio.run(go())


def mcp_session(e):
    return e.srv.SESSION_ID


def init(e, session, host="victim.example"):
    return call(e, session, "dashboard_init_campaign", session_id=mcp_session(e), target_host=host, target_ip=host)


def push(e, session, cid, title):
    return call(e, session, "dashboard_push_finding", campaign_id=cid, title=title, severity="high", cvss_score=8.0,
                category="sql_injection", status="confirmed", description="d", endpoint="/" + title,
                discovered_by_agent="php")


def finalize(e, session, cid):
    return call(e, session, "dashboard_finalize_campaign", campaign_id=cid, duration_seconds=60,
                executive_summary="done", report_markdown=REPORT_MIN)


def titles(cid):
    return sorted(v.get("title") for v in js.load_vulnerabilities(cid))


def refused(res):
    """The call wrote nothing: an error answer (binding refusal, unresolved/ambiguous context, unknown campaign)."""
    return isinstance(res, dict) and "error" in res


def cid_of(res):
    assert isinstance(res, dict) and res.get("campaign_id"), res
    return res["campaign_id"]


# ---------------------------------------------------------------- S1 one store, one campaign

def test_s1_one_store_one_campaign(env):
    oc = Store(env.dir / "opencode.db")
    r1 = oc.session("ses_aaaa0001rootAAAAAAAAAAAA")
    c1 = oc.session("ses_aaaa0002childAAAAAAAAAA", parent=r1, agent="php")
    cid = cid_of(init(env, r1))
    assert not refused(push(env, r1, cid, "orch"))
    assert not refused(push(env, c1, cid, "sub"))
    fin = finalize(env, r1, cid)
    assert fin.get("status") == "completed", fin
    assert titles(cid) == ["orch", "sub"] and len(js.load_campaigns()) == 1


# ---------------------------------------------------------------- S2 two successive campaigns

def test_s2_two_successive_campaigns(env):
    oc = Store(env.dir / "opencode.db")
    r1 = oc.session("ses_bbbb0001rootBBBBBBBBBBBB")
    cid1 = cid_of(init(env, r1))
    push(env, r1, cid1, "run1")
    finalize(env, r1, cid1)
    r2 = oc.session("ses_bbbb0002rootBBBBBBBBBBBB")
    cid2 = cid_of(init(env, r2))
    push(env, r2, cid2, "run2")
    assert cid1 != cid2 and titles(cid1) == ["run1"] and titles(cid2) == ["run2"]
    assert js.load_campaign(cid1)["status"] == "completed"


# ---------------------------------------------------------------- S3 two concurrent campaigns

def test_s3_two_concurrent_campaigns(env):
    oc = Store(env.dir / "opencode.db")
    ra = oc.session("ses_cccc0001rootAAAAAAAAAAAA")       # darkmoon.sh run A
    rb = oc.session("ses_cccc0002rootBBBBBBBBBBBB")       # darkmoon.sh run B, started right after
    cida = cid_of(init(env, ra))                          # A's orchestrator inits after B's root exists
    cidb = cid_of(init(env, rb))
    sa = oc.session("ses_cccc0003subAAAAAAAAAAAAA", parent=ra, agent="php")
    sb = oc.session("ses_cccc0004subBBBBBBBBBBBBB", parent=rb, agent="nodejs")
    push(env, sa, cida, "A-sub")
    push(env, sb, cidb, "B-sub")
    push(env, ra, cida, "A-orch")
    assert cida != cidb, "two concurrent runs merged into one campaign"
    assert titles(cida) == ["A-orch", "A-sub"] and titles(cidb) == ["B-sub"]


# ---------------------------------------------------------------- S4 several stores

def test_s4_several_stores_the_runtime_one_is_read(env):
    live = Store(env.dir / "opencode.db")
    other = Store(env.dir / "opencode-local.db")          # another channel's store, written more recently
    r_live = live.session("ses_dddd0001rootLIVEEEEEEEEE")
    other.session("ses_dddd0002rootOTHERRRRRRRR")
    os.utime(other.path, (time.time() + 60, time.time() + 60))
    env.mp.setenv("DARKMOON_OPENCODE_DB", str(live.path))  # what `opencode db path` reported at container start
    cid = cid_of(init(env, r_live))
    camp = js.load_campaign(cid)
    assert camp["coverage_signals"]["root_session_id"] == r_live, camp.get("coverage_signals")


# ---------------------------------------------------------------- S5 historical opencode-dev.db + current opencode.db

def test_s5_historical_dev_store_is_never_read_instead_of_the_live_one(env):
    old = Store(env.dir / "opencode-dev.db")              # left in darkmoon-settings by an older image
    old.session("ses_eeee0001rootOLDDDDDDDDDD")
    live = Store(env.dir / "opencode.db")
    r = live.session("ses_eeee0002rootLIVEEEEEEEEE")
    os.utime(old.path, (time.time() + 60, time.time() + 60))   # touched later (backup restore, copy, sqlite tool)
    cid = cid_of(init(env, r))
    assert js.load_campaign(cid)["coverage_signals"]["root_session_id"] == r


# ---------------------------------------------------------------- S6 several root sessions (one TUI process)

def test_s6_several_root_sessions_of_one_tui(env):
    oc = Store(env.dir / "opencode.db")
    s1 = oc.session("ses_ffff0001tuiONEEEEEEEEEE")
    s2 = oc.session("ses_ffff0002tuiTWOOOOOOOOOO")       # /new in the same TUI before session 1 inits
    cid1 = cid_of(init(env, s1))
    cid2 = cid_of(init(env, s2))
    push(env, s1, cid1, "one")
    push(env, s2, cid2, "two")
    assert cid1 != cid2 and titles(cid1) == ["one"] and titles(cid2) == ["two"]
    assert cid_of(init(env, s1)) == cid1                 # the same session re-inits: same campaign


# ---------------------------------------------------------------- S7 nested sub-agents

def test_s7_nested_subagents_join_the_root_campaign(env):
    oc = Store(env.dir / "opencode.db")
    r = oc.session("ses_gggg0001rootGGGGGGGGGGGG")
    cid = cid_of(init(env, r))
    c1 = oc.session("ses_gggg0002childGGGGGGGGGG", parent=r, agent="nodejs")
    c2 = oc.session("ses_gggg0003grandGGGGGGGGGG", parent=c1, agent="headless-browser")
    oc.session("ses_gggg0004rootOTHERRRRRRR")            # another run started meanwhile
    res = init(env, c2)                                   # a grandchild's init
    assert res.get("campaign_id") == cid, res
    assert not refused(push(env, c2, cid, "grandchild"))
    assert titles(cid) == ["grandchild"] and len([c for c in js.load_campaigns() if not c.get("is_subagent")]) == 1


# ---------------------------------------------------------------- S8 -s resume (another day)

def test_s8_resumed_session_keeps_its_campaign(env):
    oc = Store(env.dir / "opencode.db")
    r1 = oc.session("ses_hhhh0001rootHHHHHHHHHHHH")
    cid = cid_of(init(env, r1))
    push(env, r1, cid, "before")
    oc.session("ses_hhhh0002rootNEWRUNNNNNNN")            # another run happened since
    env.mp.setattr(lp, "_today_compact", lambda: "20261203")  # resumed the next day: ./darkmoon.sh "go on" -s <r1>
    res = init(env, r1)
    assert res.get("campaign_id") == cid, res
    assert not refused(push(env, r1, cid, "after"))
    assert titles(cid) == ["after", "before"]


# ---------------------------------------------------------------- S9 MCP restart

def test_s9_mcp_restart_keeps_the_attribution(env):
    oc = Store(env.dir / "opencode.db")
    r1 = oc.session("ses_iiii0001rootIIIIIIIIIIII")
    cid = cid_of(init(env, r1))
    _restart(env)                                         # container restart / MCP crash: new SESSION_ID
    oc.session("ses_iiii0002rootNEWRUNNNNNNN")
    assert init(env, r1).get("campaign_id") == cid
    assert not refused(push(env, r1, cid, "after-restart"))
    assert titles(cid) == ["after-restart"]


# ---------------------------------------------------------------- S10 store temporarily unavailable

def test_s10_store_unavailable_refuses_never_misattributes(env):
    oc = Store(env.dir / "opencode.db")
    r1 = oc.session("ses_jjjj0001rootJJJJJJJJJJJJ")
    cid = cid_of(init(env, r1))
    oc.path.chmod(0)                                      # same store file, momentarily unreadable (lock, hiccup)
    try:
        assert refused(push(env, r1, cid, "unreadable"))  # C-01: no cached root, unresolved: refused, retry
    finally:
        oc.path.chmod(0o644)
    assert not refused(push(env, r1, cid, "known-session"))   # readable again: the retry is attributed to its run
    hidden = env.dir / "moved-away.db"
    oc.path.rename(hidden)                                # store absent (volume hiccup, migration)
    try:
        assert refused(push(env, r1, cid, "store-absent"))    # Y2: no stale root served without the store; retry
        unknown = "ses_jjjj0002newSESSIONNNNNNN"
        res = init(env, unknown)
        assert "error" in res and not res.get("campaign_id"), res
        assert refused(push(env, unknown, cid, "unknown-session"))
        assert [c["id"] for c in js.load_campaigns()] == [cid]  # nothing opened under the MCP SESSION_ID
    finally:
        hidden.rename(oc.path)
    assert titles(cid) == ["known-session"]


# ---------------------------------------------------------------- S11 context absent / ambiguous / malformed

def test_s11_absent_ambiguous_or_malformed_context_is_never_attached(env):
    oc = Store(env.dir / "opencode.db")
    ra = oc.session("ses_kkkk0001rootAAAAAAAAAAAA")
    oc.session("ses_kkkk0002rootBBBBBBBBBBBB")
    cida = cid_of(init(env, ra))
    res = call(env, None, "dashboard_init_campaign", session_id=mcp_session(env), target_host="x", target_ip="x")
    assert "error" in res and not res.get("campaign_id"), res     # two active runs, no session: refused
    assert refused(push(env, None, cida, "keyless"))              # a keyless caller cannot write into a run's campaign
    if SESSION_ARG:
        bad = call(env, None, "dashboard_push_finding", **{SESSION_ARG: "not-a-session", "campaign_id": cida,
                   "title": "forged", "severity": "high", "cvss_score": 8.0, "category": "x", "status": "confirmed",
                   "description": "d", "endpoint": "/f", "discovered_by_agent": "php"})
        assert refused(bad), bad
    assert titles(cida) == [] and len(js.load_campaigns()) == 1


# ---------------------------------------------------------------- S12 no mixing of findings, reports, finalisation

def test_s12_no_mixing_of_findings_reports_and_finalisation(env):
    oc = Store(env.dir / "opencode.db")
    ra = oc.session("ses_llll0001rootAAAAAAAAAAAA")
    rb = oc.session("ses_llll0002rootBBBBBBBBBBBB")
    cida = cid_of(init(env, ra, host="a.example"))
    cidb = cid_of(init(env, rb, host="b.example"))
    sa = oc.session("ses_llll0003subAAAAAAAAAAAAA", parent=ra, agent="php")
    push(env, sa, cida, "FINDING-ALPHA-ONE")
    push(env, rb, cidb, "FINDING-BRAVO-ONE")
    assert refused(push(env, sa, cidb, "A-into-B"))       # a steered agent of A writing into B: refused
    assert refused(finalize(env, rb, cida))               # B cannot finalise A
    fa, fb = finalize(env, ra, cida), finalize(env, rb, cidb)
    assert fa.get("status") == "completed" and fb.get("status") == "completed", (fa, fb)
    assert titles(cida) == ["FINDING-ALPHA-ONE"] and titles(cidb) == ["FINDING-BRAVO-ONE"]
    ra_rep, rb_rep = (js.load_report_content(js.load_campaign(c)["report_path"]) or "" for c in (cida, cidb))
    assert "FINDING-ALPHA-ONE" in ra_rep and "FINDING-BRAVO-ONE" not in ra_rep
    assert "FINDING-BRAVO-ONE" in rb_rep and "FINDING-ALPHA-ONE" not in rb_rep


# ---------------------------------------------------------------- W18 M3: a finalised campaign is never re-opened

def test_finalised_campaign_is_not_reopened_by_a_new_mission_of_the_same_root(env):
    oc = Store(env.dir / "opencode.db")
    r = oc.session("ses_nnnn0001rootNNNNNNNNNNNN")
    cid1 = cid_of(init(env, r, host="alpha.example"))
    push(env, r, cid1, "alpha-finding")
    assert finalize(env, r, cid1).get("status") == "completed"
    same_day = cid_of(init(env, r, host="bravo.example"))              # same day, new mission after finalisation
    env.mp.setattr(lp, "_today_compact", lambda: "20261203")
    next_day = cid_of(init(env, r, host="charlie.example"))            # next day, bravo still open: -s resume
    assert same_day not in (cid1,) and next_day == same_day            # bravo is still open: resumed, not a third
    push(env, r, same_day, "bravo-finding")
    old = js.load_campaign(cid1)
    assert old["status"] == "completed" and titles(cid1) == ["alpha-finding"]
    assert (js.load_target(old["target_id"]) or {}).get("host") == "alpha.example"
    assert titles(same_day) == ["bravo-finding"]
    assert same_day.endswith(cid1.rsplit("_", 1)[1])                    # still ends with the run key (deposit K)
    assert finalize(env, r, same_day).get("status") == "completed"
    third = cid_of(init(env, r, host="delta.example"))                 # next day, both finalised: a third campaign
    assert third not in (cid1, same_day) and titles(third) == []


def test_finalised_campaign_next_day_other_target_is_a_new_campaign(env):
    oc = Store(env.dir / "opencode.db")
    r = oc.session("ses_nnnn0002rootNNNNNNNNNNNN")
    cid1 = cid_of(init(env, r, host="alpha.example"))
    push(env, r, cid1, "alpha-finding")
    finalize(env, r, cid1)
    env.mp.setattr(lp, "_today_compact", lambda: "20261203")
    cid2 = cid_of(init(env, r, host="bravo.example"))
    push(env, r, cid2, "bravo-finding")
    assert cid2 != cid1 and cid2.startswith("camp_20261203_")
    assert titles(cid1) == ["alpha-finding"] and titles(cid2) == ["bravo-finding"]
    assert js.load_campaign(cid1)["status"] == "completed"
