"""R-04 (RC6; independent audit a6, A6-01) — Community: a campaign the PRODUCTION image (bb1b70ce) left open when the
installation was updated is resumed by its own OpenCode session (-s) after the update instead of being split.

The production image never read OpenCode's store (it looked for « opencode-dev.db », the released binary writes
« opencode.db »): a campaign was keyed on the id of the persistent MCP process (get_session(), which pentest.md passes
to init), never on a root session, so the AN-18 adoption (historical key of the root) can never match it. The data
below are what the production image writes, never produced by the candidate's code: the campaign record keyed on the
MCP process id, unbound, without root (only a latest-root GUESS in its coverage signals, never used as evidence), and
the init tool part as OpenCode 1.19.6 keeps it in its store (format of a disposable production install).

Adopted only with proof read in OpenCode's store: an init call of a session of THIS run returned exactly that id, and
no session of another run names it. Otherwise nothing is guessed (a new campaign, as in RC5; the production record is
left untouched): the id returned to several runs (one production MCP process served every session of the day), no
init output in the run, an init that failed or answered an error, a campaign named by another run, a finished
campaign, an older store without tool parts. The adopted campaign is bound to the run and NOT marked legacy: D1 reads it
as the run's open campaign, as it read the new campaign RC5 opened for that session."""
import json
import sqlite3

import pytest

from api import json_storage as js
from api import run_binding as RB
from api import run_context as rc
from test_campaign_identity_scenarios import (DAY, SESSION_ARG, Store, cid_of, env, finalize, init,  # noqa: F401
                                              push, refused, titles)

pytestmark = pytest.mark.skipif(not SESSION_ARG, reason="run identification plugin not shipped")

INIT = "darkmoon_dashboard_init_campaign"


class ProdStore(Store):
    """OpenCode's store with its ``part`` table (OpenCode 1.19.6 columns), where tool calls and outputs are kept."""

    def __init__(self, path):
        super().__init__(path)
        c = sqlite3.connect(str(path))
        c.execute("CREATE TABLE IF NOT EXISTS part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, "
                  "time_created INTEGER, time_updated INTEGER, data TEXT)")
        c.execute("CREATE INDEX IF NOT EXISTS part_session_idx ON part (session_id)")
        c.commit()
        c.close()
        self._p = 0

    def tool(self, session, tool, inp, output, status="completed"):
        self._p += 1
        data = {"type": "tool", "tool": tool, "callID": f"call_r04_{self._p}",
                "state": {"status": status, "input": inp, "output": output, "metadata": {"truncated": False},
                          "title": "", "time": {"start": 1796477289289 + self._p, "end": 1796477289571 + self._p}}}
        c = sqlite3.connect(str(self.path))
        c.execute("INSERT INTO part VALUES (?,?,?,?,?,?)", (f"prt_r04{self._p:06d}", f"msg_r04{self._p:06d}", session,
                                                           self._p, self._p, json.dumps(data, separators=(",", ":"))))
        c.commit()
        c.close()

    def prod_init(self, session, cid, prod_key, status="completed", output=None):
        """pentest.md's init call under production, and what the production MCP returned to that session."""
        out = output if output is not None else json.dumps(
            {"project_id": "proj_c0ffee", "target_id": "tgt_c0ffee", "campaign_id": cid,
             "status": "campaign_initialized"}, separators=(",", ":"))
        self.tool(session, INIT, {"session_id": prod_key, "target_host": "DOMAIN_001", "target_ip": "DOMAIN_001",
                                  "project_name": "lab"}, out, status)

    def prod_push(self, session, cid, title):
        self.tool(session, "darkmoon_dashboard_push_finding", {"campaign_id": cid, "title": title},
                  json.dumps({"campaign_id": cid, "status": "finding_pushed", "total_findings": 1}, separators=(",", ":")))


def prod_campaign(prod_key, root_guess, status="running", findings=("before-update",)):
    """The record the production image wrote at init (live_push bb1b70ce: keyed on the MCP process id, unbound, no
    root_session_id; its Community coverage signals hold the latest root at init, a guess) and its findings."""
    cid = f"camp_{DAY}_{prod_key}"
    js.save_campaign({
        "id": cid, "project_id": "proj_c0ffee", "target_id": "tgt_c0ffee", "session_id": prod_key,
        "is_subagent": False, "date": "2026-12-02T09:00:00Z", "duration_seconds": 0, "status": status,
        "methodology": "ISO 27001 / NIST SP 800-115 / MITRE ATT&CK", "agents_dispatched": [], "cascade_depth": 0,
        "overall_risk": "high", "stats": {"total_findings": len(findings), "critical": 0, "high": len(findings),
                                          "medium": 0, "low": 0, "info": 0, "exploited": 0,
                                          "confirmed": len(findings), "unconfirmed": 0},
        "report_path": "", "executive_summary": "",
        "coverage_signals": {"schema": "darkmoon-coverage-signals/1", "campaign_kind": "full",
                             "campaign_kind_source": "default", "started_at": "2026-12-02T09:00:00Z",
                             "root_session_id": root_guess, "agents_reporting": [], "assets_registered": 0,
                             "commands_executed": 0, "workflows_executed": 0,
                             "counter_baseline": {"commands_executed": 0, "workflows_executed": 0},
                             "counter_totals": {"commands_executed": 0, "workflows_executed": 0}},
    })
    js._write_json(js.vulnerabilities_path(cid), [
        {"id": f"vuln_r04{i:03d}", "campaign_id": cid, "title": t, "severity": "high", "cvss_score": 8.0,
         "category": "sql_injection", "status": "confirmed", "description": "d", "endpoint": "/" + t,
         "discovered_by_agent": "pentest"} for i, t in enumerate(findings)])
    return cid


def _untouched(cid, key, status="running"):
    c = js.load_campaign(cid)
    return (c["session_id"] == key and not c.get(RB.BOUND_FIELD) and c["status"] == status
            and "root_session_id" not in c and "legacy_session_id" not in c)


# ------------------------------------------------------------------------------------------------ fixed (RC5: split)

@pytest.mark.parametrize("init_by", ["orchestrator", "sub_agent"])
def test_r04_resumed_production_session_adopts_its_open_campaign(env, init_by):
    oc = ProdStore(env.dir / "opencode.db")
    r = oc.session("ses_r0400001rootAAAAAAAAAAAA")
    s = oc.session("ses_r0400002subAAAAAAAAAAAAA", parent=r, agent="php")
    cid = prod_campaign("5f3a9c1e", root_guess=r)
    oc.prod_init(r if init_by == "orchestrator" else s, cid, "5f3a9c1e")
    oc.prod_push(r, cid, "before-update")
    # after the update: the id the session holds stays refused until its init (K14, unchanged), the init adopts
    assert refused(push(env, r, cid, "held-id-before-init"))
    assert cid_of(init(env, r)) == cid                                   # RC5: camp_<day>_<run key>, a second record
    assert not refused(push(env, s, cid, "after-update"))
    c = js.load_campaign(cid)
    assert c["session_id"] == rc.run_key(r) and c[RB.BOUND_FIELD] and c["root_session_id"] == r
    assert "legacy_session_id" not in c
    assert finalize(env, r, cid).get("status") == "completed"
    assert titles(cid) == ["after-update", "before-update"] and [x["id"] for x in js.load_campaigns()] == [cid]


def test_r04_adoption_is_per_run_another_run_opens_its_own(env):
    oc = ProdStore(env.dir / "opencode.db")
    ra = oc.session("ses_r0401001rootAAAAAAAAAAAA")
    cid = prod_campaign("7a8b9c0d", root_guess=ra)
    oc.prod_init(ra, cid, "7a8b9c0d")
    rb = oc.session("ses_r0401002rootBBBBBBBBBBBB")                      # a new run after the update (latest root)
    cidb = cid_of(init(env, rb, host="b.example"))
    assert cidb != cid and refused(push(env, rb, cid, "B-into-A")) and _untouched(cid, "7a8b9c0d")
    assert cid_of(init(env, ra)) == cid                                  # its own run still adopts it
    assert titles(cid) == ["before-update"] and titles(cidb) == []


# ------------------------------------------------------------------------------------------------ no proof: no adoption

@pytest.mark.parametrize("case", ["returned_to_two_runs", "no_init_output", "init_failed", "init_answered_an_error",
                                  "named_by_another_run", "finished", "store_without_tool_parts"])
def test_r04_without_proof_nothing_is_adopted(env, case):
    oc = Store(env.dir / "opencode.db") if case == "store_without_tool_parts" else ProdStore(env.dir / "opencode.db")
    r1 = oc.session("ses_r0402001rootAAAAAAAAAAAA")                      # the day's first mission, same MCP process
    r = oc.session("ses_r0402002rootBBBBBBBBBBBB")
    key = "6b7c8d9e"
    cid = prod_campaign(key, root_guess=r, status="completed" if case == "finished" else "running")
    if case == "returned_to_two_runs":
        oc.prod_init(r1, cid, key)
        oc.prod_init(r, cid, key)
    elif case == "no_init_output":
        oc.prod_push(r, cid, "before-update")                            # the id only in a call the agent chose
    elif case == "init_failed":
        oc.prod_init(r, cid, key, status="error")
    elif case == "init_answered_an_error":
        oc.prod_init(r, cid, key, output=json.dumps({"campaign_id": cid, "error": "x"}))
    elif case == "named_by_another_run":
        oc.prod_init(r, cid, key)
        oc.prod_push(r1, cid, "other-run-wrote-here")
    elif case == "finished":
        oc.prod_init(r, cid, key)
    new = cid_of(init(env, r))
    assert new != cid and new.endswith(rc.run_key(r))
    assert _untouched(cid, key, "completed" if case == "finished" else "running")
    assert titles(cid) == ["before-update"]


# ------------------------------------------------------------------------------------------------ legitimate, unchanged

def test_r04_historical_key_adoption_is_unchanged(env):
    """AN-18 (a campaign under the historical key of its root): adopted and marked legacy, as before (D1: not
    concerned); the store's tool parts are not even needed."""
    oc = ProdStore(env.dir / "opencode.db")
    r = oc.session("ses_r0403001rootAAAAAAAAAAAA")
    cid = prod_campaign(rc.historical_key(r), root_guess=r)
    assert cid_of(init(env, r)) == cid
    c = js.load_campaign(cid)
    assert c["legacy_session_id"] == rc.historical_key(r) and c[RB.BOUND_FIELD]


def test_r04_fresh_runs_are_unchanged(env):
    oc = ProdStore(env.dir / "opencode.db")
    r = oc.session("ses_r0404001rootAAAAAAAAAAAA")
    cid = cid_of(init(env, r))
    assert cid == f"camp_{DAY}_{rc.run_key(r)}" and cid_of(init(env, r)) == cid
    assert finalize(env, r, cid).get("status") == "completed"
    assert cid_of(init(env, r, host="second.example")) != cid          # W18 M3: a finished campaign is not re-opened
