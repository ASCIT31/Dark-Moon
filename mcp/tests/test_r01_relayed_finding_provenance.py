"""R-01 (rc6) — provenance of the findings the orchestrator relays (independent audit a4 R-A4-01, a5 A5-01).

F7 (X3) gives a finding the agent of the calling OpenCode session instead of the name the model wrote. The
orchestrator's card (conf/agents/pentest.md, STEP C) makes the ROOT session re-push each finding a sub-agent returns
with discovered_by_agent=<that agent>: RC5 recorded every such relay as « pentest » (193/193 on the a4 corpus), which
broke the per-agent attribution, the campaign's agents_dispatched, the retest operator-input rule
(exec_core/retest.py) and the OT / IoT / EV / DevOps section of the report (exec_core/report_model.py).

Contract (production behaviour for the relay, RC5 behaviour everywhere else):
- a call from the ROOT session that names another author keeps that declared author, marked
  agent_source « relayed », the root session's own agent in relayed_by_agent;
- a call from an identified SUB-AGENT session gets its own agent whatever it declares (declared name kept apart),
  nested delegation included: an intermediate sub-agent cannot attribute either;
- the root naming itself or nobody: its session agent (« session »);
- a call without session keeps the declared name (unchanged); a session the store cannot resolve writes nothing
  (unchanged); a root that cannot be established is never treated as the root.

End to end through the real MCP (in-memory FastMCP client: the run-context middleware takes the session the Darkmoon
OpenCode plugin adds, freezes the store; the write guard binds the campaign), on an OpenCode store with the
``session`` and ``message`` tables OpenCode writes. Same file in both editions. Synthetic data only.
"""
import asyncio
import json
import re
import sqlite3
import time
from pathlib import Path
from unittest import mock

import pytest

pytest.importorskip("fastmcp")

from api import json_storage as js  # noqa: E402
from api import live_push as lp  # noqa: E402
from api import run_binding as RB  # noqa: E402

_PLUGIN = Path(__file__).resolve().parents[2] / "conf" / "plugins" / "darkmoon-run-context.ts"
SESSION_ARG = re.search(r'const SESSION_ARG = "([^"]+)"', _PLUGIN.read_text("utf-8")).group(1)

ROOT = "ses_r01root0000AAAAAAAA"     # the orchestrator (opencode run --agent pentest)
PHP = "ses_r01php00000BBBBBBBB"      # task child of ROOT
FW = "ses_r01fw000000CCCCCCCC"       # task child of ROOT
GQL = "ses_r01gql00000DDDDDDDD"      # task child of FW: nested delegation
ADO = "ses_r01ado00000EEEEEEEE"      # task child of ROOT
ICS = "ses_r01ics00000FFFFFFFF"      # task child of ROOT
SESSIONS = {ROOT: (None, "pentest"), PHP: (ROOT, "php"), FW: (ROOT, "firmware"), GQL: (FW, "graphql"),
            ADO: (ROOT, "azure-devops"), ICS: (ROOT, "industrial-ics")}
ORPHAN = "ses_r01orph0000GGGGGGGG"   # messages but no session row: its root cannot be established
KEY = "a1b2c3d4"                     # a launcher run key (API-launched Pro run: X-Darkmoon-Campaign-Frag)


def _store(path: Path) -> Path:
    """OpenCode's store: ``session`` (parent chain, sub-agent titles) and ``message`` (the agent of each message)."""
    c = sqlite3.connect(str(path))
    c.execute("CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, title TEXT, time_created INTEGER, "
              "time_updated INTEGER)")
    c.execute("CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, time_updated INTEGER, "
              "data TEXT)")
    now = int(time.time() * 1000)
    for i, (sid, (parent, agent)) in enumerate(SESSIONS.items()):
        c.execute("INSERT INTO session VALUES (?,?,?,?,?)",
                  (sid, parent, f"work (@{agent} subagent)" if parent else "R-01 campaign", now + i, now + i))
        for j, role in enumerate(("user", "assistant")):
            c.execute("INSERT INTO message VALUES (?,?,?,?,?)", (f"msg_{i}_{j}", sid, now + i + j, now + i + j,
                                                                 json.dumps({"role": role, "agent": agent})))
    c.execute("INSERT INTO message VALUES ('msg_orphan', ?, ?, ?, ?)",
              (ORPHAN, now, now, json.dumps({"role": "assistant", "agent": "php"})))
    c.commit()
    c.close()
    return path


class World:
    def __init__(self, srv, headers):
        self.srv, self.headers, self.cid = srv, headers, None

    def call(self, session, tool, **args):
        from fastmcp import Client
        if session is not None:
            args[SESSION_ARG] = session            # what conf/plugins/darkmoon-run-context.ts adds to every call

        async def go():
            async with Client(self.srv.mcp) as c:
                r = await c.call_tool(tool, args, raise_on_error=False)
                if r.is_error:
                    return {"error": " ".join(getattr(b, "text", "") for b in r.content)}
                return r.structured_content if isinstance(r.structured_content, dict) else {"text": str(r.data)}
        return asyncio.run(go())

    def init(self, session):
        r = self.call(session, "dashboard_init_campaign", session_id=self.srv.SESSION_ID, target_host="r01.example",
                      target_ip="10.61.0.10")
        assert r.get("campaign_id"), r
        self.cid = r["campaign_id"]
        return self.cid

    def push(self, session, declared, title, **extra):
        return self.call(session, "dashboard_push_finding", campaign_id=self.cid, title=title, severity="high",
                         cvss_score=7.5, category="misconfiguration", status="confirmed",
                         description="synthetic R-01 finding", endpoint=f"http://r01.example/{title}",
                         discovered_by_agent=declared, **extra)

    def stored(self, r):
        assert r.get("vuln_id"), r
        return next(v for v in js.load_vulnerabilities(self.cid) if v["id"] == r["vuln_id"])

    def dispatched(self):
        return sorted(a["agent"] for a in (js.load_campaign(self.cid) or {}).get("agents_dispatched") or [])


@pytest.fixture
def world(monkeypatch, tmp_path):
    import docker
    import fastmcp.server.dependencies as deps
    monkeypatch.setattr(docker, "from_env", lambda *a, **k: mock.MagicMock())
    headers = {}                                                       # no launcher key: darkmoon.sh one-shot / TUI
    monkeypatch.setattr(deps, "get_http_headers", lambda include_all=False: dict(headers))
    for k in (RB.RUN_KEY_ENV, "DARKMOON_OPENCODE_DB", "OPENCODE_DB", "DARKMOON_CAMPAIGN_KIND",
              "DARKMOON_ENVIRONMENT_CLASS"):
        monkeypatch.delenv(k, raising=False)
    data = tmp_path / "data"
    for name, sub in (("DATA_DIR", ""), ("CAMPAIGNS_DIR", "campaigns"), ("VULNERABILITIES_DIR", "vulnerabilities"),
                      ("INFRASTRUCTURE_DIR", "infrastructure"), ("REPORTS_DIR", "reports")):
        (data / sub).mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(js, name, data / sub if sub else data, raising=False)
        if hasattr(lp, name):
            monkeypatch.setattr(lp, name, data / sub if sub else data, raising=False)
    monkeypatch.setattr(js, "PROJECTS_FILE", data / "projects.json", raising=False)
    monkeypatch.setattr(js, "TARGETS_FILE", data / "targets.json", raising=False)
    oc = tmp_path / "opencode"                                         # ~/.local/share/opencode of the container
    oc.mkdir()
    _store(oc / "opencode.db")
    monkeypatch.setattr(lp, "_OPENCODE_DATA_DIR", oc)
    monkeypatch.setattr(lp, "_OPENCODE_DB", None, raising=False)       # Community: the resolved store, no override
    from src import server as srv
    srv._vaults.clear()
    yield World(srv, headers)
    srv._vaults.clear()


# ------------------------------------------------------------------------------------------------ the relay (R-01)
def test_r01_root_relay_keeps_the_declared_author(world):
    """R-01: the orchestrator re-pushes a finding php returned: php stays its author (RC5: « pentest »)."""
    world.init(ROOT)
    v = world.stored(world.push(ROOT, "php", "sqli-login"))
    assert v["discovered_by_agent"] == "php"
    assert v.get("agent_source") == "relayed" and v.get("relayed_by_agent") == "pentest"
    assert "discovered_by_agent_declared" not in v
    assert world.dispatched() == ["php"]


def test_r01_root_relay_of_a_nested_agent_finding(world):
    """R-01, nested delegation: the orchestrator relays what graphql (a child of firmware) found."""
    world.init(ROOT)
    v = world.stored(world.push(ROOT, "graphql", "introspection"))
    assert (v["discovered_by_agent"], v.get("agent_source"), v.get("relayed_by_agent")) == \
        ("graphql", "relayed", "pentest")


def test_r01_root_relay_with_a_launcher_key(world):
    """R-01 in an API-launched run (launcher key + plugin sessions): same relay contract, same sub-agent rule."""
    world.headers[RB.RUN_KEY_HEADER] = KEY
    world.init(ROOT)
    relayed = world.stored(world.push(ROOT, "php", "xss"))
    own = world.stored(world.push(PHP, "nodejs", "rce"))
    assert (relayed["discovered_by_agent"], relayed.get("agent_source"), relayed.get("relayed_by_agent")) == \
        ("php", "relayed", "pentest")
    assert (own["discovered_by_agent"], own.get("discovered_by_agent_declared"), own.get("agent_source")) == \
        ("php", "nodejs", "session")


def test_r01_consumers_follow_the_relayed_author(world):
    """R-01: retest operator-input rule, agents_dispatched and the report's OT section read the relayed author."""
    from api.exec_core import report_model
    from api.exec_core.retest import needs_operator_input
    world.init(ROOT)
    ado = world.stored(world.push(ROOT, "azure-devops", "pipeline-variable-group"))
    ics = world.stored(world.push(ROOT, "industrial-ics", "s7-identified"))
    assert needs_operator_input(ado) is True          # a retest has no PAT: « not_retested », never « fixed »
    assert world.dispatched() == ["azure-devops", "industrial-ics"]
    model = report_model.build({"edition": "test", "campaign": js.load_campaign(world.cid),
                                "findings": js.load_vulnerabilities(world.cid)})
    found = {"ot": [], "by": []}

    def walk(o):
        if isinstance(o, dict):
            if o.get("id") == "ot-findings":
                found["ot"] += [r[1] for r in o.get("rows") or []]
            if o.get("label") == "Discovered by":
                found["by"].append(o.get("value"))
            for x in o.values():
                walk(x)
        elif isinstance(o, list):
            for x in o:
                walk(x)
    walk(model)
    assert sorted(found["ot"]) == ["azure-devops", "industrial-ics"] and sorted(found["by"]) == sorted(found["ot"])
    assert {ado["id"], ics["id"]} <= {v["id"] for v in js.load_vulnerabilities(world.cid)}


# ------------------------------------------------------------------------------------------------ unchanged (RC5 = rc6)
@pytest.mark.parametrize("declared", ["pentest", "", "  "])
def test_root_naming_itself_or_nobody_gets_its_session_agent(world, declared):
    world.init(ROOT)
    v = world.stored(world.push(ROOT, declared, "own"))
    assert (v["discovered_by_agent"], v.get("agent_source")) == ("pentest", "session")
    assert "relayed_by_agent" not in v and "discovered_by_agent_declared" not in v


@pytest.mark.parametrize("declared", ["php", "nodejs", "pentest", "azure-devops", "industrial-ics", ""])
def test_a_sub_agent_session_is_never_another_author(world, declared):
    """No usurpation: an identified sub-agent gets its own agent, whatever it declares (the orchestrator included)."""
    world.init(ROOT)
    v = world.stored(world.push(PHP, declared, f"sub-{declared or 'none'}"))
    assert (v["discovered_by_agent"], v.get("agent_source")) == ("php", "session")
    assert v.get("discovered_by_agent_declared") == (declared if declared not in ("", "php") else None)
    assert "relayed_by_agent" not in v
    assert world.dispatched() == ["php"]


def test_nested_sub_agents_cannot_attribute_either(world):
    """Nested delegation: graphql (child of firmware) and firmware relaying graphql's finding keep their own agent."""
    world.init(ROOT)
    deep = world.stored(world.push(GQL, "azure-devops", "deep"))
    mid = world.stored(world.push(FW, "graphql", "mid-relay"))
    assert (deep["discovered_by_agent"], deep.get("discovered_by_agent_declared"), deep.get("agent_source")) == \
        ("graphql", "azure-devops", "session")
    assert (mid["discovered_by_agent"], mid.get("discovered_by_agent_declared"), mid.get("agent_source")) == \
        ("firmware", "graphql", "session")
    assert "relayed_by_agent" not in deep and "relayed_by_agent" not in mid


def test_a_call_without_session_keeps_the_declared_name(world):
    """No session (plugin absent, manual client) in an API-launched run: the declared name, no session source."""
    world.headers[RB.RUN_KEY_HEADER] = KEY
    world.init(None)
    v = world.stored(world.push(None, "php", "no-session"))
    assert v["discovered_by_agent"] == "php"
    assert not {"agent_source", "relayed_by_agent", "discovered_by_agent_declared"} & set(v)


def test_without_session_nothing_reaches_a_session_bound_campaign(world):
    world.init(ROOT)
    r = world.push(None, "php", "keyless")
    assert r.get("vuln_id") is None and js.load_vulnerabilities(world.cid) == []


@pytest.mark.parametrize("session", ["ses_r01ghost000ZZZZZZZZ", "not-a-session"])
def test_a_session_the_store_cannot_resolve_writes_nothing(world, session):
    world.init(ROOT)
    r = world.push(session, "php", "ghost")
    assert r.get("vuln_id") is None and js.load_vulnerabilities(world.cid) == []


def test_a_root_that_cannot_be_established_is_never_the_root(world):
    """A session whose agent is known but whose root the store cannot resolve (launcher key: the write is allowed)
    keeps the session agent, as in RC5: the relay rule never applies on a guess."""
    world.headers[RB.RUN_KEY_HEADER] = KEY
    world.init(ROOT)
    v = world.stored(world.push(ORPHAN, "nodejs", "orphan"))
    assert (v["discovered_by_agent"], v.get("discovered_by_agent_declared"), v.get("agent_source")) == \
        ("php", "nodejs", "session")
    assert "relayed_by_agent" not in v
