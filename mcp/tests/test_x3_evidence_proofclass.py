"""Lot X3 (Community, 03/12/2026) — F6 server proof class (no run ledger in this edition: « declared », lowered by
code), F7 agent from the calling session, F8 operator environment class, B2 scenarios S1 / S4 / S5 / S6, report.

Deterministic: no LLM, no network. The REAL MCP tool functions and the real read side are used."""
from __future__ import annotations

import json
import sqlite3
import sys
import types
from types import SimpleNamespace
from unittest import mock

import pytest

from api import attack_paths, json_storage as js, proof_class as pc
from api import run_binding as RB
from tests.exec_store import isolate

pytest.importorskip("fastmcp")


class Toolbox:
    def __init__(self, answer):
        self.calls, self.answer = [], answer

    def execute_command(self, argv, timeout=None):
        self.calls.append(argv)
        return SimpleNamespace(stdout=json.dumps(self.answer), exit_code=0, success=True)


HTTP_OK = {"ok": True, "frames_sent": 1, "status_line": "HTTP/1.1 200 OK", "headers": {}, "title": "x",
           "body_excerpt": "x", "body_bytes": 1, "wire": {"writes": 1, "records": []}}


@pytest.fixture
def srv(monkeypatch, tmp_path):
    import docker
    monkeypatch.setattr(docker, "from_env", lambda *a, **k: mock.MagicMock())
    monkeypatch.delenv(RB.RUN_KEY_ENV, raising=False)
    monkeypatch.delenv(pc.ENV_VAR, raising=False)
    isolate(monkeypatch, tmp_path)
    import fastmcp.server.dependencies as deps
    monkeypatch.setattr(deps, "get_http_headers", lambda include_all=False: {})
    from src import server as s
    cid = s.dashboard_init_campaign(session_id="mcpsess1", target_host="plant-lab", target_ip="10.9.0.1")["campaign_id"]
    s._test_cid = cid
    return s


def push(s, **kw):
    base = dict(campaign_id=s._test_cid, severity="high", cvss_score=8.0, category="x", status="confirmed",
                description="d", endpoint="10.9.0.7:502", discovered_by_agent="t")
    base.update(kw)
    return s.dashboard_push_finding(**base)


def stored(s, fid):
    return next(v for v in js.load_vulnerabilities(s._test_cid) if v["id"] == fid)


def _paths(s):
    from api.infrastructure_graph import build_infrastructure
    c = js.load_campaign(s._test_cid)
    inf = build_infrastructure(s._test_cid, c)
    return attack_paths.build_paths(c, inf["nodes"], inf["edges"], inf["vulnerabilities"], include_steps=True)


# ------------------------------------------------------------------------------------------------ F6
def test_a_declared_artefact_observation_is_never_stored_confirmed(srv):
    r = push(srv, title="S7 PLC STOP observed in capture", status="confirmed", proof_class="SUSPECTED",
             discovered_by_agent="industrial-ics")
    v = stored(srv, r["vuln_id"])
    assert (v["status"], v["status_declared"], v["proof_class"], v["proof_basis"]) == \
        ("unconfirmed", "confirmed", "observed_in_artefact", "declared")
    assert "artefact_observation_never_confirmed" in r["proof_class_warning"]


def test_confirmed_lab_in_production_is_lowered(srv):
    v = stored(srv, push(srv, title="x", proof_class="confirmed_lab")["vuln_id"])
    assert (v["proof_class"], v["environment_class"]) == ("identified_live", "production")


def test_without_ledger_a_declared_link_is_hypothetical(srv):
    a = push(srv, title="Historian leaks token", status="exploited", endpoint="http://10.20.0.9/api")["vuln_id"]
    b = push(srv, title="RTU page with leaked token", status="exploited", endpoint="http://10.20.0.5/share",
             enabled_by=[a])["vuln_id"]
    doc = _paths(srv)
    links = [l for l in doc["observed_links"] if l["kind"] == "D"]
    assert links and all(l["proof_class"] == "hypothetical" for l in links)
    assert all(p["proof_class"] == "hypothetical" for p in doc["paths"] if {a, b} <= set(p["finding_ids"]))


# ------------------------------------------------------------------------------------------------ F7 / B2-S5
def _opencode_db(tmp_path):
    db = tmp_path / "opencode.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, title TEXT)")
    c.execute("CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT)")
    c.execute("INSERT INTO session VALUES ('ses_child001AAAA', 'ses_root0001AAAA', 'OT (@industrial-ics subagent)')")
    c.execute("INSERT INTO message VALUES ('m1', 'ses_child001AAAA', 1, ?)", (json.dumps({"agent": "industrial-ics"}),))
    c.commit()
    c.close()
    return db


def test_agent_comes_from_the_calling_session(srv, monkeypatch, tmp_path):
    mod = types.ModuleType("api.run_context")
    db = _opencode_db(tmp_path)
    mod.current_session = lambda: "ses_child001AAAA"
    mod.frozen = lambda: db
    # the campaign-identity lot (api.run_context.identity) is consulted for the run key; this test is about the agent
    # name only, so the stub reports no identified run (historical key resolution) — integration-safe.
    mod.identity = lambda db=None, session=None: types.SimpleNamespace(state="absent", session=None, root=None, key=None,
                                                                      is_subagent=False)
    monkeypatch.setitem(sys.modules, "api.run_context", mod)
    import api
    monkeypatch.setattr(api, "run_context", mod, raising=False)
    v = stored(srv, push(srv, title="x", discovered_by_agent="ot-ics")["vuln_id"])
    assert (v["discovered_by_agent"], v["discovered_by_agent_declared"]) == ("industrial-ics", "ot-ics")
    assert [a["agent"] for a in js.load_campaign(srv._test_cid)["agents_dispatched"]] == ["industrial-ics"]


def test_without_run_context_the_historical_behaviour_applies(srv, monkeypatch):
    monkeypatch.setitem(sys.modules, "api.run_context", None)
    v = stored(srv, push(srv, title="z", discovered_by_agent="nodejs")["vuln_id"])
    assert v["discovered_by_agent"] == "nodejs" and "agent_source" not in v


# ------------------------------------------------------------------------------------------------ B2-S1 / S6 / S4
def test_b2_s1_a_service_without_parent_is_attached_to_the_host_node_of_the_same_asset(srv):
    from api.infrastructure_graph import build_infrastructure
    cid = srv._test_cid
    host = srv.dashboard_push_infra_node(campaign_id=cid, node_type="host", label="10.9.0.5", host="10.9.0.5",
                                         technology="BusyBox")["node_id"]
    gw = srv.dashboard_push_infra_node(campaign_id=cid, node_type="service", label="Modbus 502", host="10.9.0.5",
                                       port=502, technology="Modbus/TCP")["node_id"]
    inf = build_infrastructure(cid, js.load_campaign(cid))
    assert {e["to"]: e["from"] for e in inf["edges"]}.get(gw) == host


@pytest.mark.parametrize("cat", ["missing_authentication", "authentication_bypass", "broken_access_control",
                                 "unauthenticated_write"])
def test_b2_s6_same_hypothesis_whatever_the_category(srv, cat):
    nn = srv.dashboard_push_infra_node(campaign_id=srv._test_cid, node_type="service", label="plc", host="10.9.0.7",
                                       port=502, technology="Modbus/TCP")["node_id"]
    push(srv, title="Unauthenticated Modbus write accepted by 10.9.0.7", category=cat, status="confirmed", node_id=nn)
    inferred = [p for p in _paths(srv)["paths"] if p["provenance"] == "inferred"]
    assert len(inferred) == 1 and inferred[0]["proof_class"] == "hypothetical"


def test_b2_s4_passive_observations_stay_hypothetical(srv):
    o1 = push(srv, title="Password in clear in export", category="cleartext_credentials", proof_class="observed_in_artefact")
    o2 = push(srv, title="S7 STOP observed", category="missing_authentication", proof_class="observed_in_artefact",
              enabled_by=[o1["vuln_id"]])
    for r in (o1, o2):
        assert stored(srv, r["vuln_id"])["status"] == "unconfirmed"
    doc = _paths(srv)
    assert all(p["proof_class"] == "hypothetical" for p in doc["paths"])


# ------------------------------------------------------------------------------------------------ report
def test_report_shows_the_validation_and_the_ot_section():
    from api.exec_core import report_model
    findings = [{"id": "v1", "title": "S7 STOP observed", "severity": "high", "status": "unconfirmed", "category": "x",
                 "discovered_by_agent": "industrial-ics", "proof_class": "observed_in_artefact",
                 "proof_basis": "declared", "environment_class": "production", "evidence": {}}]
    model = report_model.build({"edition": "community", "campaign": {"id": "c", "agents_dispatched": []},
                                "findings": findings})
    dump = json.dumps(model)
    assert "Validation" in dump and "declared by the agent, not verified by the server" in dump
    assert "NOT TESTED" in dump


def test_report_labels_match_the_proof_class_module():
    from api.exec_core import report_model
    assert report_model.FINDING_PROOF_LABELS == pc.FINDING_LABELS
    v = {"proof_class": "confirmed_lab", "proof_basis": "declared", "environment_class": "lab"}
    assert report_model._validation_label(v) == pc.finding_label(v)


def test_w19_m5_without_ledger_a_declared_proof_is_never_above_identified(srv):
    v = stored(srv, push(srv, title="SQLi", status="exploited", endpoint="http://shop/x")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"], v["status"]) == ("identified_live", "declared", "exploited")
    v = stored(srv, push(srv, title="Lab", proof_class="consequence_demonstrated", status="exploited")["vuln_id"])
    assert v["proof_class"] == "identified_live"


@pytest.mark.parametrize("status", ["confirmed", "exploited"])
def test_w19_m5_pcap_stop_citing_its_artefact_analysis_is_never_confirmed(srv, status):
    r = push(srv, title="S7 PLC STOP Command Accepted Without Authentication", status=status,
             evidence_commands="darkmoon_ot_assess parse /data/inputs/local/plant.pcap", discovered_by_agent="industrial-ics")
    v = stored(srv, r["vuln_id"])
    assert (v["proof_class"], v["status"], v["status_declared"]) == ("observed_in_artefact", "unconfirmed", status)

