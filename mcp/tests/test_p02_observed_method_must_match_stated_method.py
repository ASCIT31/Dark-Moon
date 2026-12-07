"""P-02 (code audit of rc6, proof_class._is_the_designated_request): a cited, successful READ (GET 200) whose recorded
inputs hold every value the finding documents was « Consequence demonstrated » (basis ledger) for a finding whose
request states a WRITE method (POST, PUT...): a read of the resource is not the documented write, so the server cannot
say the write's consequence was shown. Rule now: when the finding states the method(s) of its request, the operation
must have been recorded with one of them; otherwise the finding keeps the prudent class (identified_live, « declared »).
A finding that states no method (endpoint URL / evidence command whose method is the default GET) is unchanged.

Accepted cost (same rule as R2-02 iteration 3: two cases the server cannot tell apart get the prudent class): the text
inference of the run ledger records ``wget --post-data`` / ``curl -T`` as GET, so such a real write documented by a raw
POST / PUT request is now « declared » as well."""
from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from api import json_storage as js, proof_class as pc

H, P, S = "h_fp", "p_fp", "svc_80"
DOC = ("v_payload", "v_amount")


def _line(method, inputs=DOC):
    return {"ex": "x1", "h": [H], "k": [S], "i": list(inputs), "e": [[H, method, P, 200, "anon", "ok"]]}


def _qualify(observed, stated, inputs=DOC):
    facts = pc.finding_facts([_line(observed, inputs)], {H}, ["x1"], [(H, P, (S,), tuple(stated), DOC, True)])
    assert facts["linked"] == 1                       # the cited operation still LINKS the finding (unchanged)
    r = pc.qualify_finding(None, "exploited", facts, "production")
    return r["proof_class"], r["proof_basis"], r["status"]


DEMONSTRATED = ("consequence_demonstrated", "ledger", "exploited")
DECLARED = ("identified_live", "declared", "exploited")


@pytest.mark.parametrize("observed,stated", [("GET", ("POST",)), ("HEAD", ("POST",)), ("GET", ("PUT",)),
                                             ("OPTIONS", ("DELETE",)), ("get", ("post",))])
def test_p02_a_read_never_demonstrates_a_stated_write(observed, stated):
    """P-02 reproducer (finding_facts then qualify_finding): GET 200 cited, POST documented, values recorded."""
    assert _qualify(observed, stated) == DECLARED


@pytest.mark.parametrize("observed,stated", [("POST", ("POST",)), ("PUT", ("PUT",)), ("GET", ("GET",)),
                                             ("GET", ()), ("POST", ()), ("GET", ("GET", "POST")),
                                             ("POST", ("GET", "POST"))])
def test_p02_legitimate_backed_consequences_stay_demonstrated(observed, stated):
    """The observed method is the stated one (or the finding states none): unchanged, demonstrated."""
    assert _qualify(observed, stated) == DEMONSTRATED


def test_p02_what_was_already_refused_stays_refused():
    assert _qualify("PUT", ("POST",)) == DECLARED     # a write of another method
    assert _qualify("POST", ("POST",), inputs=("v_payload",)) == DECLARED   # a documented value not recorded
    assert _qualify("POST", ()) == DEMONSTRATED       # no stated method: values decide (R2-02 iteration 3)


# ---------------------------------------------------------------- MCP scenario (run ledger: Pro)
FRAG = "e2e2e2e2"
CID = f"camp_20261206_{FRAG}"
URL = "http://10.9.0.1/api/transfer"
BODY = "to=attacker-account&amount=1000000"


@pytest.fixture
def srv(monkeypatch, tmp_path):
    pytest.importorskip("fastmcp")
    from unittest import mock
    import docker
    try:
        from api import tool_provenance as tp
    except ImportError:
        pytest.skip("no run ledger in this edition")
    monkeypatch.setattr(docker, "from_env", lambda *a, **k: mock.MagicMock())
    monkeypatch.setattr(js, "DATA_DIR", tmp_path)
    monkeypatch.setattr(js, "CAMPAIGNS_DIR", tmp_path / "campaigns")
    monkeypatch.setattr(js, "VULNERABILITIES_DIR", tmp_path / "vulnerabilities")
    monkeypatch.setattr(js, "INFRASTRUCTURE_DIR", tmp_path / "infrastructure", raising=False)
    monkeypatch.delenv("DM_TOOL_PROVENANCE", raising=False)
    monkeypatch.delenv(pc.ENV_VAR, raising=False)
    monkeypatch.setenv("DM_AGENT_EVIDENCE_TAGGING", "1")
    tp.Store.forget()
    tp._RUN_CACHE.clear()
    from src import server as s
    if not hasattr(s, "_proof_of"):
        pytest.skip("no run ledger in this edition")
    js.save_campaign({"id": CID, "name": "p02", "status": "running", "target": "shop", "stats": {}, "session_id": FRAG})
    monkeypatch.setattr(s, "_caller_run_frag", lambda: FRAG)
    s._vaults.clear()
    yield s
    s._vaults.clear()
    tp.Store.forget()
    tp._RUN_CACHE.clear()


def _op(s, monkeypatch, command):
    res = SimpleNamespace(raw_output="HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}",
                          execution_result=SimpleNamespace(exit_code=0, duration=0.1, stderr=""))
    monkeypatch.setattr(s.executor, "execute", lambda **k: res)
    return re.search(r"op_[0-9a-f]{16}", s.execute_command(command)).group(0)


def _push(s, op):
    fid = s.dashboard_push_finding(
        campaign_id=CID, title="Unauthorised transfer", severity="critical", cvss_score=9.1, category="bola",
        status="exploited", description="d", discovered_by_agent="nodejs", endpoint=URL, evidence_logs=f"{op}: done",
        raw_request=f"POST /api/transfer HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n{BODY}")["vuln_id"]
    v = next(x for x in js.load_vulnerabilities(CID) if x["id"] == fid)
    return v["proof_class"], v["proof_basis"], v["status"]


def test_p02_mcp_a_cited_get_with_the_values_does_not_demonstrate_the_stated_post(srv, monkeypatch):
    op = _op(srv, monkeypatch, f"curl -si '{URL}?{BODY}'")
    assert _push(srv, op) == DECLARED


def test_p02_mcp_the_cited_post_of_the_stated_request_is_demonstrated(srv, monkeypatch):
    op = _op(srv, monkeypatch, f"curl -si -X POST {URL} -d '{BODY}'")
    assert _push(srv, op) == DEMONSTRATED
