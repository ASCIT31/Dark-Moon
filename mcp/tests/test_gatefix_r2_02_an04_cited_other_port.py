"""R2-02 (release gate, residue of AN-04, evidence tagging ON): a CITED operation on the same host and the same path
as the request a finding designates was taken as the demonstration of its effect whatever its PORT — the ledger
identifies a request by (host, path template) only. « POST http://10.9.0.1:9090/rest/user/login » cited by a finding on
« http://10.9.0.1:8443/rest/user/login » gave « Consequence demonstrated », verified by the server.

Rule now (api/proof_class.finding_facts, server._designated_operations): a designated request carries the service
(host:port) it is designated on — the port of its URL, of its evidence command, of its Host header, else the service
of the finding; a cited operation whose recorded port keys name none of them is another service: it still links the
finding (identification unchanged) but demonstrates nothing. Compared only when both sides are known.
NOT compared (documented limit): the method and the query / body — the ledger keeps neither query nor body and its
method is inferred from the command text (a strict comparison lowers legitimate proofs: wget --post-data, curl -T)."""
from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from api import json_storage as js, proof_class as pc

FRAG = "a7a7a7a7"
CID = f"camp_20261204_{FRAG}"
DEMONSTRATED = ("consequence_demonstrated", "ledger", "exploited")
DECLARED = ("identified_live", "declared", "exploited")

# ---------------------------------------------------------------- pure part (both editions)
H, P, S8443, S9090, S80 = "h_fp", "p_fp", "svc_8443", "svc_9090", "svc_80"


def _line(ports, status=200, verdict="ok"):
    ln = {"ex": "x1", "h": [H], "i": ["v_doc"], "e": [[H, "POST", P, status, "anon", verdict]]}
    if ports is not None:
        ln["k"] = list(ports)
    return ln


def _facts(line, requests, services=(), cited=("x1",)):
    # R2-02 iteration 3: a designated request shows an effect only when the finding documents it and the operation
    # recorded that value — every designation of this file documents « v_doc », which the operation recorded, so
    # that the PORT alone decides here (the assertions below are unchanged)
    requests = [(tuple(r) + ((),) * (4 - len(r)))[:4] + (("v_doc",), True)
                if isinstance(r, (list, tuple)) and len(r) >= 2 else r for r in requests]
    f = pc.finding_facts([line], {H}, cited, requests, services)
    return f["linked"], f["linked_success"]


def test_r2_02_a_cited_operation_on_another_port_than_the_designated_request_shows_no_effect():
    assert _facts(_line([S9090]), [(H, P, (S8443,))]) == (1, 0)                   # the defect
    assert _facts(_line([S9090]), [(H, P, S8443)]) == (1, 0)                      # (a single service as a string)
    assert _facts(_line([S9090]), [(H, P)], services=[S8443]) == (1, 0)           # request named without a port
    assert _facts(_line([S9090]), [(H, P, ())], services=[S8443]) == (1, 0)
    f = pc.finding_facts([_line([S9090])], {H}, ["x1"], [(H, P, (S8443,), (), ("v_doc",), True)])
    assert pc.qualify_finding(None, "exploited", f, "production")["proof_class"] == "identified_live"


def test_r2_02_the_designated_request_on_its_own_port_still_demonstrates():
    """LEGITIMATE: nothing a correct proof relied on is lost."""
    assert _facts(_line([S8443]), [(H, P, (S8443,))]) == (1, 1)
    assert _facts(_line([S8443, S9090]), [(H, P, (S8443,))]) == (1, 1)            # a command naming several ports
    assert _facts(_line([S8443]), [(H, P)], services=[S8443]) == (1, 1)
    assert _facts(_line([S9090]), [(H, P, (S80,)), (H, P, (S9090,))]) == (1, 1)   # designated by endpoint AND command
    f = pc.finding_facts([_line([S8443])], {H}, ["x1"], [(H, P, (S8443,), (), ("v_doc",), True)])
    assert pc.qualify_finding(None, "exploited", f, "production")["proof_class"] == "consequence_demonstrated"


def test_r2_02_nothing_is_compared_when_a_side_is_unknown():
    """LEGITIMATE (unchanged): no port key in the ledger line, or a request designated without any known service."""
    assert _facts(_line(None), [(H, P, (S8443,))]) == (1, 1)
    assert _facts(_line([]), [(H, P, (S8443,))]) == (1, 1)
    assert _facts(_line([S9090]), [(H, P)]) == (1, 1)
    assert _facts(_line([S9090]), [(H, P, ())]) == (1, 1)
    assert _facts(_line([S9090]), [(H, P, (S8443,)), (H, P)]) == (1, 1)           # one designation of it has no port


def test_r2_02_the_port_never_raises_anything_and_never_changes_the_link():
    """NEGATIVE: the right port with a refused answer shows nothing; not cited shows nothing; the request still LINKS
    the finding on another port exactly as before (identification unchanged)."""
    assert _facts(_line([S8443], status=401, verdict="denied"), [(H, P, (S8443,))]) == (1, 0)
    assert _facts(_line([S8443]), [(H, P, (S8443,))], cited=()) == (1, 0)
    assert _facts(_line([S9090]), [(H, P, (S8443,))], cited=()) == (1, 0)
    assert _facts(_line([S8443]), [("other", P, (S8443,))]) == (1, 0)             # cited, another request: nothing
    assert _facts(_line([S8443]), [(H, P, (S8443,)), "junk", (H,), None]) == (1, 1)   # malformed designations ignored


# ---------------------------------------------------------------- MCP scenarios (run ledger: Pro)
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
    js.save_campaign({"id": CID, "name": "r2", "status": "running", "target": "shop", "stats": {}, "session_id": FRAG})
    monkeypatch.setattr(s, "_caller_run_frag", lambda: FRAG)
    monkeypatch.setattr(s, "_run_campaign_record", lambda: {"id": CID})
    s._vaults.clear()
    yield s
    s._vaults.clear()
    tp.Store.forget()
    tp._RUN_CACHE.clear()


def _op(s, monkeypatch, command, stdout="HTTP/1.1 200 OK\r\n\r\n{\"token\":\"synthetic\"}"):
    res = SimpleNamespace(raw_output=stdout, execution_result=SimpleNamespace(exit_code=0, duration=0.1, stderr=""))
    monkeypatch.setattr(s.executor, "execute", lambda **k: res)
    return re.search(r"op_[0-9a-f]{16}", s.execute_command(command)).group(0)


def _push(s, **kw):
    base = dict(campaign_id=CID, title="Auth bypass by SQL injection", severity="critical", cvss_score=9.1,
                category="sqli", status="exploited", description="d", discovered_by_agent="nodejs")
    base.update(kw)
    fid = s.dashboard_push_finding(**base)["vuln_id"]
    v = next(v for v in js.load_vulnerabilities(CID) if v["id"] == fid)
    return v["proof_class"], v["proof_basis"], v["status"]


# R2-02 iteration 3: the payload is in the QUERY and every designation below documents it (endpoint URL, evidence
# command, raw request), so that the PORT alone decides — the expected classes are unchanged
QS = "?email=%27%20OR%201=1--"
LOGIN = "curl -si -X POST 'http://10.9.0.1:%s/rest/user/login" + QS.replace("%", "%%") + "'"


def test_r2_02_mcp_the_cited_operation_of_another_port_does_not_demonstrate_the_finding(srv, monkeypatch):
    """The reviewer's C03, by every way a finding designates its request."""
    op = _op(srv, monkeypatch, LOGIN % 9090)
    ev = f"{op}: admin session"
    assert _push(srv, endpoint="http://10.9.0.1:8443/rest/user/login" + QS, evidence_logs=ev) == DECLARED
    assert _push(srv, endpoint="https://10.9.0.1/rest/user/login" + QS, evidence_logs=ev) == DECLARED
    assert _push(srv, endpoint="/rest/user/login" + QS, evidence_logs=ev, evidence_commands=LOGIN % 8443) == DECLARED
    assert _push(srv, endpoint="/rest/user/login" + QS, evidence_logs=ev,
                 raw_request="POST /rest/user/login" + QS + " HTTP/1.1\r\nHost: 10.9.0.1:8443\r\n\r\n") == DECLARED
    assert _push(srv, endpoint="10.9.0.1:8443", evidence_logs=ev,
                 raw_request="POST /rest/user/login" + QS + " HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n") == DECLARED
    # identification is unchanged: the cited operation still links the finding (a « confirmed » status keeps ledger)
    assert _push(srv, status="confirmed", endpoint="http://10.9.0.1:8443/rest/user/login",
                 evidence_logs=ev) == ("identified_live", "ledger", "confirmed")


def test_r2_02_mcp_the_cited_operation_on_the_designated_port_still_demonstrates_it(srv, monkeypatch):
    """LEGITIMATE proofs, by every way a finding designates its request."""
    op = _op(srv, monkeypatch, LOGIN % 8443)
    ev = f"{op}: admin session"
    assert _push(srv, endpoint="http://10.9.0.1:8443/rest/user/login" + QS, evidence_logs=ev) == DEMONSTRATED
    assert _push(srv, endpoint="/rest/user/login" + QS, evidence_logs=ev, evidence_commands=LOGIN % 8443) == DEMONSTRATED
    assert _push(srv, endpoint="/rest/user/login" + QS, evidence_logs=ev,
                 raw_request="POST /rest/user/login" + QS + " HTTP/1.1\r\nHost: 10.9.0.1:8443\r\n\r\n") == DEMONSTRATED
    assert _push(srv, endpoint="10.9.0.1:8443", evidence_logs=ev,
                 raw_request="POST /rest/user/login" + QS + " HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n") == DEMONSTRATED
    assert _push(srv, endpoint="/rest/user/login" + QS, evidence_logs=ev,                 # no port known anywhere
                 raw_request="POST /rest/user/login" + QS + " HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n") == DEMONSTRATED
    # the evidence command is the operation itself, on another port than the finding's endpoint: its OWN port counts
    assert _push(srv, endpoint="http://10.9.0.1/app", evidence_logs=ev, evidence_commands=LOGIN % 8443) == DEMONSTRATED


def test_r2_02_mcp_default_ports_are_the_same_service(srv, monkeypatch):
    """LEGITIMATE: « http://h/x » is « h:80 », « https://h/x » is « h:443 », written with or without the port."""
    op = _op(srv, monkeypatch, "curl -si -X POST 'http://10.9.0.1/rest/user/login" + QS + "'")
    assert _push(srv, endpoint="http://10.9.0.1:80/rest/user/login" + QS, evidence_logs=op) == DEMONSTRATED
    assert _push(srv, endpoint="http://10.9.0.1/rest/user/login" + QS, evidence_logs=op) == DEMONSTRATED
    op = _op(srv, monkeypatch, "curl -ski -X POST 'https://10.9.0.1:443/api/admin/keys" + QS + "'")
    assert _push(srv, endpoint="https://10.9.0.1/api/admin/keys" + QS, evidence_logs=op) == DEMONSTRATED
