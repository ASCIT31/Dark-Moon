"""R2-02, iteration 3 (release closure, PRUDENT qualification of proofs): « it is impossible to deduce a security
consequence from the generic success of an operation ». After iteration 2, a cited operation on the host, port and
path a finding designates, answered 2xx, was « Consequence demonstrated » as soon as the ledger did not prove it was a
plain read: the same GET written with ``--silent``, under ``timeout``, with an ``Accept`` header or ``-w``, a benign
query of 6 characters or more, a benign POST body — all « demonstrated », because the run ledger keeps ONE flat list
of input fingerprints per operation and cannot tell a client option, a benign value and a payload apart.

Rule now (api/proof_class._is_the_designated_request): the cited operation shows the finding's effect only when a
value the ledger RECORDED ties it to what the finding DOCUMENTS of its request — every documented input value
(query of the endpoint / evidence command / raw request, body of the raw request, data arguments of the evidence
command) is among the operation's recorded inputs; or the finding states a write method, documents no content, and
the operation was recorded with that method. Otherwise the finding keeps the existing conservative class:
``identified_live``, « declared by the agent, not verified by the server » — the finding, its status, its evidence
and its link to the operation are kept. Two cases the server cannot tell apart get the same (prudent) class: a
legitimate proof whose finding documents nothing of its request is « declared » too (H2 Q04, R2 P01 / P02).

Datasets: generic successful operation, contradictory proof, missing data, backed consequence (below); directly
associated observation and insufficient proof (status / link tests); old and new report (label tests)."""
from __future__ import annotations

import re
from types import SimpleNamespace

import pytest

from api import json_storage as js, proof_class as pc

FRAG = "d3d3d3d3"
CID = f"camp_20261206_{FRAG}"
DEMONSTRATED = ("consequence_demonstrated", "ledger", "exploited")
DECLARED = ("identified_live", "declared", "exploited")

# ---------------------------------------------------------------- pure part (both editions)
H, P, S = "h_fp", "p_fp", "svc_80"


def _line(method="GET", inputs=(), src=None, status=200, verdict="ok"):
    ln = {"ex": "x1", "h": [H], "k": [S], "i": list(inputs), "e": [[H, method, P, status, "anon", verdict]]}
    if src:
        ln["src"] = src
    return ln


def _effect(line, *requests):
    f = pc.finding_facts([line], {H}, ["x1"], list(requests))
    assert f["linked"] == 1                    # the citation and the designated request always LINK the finding
    return f["linked_success"]


def test_r2_02_a_cited_request_the_finding_documents_nothing_of_shows_no_effect():
    """Generic successful operation: whatever the operation recorded, nothing ties it to the finding."""
    for req in ((H, P), (H, P, (S,)), (H, P, (S,), ()), (H, P, (S,), (), (), False)):
        for method in ("GET", "HEAD", "POST", "PUT", "DELETE"):
            for inputs in ((), ("a_host", "a_path"), ("--silent",), ("payload", "password")):
                assert _effect(_line(method, inputs), req) == 0, (req, method, inputs)
    f = pc.finding_facts([_line("POST", ("payload",))], {H}, ["x1"], [(H, P, (S,), (), (), False)])
    r = pc.qualify_finding(None, "exploited", f, "production")
    assert (r["proof_class"], r["proof_basis"], r["status"]) == DECLARED
    assert "no_operation_showing_the_effect" in r["reasons"]


def test_r2_02_every_documented_value_must_be_among_the_recorded_inputs():
    doc = (H, P, (S,), (), ("v_union", "v_select"), True)
    assert _effect(_line("GET", ("a_path", "v_union", "v_select", "--silent")), doc) == 1      # backed consequence
    assert _effect(_line("POST", ("v_select", "v_union")), doc) == 1
    assert _effect(_line("GET", ("v_union", "v_select"), src="tap"), doc) == 1                 # wire values count too
    assert _effect(_line("GET", ("a_path", "v_union")), doc) == 0          # CONTRADICTORY: only a part (a name in common)
    assert _effect(_line("POST", ("benign",)), doc) == 0
    assert _effect(_line("GET", ()), doc) == 0
    assert _effect(_line("GET", ("v_union", "v_select"), status=401, verdict="refused"), doc) == 0   # refused: no effect
    f = pc.finding_facts([_line("GET", ("v_union", "v_select"))], {H}, [], [doc])
    assert (f["linked"], f["linked_success"]) == (1, 0)                    # not cited: linked, never demonstrated (AN-05)
    f = pc.finding_facts([_line("GET", ("v_union", "v_select"))], {H}, ["x1"], [doc])
    assert pc.qualify_finding(None, "exploited", f, "production")["proof_class"] == "consequence_demonstrated"
    # two designations of the same request add up: what one documents is required of the operation
    assert _effect(_line("GET", ("v_union",)), (H, P, (S,), (), ("v_union",), True), (H, P, (S,), (), ("v_other",), True)) == 0


def test_r2_02_a_stated_write_without_content_is_the_whole_request():
    said = (H, P, (S,), ("DELETE",), (), False)
    assert _effect(_line("DELETE"), said) == 1
    assert _effect(_line("delete"), (H, P, (S,), ("delete",), (), False)) == 1
    assert _effect(_line("POST"), said) == 0                               # CONTRADICTORY: another write
    assert _effect(_line("GET", ("--upload",)), said) == 0                 # a recorded read is not the stated write
    assert _effect(_line("GET"), (H, P, (S,), ("GET",), (), False)) == 0   # a stated read without content: a plain fetch
    # MISSING DATA: content the finding documents but the ledger cannot hold (values under 6 characters)
    assert _effect(_line("PUT"), (H, P, (S,), ("PUT",), (), True)) == 0
    # two designations of the same request add up: content documented by one is not « no content » for the other
    assert _effect(_line("DELETE"), (H, P, (S,), ("DELETE",), (), True), (H, P, (S,), (), (), False)) == 0
    # documented values AND a stated write of another method: contradiction wins
    assert _effect(_line("POST", ("v_union",)), (H, P, (S,), ("DELETE",), ("v_union",), True)) == 0
    assert _effect(_line("GET", ("v_union",)), (H, P, (S,), ("POST",), ("v_union",), True)) == 0   # P-02: wget --post-data read as GET stays declared


def test_r2_02_the_port_rule_of_iteration_1_still_applies_first():
    doc = (H, P, ("svc_8443",), (), ("v_union",), True)
    assert _effect(_line("GET", ("v_union",)), doc) == 0                   # recorded on port 80, designated on 8443
    assert _effect(dict(_line("GET", ("v_union",)), k=["svc_8443"]), doc) == 1


def test_r2_02_the_display_tells_declaration_observation_and_verified_consequence_apart():
    """Existing fields only (proof_class, proof_basis, status): three distinct labels."""
    doc = (H, P, (S,), (), ("v_union",), True)
    backed = pc.finding_facts([_line("GET", ("v_union",))], {H}, ["x1"], [doc])
    generic = pc.finding_facts([_line("GET", ("--silent",))], {H}, ["x1"], [(H, P, (S,), (), (), False)])
    verified = pc.qualify_finding(None, "exploited", backed, "production")
    declared = pc.qualify_finding(None, "exploited", generic, "production")
    observed = pc.qualify_finding(None, "confirmed", generic, "production")
    assert pc.finding_label(verified).startswith("Consequence demonstrated")
    assert "not verified" not in pc.finding_label(verified)
    assert pc.finding_label(declared).startswith("Identified · declared by the agent, not verified by the server")
    assert (observed["proof_class"], observed["proof_basis"]) == ("identified_live", "ledger")
    assert pc.finding_label(observed).startswith("Identified on the live target")
    assert set(verified) == set(declared) == set(observed)                 # no field added nor removed
    assert declared["status"] == "exploited"                               # the agent's status is kept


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


def _op(s, monkeypatch, command, stdout="HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}"):
    res = SimpleNamespace(raw_output=stdout, execution_result=SimpleNamespace(exit_code=0, duration=0.1, stderr=""))
    monkeypatch.setattr(s.executor, "execute", lambda **k: res)
    return re.search(r"op_[0-9a-f]{16}", s.execute_command(command)).group(0)


def _push(s, **kw):
    base = dict(campaign_id=CID, title="Finding", severity="critical", cvss_score=9.1, category="injection",
                status="exploited", description="d", discovered_by_agent="nodejs")
    base.update(kw)
    fid = s.dashboard_push_finding(**base)["vuln_id"]
    return next(v for v in js.load_vulnerabilities(CID) if v["id"] == fid)


def _cls(v):
    return v["proof_class"], v["proof_basis"], v["status"]


U = "http://10.9.0.1/admin/console"
L = "http://10.9.0.1/rest/user/login"
INJ = "email=%27%20OR%201=1--&password=x"
FORMS = [  # label, kind, command, finding
 ("plain GET (I08)", "generic", f"curl -si {U}", dict(endpoint=U)),
 ("plain GET --silent --include", "generic", f"curl --silent --include {U}", dict(endpoint=U)),
 ("plain GET under timeout 10", "generic", f"timeout 10 curl -si {U}", dict(endpoint=U)),
 ("plain GET with Accept header", "generic", f"curl -si -H 'Accept: application/json' {U}", dict(endpoint=U)),
 ("plain GET with -w http_code", "generic", f"curl -s -o /dev/null -w '%{{http_code}}' {U}", dict(endpoint=U)),
 ("plain GET, same command given as evidence", "generic", f"curl --silent --include {U}", dict(endpoint=U, evidence_commands=f"curl --silent --include {U}")),
 ("benign short query ?q=shoes (C06)", "generic", "curl -si 'http://10.9.0.1/search?q=shoes'", dict(endpoint="http://10.9.0.1/search")),
 ("benign long query, nothing documented", "generic", "curl -si 'http://10.9.0.1/search?q=sneakers'", dict(endpoint="http://10.9.0.1/search")),
 ("benign POST body, nothing documented", "generic", f"curl -si -X POST {L} -d 'email=someone@shop.test&password=wrongpass'", dict(endpoint=L)),
 ("benign POST, finding documents ANOTHER body", "contra", f"curl -si -X POST {L} -d 'email=someone@shop.test&password=wrongpass'", dict(endpoint=L, raw_request=f"POST /rest/user/login HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n{INJ}")),
 ("benign query, finding documents ANOTHER query", "contra", "curl -si 'http://10.9.0.1/search?q=sneakers'", dict(endpoint="http://10.9.0.1/search?q=%27%20UNION%20SELECT%20password")),
 ("GET cited for a stated DELETE (C04)", "contra", "curl -si http://10.9.0.1/api/v2/invoices/list", dict(endpoint="10.9.0.1:80", raw_request="DELETE /api/v2/invoices/list HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n")),
 ("POST cited for a stated DELETE", "contra", "curl -si -X POST http://10.9.0.1/api/v2/invoices/list -d 'filter=unpaid-2026'", dict(endpoint="10.9.0.1:80", raw_request="DELETE /api/v2/invoices/list HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n")),
 ("GET injection, NOT documented (H2 Q04)", "missing", "curl -si 'http://10.9.0.1/api/users/export?id=1%20OR%201=1'", dict(endpoint="http://10.9.0.1/api/users/export")),
 ("POST injection, NOT documented (R2 P01)", "missing", f"curl -si -X POST {L} -d '{INJ}'", dict(endpoint=L)),
 ("PUT role=admin, raw request (R2 P02: short values)", "missing", "curl -si -X PUT http://10.9.0.1:8080/api/v2/profile/role -d 'role=admin'", dict(endpoint="10.9.0.1:8080", raw_request="PUT /api/v2/profile/role HTTP/1.1\r\nHost: 10.9.0.1:8080\r\n\r\nrole=admin")),
 ("GET-only exploit, nothing to document", "missing", "curl -si http://10.9.0.1/api/admin/users", dict(endpoint="http://10.9.0.1/api/admin/users")),
 ("wget --post-data, raw POST with short body", "missing", "wget -qO- -S --post-data='a=b' http://10.9.0.1/api/transfer", dict(endpoint="/api/transfer", raw_request="POST /api/transfer HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\na=b")),
 ("curl -T, raw PUT only (ledger reads GET)", "missing", "curl -si -T /tmp/shell.txt http://10.9.0.1/api/transfer", dict(endpoint="/api/transfer", raw_request="PUT /api/transfer HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n")),
 ("GET injection documented in the endpoint", "backed", "curl -si 'http://10.9.0.1/api/users/export?id=1%20OR%201=1'", dict(endpoint="http://10.9.0.1/api/users/export?id=1%20OR%201=1")),
 ("GET injection documented by the evidence command (P03)", "backed", "curl -si 'http://10.9.0.1/download?file=../../../../etc/passwd'", dict(endpoint="/download", evidence_commands="curl -si 'http://10.9.0.1/download?file=../../../../etc/passwd'")),
 ("POST injection documented by the evidence command", "backed", f"curl -si -X POST {L} -d '{INJ}'", dict(endpoint=L, evidence_commands=f"curl -si -X POST {L} -d '{INJ}'")),
 ("POST injection documented by the raw request", "backed", f"curl -si -X POST {L} -d '{INJ}'", dict(endpoint=L, raw_request=f"POST /rest/user/login HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n{INJ}")),
 ("DELETE stated by the raw request, no content", "backed", "curl -si -X DELETE http://10.9.0.1/api/v2/invoices/90412377", dict(endpoint="10.9.0.1:80", raw_request="DELETE /api/v2/invoices/90412377 HTTP/1.1\r\nHost: 10.9.0.1\r\n\r\n")),
 ("wget --post-data documented by the evidence command", "backed", "wget -qO- -S --post-data='to=evil&amount=1000000' http://10.9.0.1/api/transfer", dict(endpoint="/api/transfer", evidence_commands="wget -qO- -S --post-data='to=evil&amount=1000000' http://10.9.0.1/api/transfer")),
 ("POST with a body written glued (-dk=v), same command as evidence", "missing", f"curl -si -X POST {L} -demail=someone@shop.test", dict(endpoint=L, evidence_commands=f"curl -si -X POST {L} -demail=someone@shop.test")),
 ("DELETE given only as an evidence command", "missing", "curl -si -X DELETE http://10.9.0.1/api/v2/invoices/90412377", dict(endpoint="/api/v2/invoices/90412377", evidence_commands="curl -si -X DELETE http://10.9.0.1/api/v2/invoices/90412377")),
 ("curl -T documented by the evidence command", "backed", "curl -si -T /tmp/shell.txt http://10.9.0.1/api/transfer", dict(endpoint="/api/transfer", evidence_commands="curl -si -T /tmp/shell.txt http://10.9.0.1/api/transfer")),
]


EXPECTED = {"generic": DECLARED, "contra": DECLARED, "missing": DECLARED, "backed": DEMONSTRATED}


@pytest.mark.parametrize("label", [f[0] for f in FORMS])
def test_r2_02_mcp_datasets(srv, monkeypatch, label):
    """generic = a successful operation the finding documents nothing of; contra = the finding documents another
    request; missing = a legitimate proof whose data the finding or the ledger lacks; backed = documented AND recorded."""
    _, kind, cmd, finding = next(f for f in FORMS if f[0] == label)
    op = _op(srv, monkeypatch, cmd)
    v = _push(srv, evidence_logs=f"{op}: effect shown", **finding)
    assert _cls(v) == EXPECTED[kind]
    assert pc.finding_label(v).startswith("Consequence demonstrated" if kind == "backed"
                                          else "Identified · declared by the agent, not verified by the server")
    # everything the agent pushed is kept: status, endpoint, evidence, citation
    assert v["status"] == "exploited" and op in str(v["evidence"]) and v.get("endpoint") == finding["endpoint"]
    assert "status_declared" not in v                                      # the status was not lowered
    # directly associated observation: the SAME finding « confirmed » rests on the ledger whenever the request or
    # the service it designates ran (the link is not what this rule changes)
    c = _push(srv, status="confirmed", evidence_logs=f"{op}: seen", **finding)
    assert _cls(c) == ("identified_live", "ledger", "confirmed"), label


def test_r2_02_mcp_insufficient_proof_stays_what_it_was(srv, monkeypatch):
    """Insufficient proof (unchanged): the documented request not cited; cited but refused; cited, another request."""
    cmd = "curl -si 'http://10.9.0.1/api/users/export?id=1%20OR%201=1'"
    doc = dict(endpoint="http://10.9.0.1/api/users/export?id=1%20OR%201=1")
    op = _op(srv, monkeypatch, cmd)
    assert _cls(_push(srv, **doc)) == DECLARED                                               # not cited (AN-05)
    assert _cls(_push(srv, evidence_logs=op, **doc)) == DEMONSTRATED
    refused = _op(srv, monkeypatch, cmd, "HTTP/1.1 403 Forbidden\r\n\r\n")
    assert _cls(_push(srv, evidence_logs=refused, **doc)) == DECLARED
    home = _op(srv, monkeypatch, "curl -si http://10.9.0.1/")
    assert _cls(_push(srv, evidence_logs=home, **doc)) == DECLARED                          # AN-04


def test_r2_02_mcp_old_and_new_report_lines(srv, monkeypatch):
    """New report: the line of each finding says its stored class. Old report: a finding stored « Consequence
    demonstrated » by an earlier version is NOT requalified (the class is computed at push time, never at read time)."""
    import copy
    op = _op(srv, monkeypatch, f"curl --silent --include {U}")
    new_declared = _push(srv, title="NEWDECL generic", endpoint=U, evidence_logs=op)
    op = _op(srv, monkeypatch, "curl -si 'http://10.9.0.1/api/users/export?id=1%20OR%201=1'")
    new_backed = _push(srv, title="NEWBACK backed", endpoint="http://10.9.0.1/api/users/export?id=1%20OR%201=1", evidence_logs=op)
    vulns = js.load_vulnerabilities(CID)
    old = dict(copy.deepcopy(new_declared), id="vuln_old001", title="OLDDEMO stored by an earlier version",
               proof_class="consequence_demonstrated", proof_basis="ledger")
    js.save_vulnerabilities(CID, vulns + [old])
    assert pc.finding_label(old).startswith("Consequence demonstrated")
    from api import live_push
    text = live_push._generate_report_from_db(CID, copy.deepcopy(js.load_campaign(CID)), "")

    def line(tag):
        seg = text[text.index(f"— {tag}"):].split("\n#", 1)[0]          # its section of « VULNERABILITY DETAILS »
        return re.search(r"[^\n]*Validation[^\n]*", seg).group(0)

    assert "Identified · declared by the agent, not verified by the server" in line("NEWDECL")
    assert "Consequence demonstrated" in line("NEWBACK") and "not verified" not in line("NEWBACK")
    assert "Consequence demonstrated" in line("OLDDEMO")
    assert _cls(new_declared) == DECLARED and _cls(new_backed) == DEMONSTRATED
