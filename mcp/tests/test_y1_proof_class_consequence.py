"""Y1 (owner counter-audit, point 1, 03/12/2026) — « consequence_demonstrated » needs an operation of the run ledger
LINKED to the finding, never a generic operation on the same host.

Defect reproduced: a generic successful operation (a ``curl`` 2xx, or any ledger outcome « success ») on the finding's
host was enough to qualify an ``exploited`` finding as ``consequence_demonstrated`` (proof_basis ``ledger``), with no
proof specific to the finding. Rule now (api/proof_class.finding_facts / qualify_finding):

- an operation is LINKED to a finding when its evidence cites it (OP_REF), or when the finding designates it
  explicitly: the exact request (host + path) of its endpoint URL / evidence command / raw request, or the exact service
  (host + port) of its endpoint for the identification classes;
- ``consequence_demonstrated``: status exploited AND a linked operation that showed the effect (the cited operation's
  outcome, or the 2xx answer of the designated request itself); ``confirmed_lab``: a linked ot_probe that answered;
- an operation only on the same host gives at most ``identified_live``, never ``proof_basis=ledger``;
- an ``exploited`` status without ``consequence_demonstrated`` is never shown as verified (proof_basis ``declared``).

Pure part (truth table) shared with Community; the MCP scenarios run only where the run ledger exists (Pro)."""
from __future__ import annotations

import itertools
from types import SimpleNamespace

import pytest

from api import json_storage as js, proof_class as pc

LIVE = ("identified_live", "confirmed_lab", "consequence_demonstrated")

# facts of ONE finding (finding_facts shape): what the ledger can say about it
F0 = dict(live=0, lab_probe=0, success=0, run_artefact=0, linked=0, linked_lab_probe=0, linked_success=0)
FACTS = {
    "no_ledger": None,
    "it_run_nothing_of_its_own": dict(F0),
    "artefact_run_nothing_of_its_own": dict(F0, run_artefact=2),
    "same_host_generic_success": dict(F0, live=2, success=2),                       # the defect: curl 2xx on its host
    "same_host_lab_probe": dict(F0, live=1, lab_probe=1, success=1),                 # a probe of its host, other port
    "same_host_success_and_artefacts": dict(F0, live=1, success=1, run_artefact=1),
    "linked_no_effect": dict(F0, live=1, linked=1),
    "linked_effect": dict(F0, live=1, success=1, linked=1, linked_success=1),
    "linked_lab_probe": dict(F0, live=1, lab_probe=1, success=1, linked=1, linked_lab_probe=1, linked_success=1),
    "linked_no_effect_host_success": dict(F0, live=2, success=1, linked=1),           # effect only on another op
}
DECLARED = (None, "", "SUSPECTED", "observed_in_artefact", "IDENTIFIED", "CONFIRMED-LAB", "confirmed_lab",
            "consequence_demonstrated", "bogus")
STATUSES = ("exploited", "confirmed", "unconfirmed", "")
ENVS = ("lab", "simulator", "production")


def _check(declared, status, facts, env, cited):
    r = pc.qualify_finding(declared, status, facts, env, artefact_cited=cited)
    cls, basis, out = r["proof_class"], r["proof_basis"], r["status"]
    ctx = (declared, status, facts, env, cited, r)
    f = facts or {}
    assert cls in pc.FINDING_CLASSES and basis in ("ledger", "declared"), ctx
    assert out in (str(status), "unconfirmed"), ctx                                     # a status is never raised
    d = pc.normalise(declared)
    if d:
        assert pc.FINDING_RANK[cls] <= pc.FINDING_RANK[d], ctx                         # the class is never raised
    if basis == "ledger":
        assert facts is not None, ctx                                                  # no ledger, no ledger basis
        if cls in LIVE:
            assert f["linked"] > 0, ctx                                                # never ledger without a link
        else:
            assert f["run_artefact"] > 0 or f["linked"] > 0, ctx
    if cls == "consequence_demonstrated":
        assert out == "exploited" and basis == "ledger" and f["linked_success"] > 0, ctx
    if cls == "confirmed_lab":
        assert facts is not None and env in pc.LAB_CLASSES and f["linked_lab_probe"] > 0, ctx
        assert basis == ("declared" if out == "exploited" else "ledger"), ctx         # exploitation: not verified
    if cls == "observed_in_artefact":
        assert out not in pc.CAPPED_STATUSES, ctx
    if facts is not None and not f["linked"]:
        assert pc.FINDING_RANK[cls] <= pc.FINDING_RANK["identified_live"], ctx        # same host: at best identified
    if out == "exploited" and cls != "consequence_demonstrated":
        assert basis == "declared", ctx                                                # never shown as verified
    label = pc.finding_label({"proof_class": cls, "proof_basis": basis, "environment_class": env})
    assert ("not verified" in label) == (basis == "declared"), ctx
    if cls == "consequence_demonstrated":
        assert "not verified" not in label, ctx
    return r


def test_truth_table_proof_class_basis_status_is_coherent_for_every_combination():
    n = 0
    for declared, status, (_, facts), env, cited in itertools.product(DECLARED, STATUSES, FACTS.items(), ENVS,
                                                                       (False, True)):
        _check(declared, status, facts, env, cited)
        n += 1
    assert n == len(DECLARED) * len(STATUSES) * len(FACTS) * len(ENVS) * 2


@pytest.mark.parametrize("declared", [None, "consequence_demonstrated", "CONFIRMED-LAB"])
def test_a_generic_success_on_the_same_host_never_demonstrates_a_consequence(declared):
    for key in ("same_host_generic_success", "same_host_lab_probe", "linked_no_effect_host_success"):
        r = pc.qualify_finding(declared, "exploited", FACTS[key], "lab")
        assert (r["proof_class"], r["proof_basis"], r["status"]) == ("identified_live", "declared", "exploited"), key


def test_a_linked_operation_showing_the_effect_still_demonstrates_it():
    r = pc.qualify_finding(None, "exploited", FACTS["linked_effect"], "production")
    assert (r["proof_class"], r["proof_basis"]) == ("consequence_demonstrated", "ledger")
    r = pc.qualify_finding("CONFIRMED-LAB", "confirmed", FACTS["linked_lab_probe"], "lab")
    assert (r["proof_class"], r["proof_basis"]) == ("confirmed_lab", "ledger")
    r = pc.qualify_finding(None, "confirmed", FACTS["linked_no_effect"], "production")
    assert (r["proof_class"], r["proof_basis"]) == ("identified_live", "ledger")
    r = pc.qualify_finding(None, "exploited", FACTS["linked_no_effect"], "production")   # AN-05: linked, no effect
    assert (r["proof_class"], r["proof_basis"], r["reasons"]) == ("identified_live", "declared",
                                                                  ["no_operation_showing_the_effect"])


def test_finding_facts_separate_linked_operations_from_same_host_ones():
    ok = ["HF", "GET", "PX", 200, 0, "ok"]
    lines = [{"ex": "g", "h": ["H1"], "oc": "success"},                                     # generic success, its host
             {"ex": "c", "h": ["H1"], "e": [["HF", "GET", "P1", 200, 0, "ok"]]},           # curl 2xx, other path
             {"ex": "d", "h": ["H1"], "e": [ok]},                                           # the request it designates
             {"ex": "r", "h": ["H1"], "e": [["HF", "GET", "PX", 401, 0, "refused"]]},      # designated, refused
             {"ex": "p", "h": ["H1"], "tl": "ot_probe", "tk": 1, "k": ["S502"]},           # probe of its service
             {"ex": "q", "h": ["H1"], "tl": "ot_probe", "tk": 1, "k": ["S80"]}]            # probe, another port
    f = pc.finding_facts(lines, {"H1"})
    assert (f["live"], f["linked"], f["linked_success"], f["linked_lab_probe"]) == (6, 0, 0, 0)
    f = pc.finding_facts(lines, {"H1"}, requests={("HF", "PX")})
    assert (f["linked"], f["linked_success"]) == (2, 0)                # AN-05: a 2xx not cited links, shows nothing
    f = pc.finding_facts(lines, {"H1"}, cited_ex={"d"}, requests={("HF", "PX")})
    # R2-02 iteration 3 (owner decision, prudent qualification): this asserted (2, 1) — « cited AND the designated
    # request answered 2xx » was the effect. A request the finding documents nothing of is a successful operation,
    # not a demonstrated consequence: linked, no effect. With a documented value the ledger recorded: the effect
    assert (f["linked"], f["linked_success"]) == (2, 0)
    doc = [dict(ln, i=["V1"]) if ln["ex"] == "d" else ln for ln in lines]
    f = pc.finding_facts(doc, {"H1"}, cited_ex={"d"}, requests=[("HF", "PX", (), (), ("V1",), True)])
    assert (f["linked"], f["linked_success"]) == (2, 1)
    f = pc.finding_facts(lines, {"H1"}, cited_ex={"c", "r"}, requests={("HF", "PX")})
    assert (f["linked"], f["linked_success"]) == (3, 0)                # AN-04: another request / refused: nothing
    f = pc.finding_facts(lines, {"H1"}, services={"S502"})
    assert (f["linked"], f["linked_lab_probe"], f["linked_success"]) == (1, 1, 0)           # a service: no consequence
    f = pc.finding_facts(lines, set(), cited_ex={"g"})
    assert (f["live"], f["linked"], f["linked_success"]) == (1, 1, 0)  # AN-04: cited, nothing designated to check
    gs = [dict(lines[0], k=["S22"])]
    assert pc.finding_facts(gs, set(), cited_ex={"g"}, services={"S22"})["linked_success"] == 1   # its service
    assert pc.finding_facts(gs, set(), cited_ex={"g"}, services={"S80"})["linked_success"] == 0   # another port


# ------------------------------------------------------------------------------------------------ MCP scenarios (Pro)
FRAG = "e1e1e1e1"
CID = f"camp_20261203_{FRAG}"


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
    tp.Store.forget()
    from src import server as s
    if not hasattr(s, "_proof_of"):
        pytest.skip("no run ledger in this edition")
    js.save_campaign({"id": CID, "name": "y1", "status": "running", "target": "shop", "stats": {}, "session_id": FRAG})
    monkeypatch.setattr(s, "_caller_run_frag", lambda: FRAG)
    monkeypatch.setattr(s, "_run_campaign_record", lambda: {"id": CID})
    s._vaults.clear()
    yield s
    s._vaults.clear()
    tp.Store.forget()


def run_cmd(s, monkeypatch, command, stdout, rc=0):
    res = SimpleNamespace(raw_output=stdout, execution_result=SimpleNamespace(exit_code=rc, duration=0.1, stderr=""))
    monkeypatch.setattr(s.executor, "execute", lambda **k: res)
    return s.execute_command(command)


def push(s, **kw):
    base = dict(campaign_id=CID, severity="critical", cvss_score=9.1, category="sqli", status="exploited",
                description="d", discovered_by_agent="nodejs")
    base.update(kw)
    return s.dashboard_push_finding(**base)


def stored(fid):
    return next(v for v in js.load_vulnerabilities(CID) if v["id"] == fid)


def test_red_a_generic_curl_2xx_on_the_same_host_does_not_demonstrate_the_finding(srv, monkeypatch):
    """The defect: a home-page fetch on the host (2xx) made an exploited SQL injection on another route
    « Consequence demonstrated », verified by the server."""
    run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1/", "HTTP/1.1 200 OK\r\n\r\n<html>home</html>")
    v = stored(push(srv, title="SQL injection dumps the users table",
                    endpoint="http://10.9.0.1/api/users/export")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"], v["status"]) == ("identified_live", "declared", "exploited")
    assert pc.finding_label(v).endswith("declared by the agent, not verified by the server") or \
        "not verified" in pc.finding_label(v)


def test_red_a_generic_operation_on_another_port_of_the_host_does_not_either(srv, monkeypatch):
    run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1:8080/health", "HTTP/1.1 200 OK\r\n\r\nok")
    v = stored(push(srv, title="Modbus write accepted", endpoint="10.9.0.1:502")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"]) == ("identified_live", "declared")


def test_the_exact_request_the_finding_designates_demonstrates_it_when_cited(srv, monkeypatch):
    """AN-05: the designated request answering 2xx is not, by itself, the effect (a plain GET of the login page is
    2xx too); the finding must cite the operation (OP_REF) that IS its designated request."""
    import re
    monkeypatch.setenv("DM_AGENT_EVIDENCE_TAGGING", "1")
    run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1/", "HTTP/1.1 200 OK\r\n\r\nhome")
    op = re.search(r"op_[0-9a-f]{16}", run_cmd(srv, monkeypatch, "curl -si 'http://10.9.0.1/api/users/export?id=1%20OR%201=1'",
                   "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"u\":\"admin\"}]")).group(0)
    v = stored(push(srv, title="SQLi", endpoint="http://10.9.0.1/api/users/export")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"]) == ("identified_live", "declared")          # not cited: linked only
    v = stored(push(srv, title="SQLi (cited)", endpoint="http://10.9.0.1/api/users/export",
                    evidence_logs=f"{op}: users table dumped")["vuln_id"])
    # R2-02 iteration 3 (owner decision, prudent qualification): this asserted « consequence_demonstrated / ledger ».
    # The finding documents nothing of the request it cites (no query, no command): the server cannot tell it from a
    # benign fetch of the same route — the agent's declaration. Documented (next push): demonstrated
    assert (v["proof_class"], v["proof_basis"]) == ("identified_live", "declared")
    v = stored(push(srv, title="SQLi (cited, documented)", endpoint="http://10.9.0.1/api/users/export?id=1%20OR%201=1",
                    evidence_logs=f"{op}: users table dumped")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"]) == ("consequence_demonstrated", "ledger")
    v = stored(push(srv, title="SQLi (cmd)", endpoint="10.9.0.1", evidence_logs=f"{op}",
                    evidence_commands="curl -si 'http://10.9.0.1/api/users/export?id=1%20OR%201=1'")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"]) == ("consequence_demonstrated", "ledger")


def test_a_plain_2xx_of_the_designated_request_never_demonstrates_a_consequence(srv, monkeypatch):
    """AN-05 (audit E-02 / Q12): ``curl /login`` -> 200 without any payload, then « RCE via login form » exploited."""
    run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1/login", "HTTP/1.1 200 OK\r\n\r\n<form>login</form>")
    v = stored(push(srv, title="Remote code execution via login form", category="remote_code_execution",
                    endpoint="http://10.9.0.1/login")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"], v["status"]) == ("identified_live", "declared", "exploited")
    assert "not verified" in pc.finding_label(v)


def test_an_op_ref_of_another_host_port_never_demonstrates_a_consequence(srv, monkeypatch):
    """AN-04 (audit E-01 / Q07): the cited operation is a health check of another host:port."""
    import re
    monkeypatch.setenv("DM_AGENT_EVIDENCE_TAGGING", "1")
    op = re.search(r"op_[0-9a-f]{16}", run_cmd(srv, monkeypatch, "curl -si http://10.9.0.77:8080/health",
                                               "HTTP/1.1 200 OK\r\n\r\nok")).group(0)
    v = stored(push(srv, title="SQLi dumps users", endpoint="http://10.9.0.1/api/users/export",
                    evidence_logs=f"{op}: 200")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"]) == ("identified_live", "declared")


def test_the_designated_request_refused_shows_no_effect(srv, monkeypatch):
    run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1/admin", "HTTP/1.1 200 OK\r\n\r\nhome")
    run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1/api/admin/users",
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\n\r\n")
    v = stored(push(srv, title="BOLA", endpoint="http://10.9.0.1/api/admin/users")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"]) == ("identified_live", "declared")
    v = stored(push(srv, title="BOLA confirmed", status="confirmed", endpoint="http://10.9.0.1/api/admin/users")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"]) == ("identified_live", "ledger")            # the request ran: linked


def test_an_op_ref_cited_links_the_operation_and_its_own_outcome(srv, monkeypatch):
    monkeypatch.setenv("DM_AGENT_EVIDENCE_TAGGING", "1")
    import re
    home = re.search(r"op_[0-9a-f]{16}", run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1/", "HTTP/1.1 200 OK\r\n\r\nh")).group(0)
    run_cmd(srv, monkeypatch, "curl -si http://10.9.0.1/x", "HTTP/1.1 200 OK\r\n\r\nx")
    v = stored(push(srv, title="cites", endpoint="http://10.9.0.1/api/users/export", evidence_logs=f"{home}: 200")["vuln_id"])
    # AN-04 (audit E-01 / Q08): this test asserted the defect (« consequence_demonstrated / ledger »). The cited
    # operation is the HOME PAGE, not the request the finding designates: a syntactic link, nothing demonstrated
    assert (v["proof_class"], v["proof_basis"]) == ("identified_live", "declared")


def test_an_26_a_web_finding_named_by_host_name_in_a_mixed_run_is_not_an_artefact_observation(srv, monkeypatch):
    """AN-26 (audit E-05 / Q16): a run that analysed a firmware AND exploited the web app by IP; the finding names the
    host (shop.lab). Nothing says it came from the artefact: unknown, never « Observed in a provided artefact »."""
    srv._record_typed_operation("ot_assess", 'darkmoon_ot_assess inventory {"path": "fw.bin"}', {"success": True}, True)
    run_cmd(srv, monkeypatch, "curl -si 'http://10.9.0.1/api/users/export?id=1%20OR%201=1'",
            "HTTP/1.1 200 OK\r\n\r\n[{\"u\":\"admin\"}]")
    v = stored(push(srv, title="SQLi dumps users", endpoint="http://shop.lab/api/users/export")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"], v["status"]) == ("identified_live", "declared", "exploited")
    # the protection holds: an address no operation reached in that same run stays an artefact observation
    v = stored(push(srv, title="S7 STOP seen in capture", status="confirmed", endpoint="10.20.0.5:102")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"], v["status"]) == ("observed_in_artefact", "ledger", "unconfirmed")


def test_an_26_a_named_host_in_a_run_that_only_analysed_artefacts_stays_an_artefact_observation(srv, monkeypatch):
    srv._record_typed_operation("ot_assess", 'darkmoon_ot_assess parse {"path": "plant.pcap"}', {"success": True}, True)
    v = stored(push(srv, title="S7 STOP seen in capture", status="confirmed", endpoint="plc1.plant.local:102")["vuln_id"])
    assert (v["proof_class"], v["proof_basis"], v["status"]) == ("observed_in_artefact", "ledger", "unconfirmed")


def test_e06_a_declared_artefact_observation_without_artefact_analysis_is_never_ledger_verified():
    """Audit E-06: « observed_in_artefact » rests on the ledger only when the ledger holds the run's artefact analysis."""
    for key in ("linked_effect", "linked_no_effect", "same_host_generic_success"):
        r = pc.qualify_finding("SUSPECTED", "confirmed", FACTS[key], "production")
        assert (r["proof_class"], r["proof_basis"], r["status"]) == ("observed_in_artefact", "declared", "unconfirmed")
    r = pc.qualify_finding("SUSPECTED", "confirmed", FACTS["artefact_run_nothing_of_its_own"], "production")
    assert (r["proof_class"], r["proof_basis"]) == ("observed_in_artefact", "ledger")


def test_an_24_the_live_target_is_claimed_only_on_the_servers_own_facts():
    """AN-24 (audit B-03): every finding of a keyless run (and an offline binwalk analysis of a firmware image) read
    « Validation: Identified on the live target · declared by the agent ». « live target » only with basis ledger."""
    from api.exec_core import report_model
    for cls, basis, env in itertools.product(pc.FINDING_CLASSES, ("ledger", "declared"), ENVS):
        v = {"proof_class": cls, "proof_basis": basis, "environment_class": env}
        assert report_model._validation_label(v) == pc.finding_label(v)               # one text, both modules
    fw = {"title": "Hard-coded credentials in firmware image", "endpoint": "/opt/darkmoon/out/firmware.bin",
          "proof_class": "identified_live", "proof_basis": "declared", "environment_class": "production"}
    assert pc.finding_label(fw) == ("Identified · declared by the agent, not verified by the server"
                                    " · environment: production")
    assert "live target" not in report_model._validation_label(fw)
    live = dict(fw, proof_basis="ledger")
    assert report_model._validation_label(live).startswith("Identified on the live target")


def test_h09_the_artefact_citation_is_read_from_the_evidence_text():
    """Audit H-09: cites_artefact was only exercised through artefact_cited=True; the word rule (as in retest, AN-11)."""
    assert pc.cites_artefact('darkmoon_ot_assess parse {"path": "plant.pcap"}: S7 STOP') is True
    assert pc.cites_artefact("analysed offline with ot-offline") is True
    assert pc.cites_artefact("control C-0012 status: not_assessed; mode robot-offline") is False
    assert pc.cites_artefact("") is False


def test_h09_a_push_whose_evidence_only_cites_ot_assess_is_an_artefact_observation(srv, monkeypatch):
    v = stored(push(srv, title="S7 STOP seen in the capture", status="confirmed", endpoint="10.20.0.5:102",
                    evidence_logs='darkmoon_ot_assess parse {"path": "plant.pcap"}: S7 STOP frame')["vuln_id"])
    assert (v["proof_class"], v["status"], v["status_declared"]) == ("observed_in_artefact", "unconfirmed", "confirmed")
