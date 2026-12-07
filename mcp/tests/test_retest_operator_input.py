"""AN-11 (audit B-04): the retest verdict ``not_retested`` (B1-17) is given to a finding whose evidence NAMES the
offline artefact analysis (``darkmoon_ot_assess`` / ``ot_assess`` / ``ot-offline``) as a word — never to a finding
whose evidence merely contains those letters (``not_assessed``, ``robot-offline``, ``pilot_assess.py``): such a
finding absent at retest stays « fixed » (Not reproduced at retest), as in production. Same file in both editions."""
from __future__ import annotations

import pytest

from api.exec_core import retest


def _verdict(**kw):
    ev = {"commands": kw.pop("commands", []), "logs": kw.pop("logs", [])}
    v = {"id": "v1", "title": "t", "category": "misconfiguration", "endpoint": "http://app.example.com/p",
         "status": "confirmed", "discovered_by_agent": kw.pop("agent", "kubernetes"), "evidence": ev, **kw}
    return retest.compute_verdicts([v], [])[0]["verdict"]


@pytest.mark.parametrize("logs,commands", [
    (["control C-0012 status: not_assessed"], ["kubescape scan framework nsa"]),
    (["CIS 1.2.3: NOT_ASSESSED"], []),
    (["mode: robot-offline"], []),
    (["dism /boot-offline image check"], []),
    ([], ["python3 pilot_assess.py --url http://app.example.com"]),
    ([], ["cat snapshot_assessment.json"]),
])
def test_a_word_containing_the_letters_is_not_an_artefact_analysis(logs, commands):
    assert _verdict(logs=logs, commands=commands) == "fixed"


@pytest.mark.parametrize("logs,commands", [
    ([], ['darkmoon_ot_assess parse {"path": "/x.pcap"}']),
    (["ot_assess inventory: 3 PLCs"], []),
    (["OT_ASSESS parse plant.pcap"], []),
    (["analysed with ot-offline (fw.bin)"], []),
])
def test_the_named_artefact_analysis_is_still_not_retested(logs, commands):
    assert _verdict(logs=logs, commands=commands) == "not_retested"


@pytest.mark.parametrize("proof_class", [None, "identified_live", "consequence_demonstrated"])
def test_e03_an_azure_devops_finding_absent_at_retest_is_not_retested_whatever_its_class(proof_class):
    """Audit E-03: the candidate stores an ADO finding identified_live (its ado_audit ran live); the retest launch has
    no token, so « not reproduced » would read « fixed », then « verified resolved » in the treatment plan."""
    assert _verdict(agent="azure-devops", proof_class=proof_class) == "not_retested"
    assert _verdict(agent="Azure-DevOps", proof_class=proof_class) == "not_retested"


def test_e03_a_live_finding_whose_evidence_names_the_artefact_analysis_is_not_retested():
    assert _verdict(agent="industrial-ics", proof_class="identified_live",
                    logs=["darkmoon_ot_assess parse plant.pcap: STOP"]) == "not_retested"
    # the protection holds: a live finding without artefact nor token keeps « fixed »
    assert _verdict(agent="nodejs", proof_class="identified_live", logs=["status: not_assessed"]) == "fixed"
    assert _verdict(agent="nodejs", proof_class="consequence_demonstrated") == "fixed"
