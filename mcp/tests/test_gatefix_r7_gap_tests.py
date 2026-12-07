"""R7-04 / H-09 (release gate, missing tests on remediated properties): three properties of the remediation could be
removed without any test failing (mutants P4, R3, P14, P15 of reviewer R7 survived in both editions). The product
behaves correctly; these tests pin it. Pure functions only (both editions).

- AN-04 (R7-04): a CITED operation on the service the finding designates shows its effect only with the closed
  outcome « success » — a cited exploit tool that FAILED on the right host:port demonstrates nothing.
- AN-11: the typed analysis is recognised as a WORD on its right side too (« ot_assessment », « ot-offline2 »).
- H-09: the class of a path — a hypothesis is never shown above « hypothetical », whatever its links."""
from api import proof_class as pc
from api.exec_core import retest as rt


def _cited_on_the_designated_service(outcome):
    line = {"ex": "g", "h": ["H1"], "k": ["S22"], "oc": outcome}
    return pc.finding_facts([line], {"H1"}, cited_ex={"g"}, services={"S22"})


def test_an04_a_cited_operation_on_the_designated_service_that_failed_demonstrates_nothing():
    for outcome in ("failure", "unknown", None):
        f = _cited_on_the_designated_service(outcome)
        assert (f["linked"], f["linked_success"]) == (1, 0), outcome
        r = pc.qualify_finding(None, "exploited", f, "production")
        assert (r["proof_class"], r["proof_basis"]) == ("identified_live", "declared"), outcome


def test_an04_the_same_cited_operation_that_succeeded_still_demonstrates_it():
    """LEGITIMATE counterpart: the closed outcome « success » on the designated service."""
    f = _cited_on_the_designated_service("success")
    assert (f["linked"], f["linked_success"]) == (1, 1)
    r = pc.qualify_finding(None, "exploited", f, "production")
    assert (r["proof_class"], r["proof_basis"]) == ("consequence_demonstrated", "ledger")
    # NEGATIVE: success on ANOTHER service than the one the finding designates, even cited
    other = pc.finding_facts([{"ex": "g", "h": ["H1"], "k": ["S8080"], "oc": "success"}], {"H1"}, cited_ex={"g"},
                             services={"S22"})
    assert (other["linked"], other["linked_success"]) == (1, 0)


def test_an11_a_word_that_only_starts_like_the_typed_analysis_is_not_an_artefact_analysis():
    for text in ("ot_assessment report attached", "mode ot-offline2 disabled", "ran darkmoon_ot_assessor",
                 "ot_assess_v2 wrapper", "ot-offlined"):
        assert rt.needs_operator_input({"evidence": {"logs": [text]}}) is False, text
        assert pc.cites_artefact(text) is False, text
    for text in ("darkmoon_ot_assess parse plant.pcap", "(ot_assess)", "tool=ot_assess, done", "[OT-Offline] review",
                 "ot_assess."):
        assert rt.needs_operator_input({"evidence": {"logs": [text]}}) is True, text      # still recognised
        assert pc.cites_artefact(text) is True, text


def test_h09_path_class_hypothesis_and_unqualified_paths():
    strong = max(pc.LINK_RANK, key=pc.LINK_RANK.__getitem__)
    weak = min(pc.LINK_RANK, key=pc.LINK_RANK.__getitem__)
    assert strong != weak
    assert pc.path_class([strong], None, False) == strong
    assert pc.path_class([strong, weak, strong], None, False) == weak       # the weakest link
    assert pc.path_class([strong], None, True) == "hypothetical"            # a hypothesis is never shown above it
    for provenance in ("inferred", "agent-declared", "declared"):
        assert pc.path_class([strong], provenance, False) == "hypothetical", provenance
    for provenance in ("observed", "derived"):
        assert pc.path_class([], provenance) == "observed_in_evidence", provenance
        assert pc.path_class([], provenance, True) == "hypothetical", provenance
    assert pc.path_class([], None) == "hypothetical"
    assert pc.path_class([], "inferred") == "hypothetical"
