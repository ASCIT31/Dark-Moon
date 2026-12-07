"""R4-N2 (release gate, 04/12/2026): « nuclei -ut --u <target> » / « --l <file> » skipped the template-selection check.
The AN-12 rule « information / maintenance form WITHOUT a target » compared the options with one spelling only, while
nuclei (Go flag package) reads « --u » exactly as « -u »: a command WITH a target was taken for one without.
"""
import pytest

from src.execution_guard import classify

REFUSED = [
    "nuclei -ut --u http://192.0.2.50",
    "nuclei -ut --l /tmp/t.txt",
    "nuclei -ut --u=http://192.0.2.50",
    "nuclei -ut -im list --l /tmp/t.txt",
    "nuclei -ut -nt -t network/detection/modbus-detect.yaml --u 192.0.2.50",
    "nuclei --ut --u http://192.0.2.50",
    "nuclei -tl --resume /tmp/resume.cfg",
    "nuclei --version --uc",
    "nuclei -ut --uncover-query 'port:502'",
    # the one-dash twins were already refused: they stay refused
    "nuclei -ut -u http://192.0.2.50",
    "nuclei -ut -l /tmp/t.txt",
    "nuclei -ut -nt -t network/detection/modbus-detect.yaml -u 192.0.2.50",
    "nuclei -ut --target http://192.0.2.50",
    "nuclei -tl --list /tmp/t.txt",
    "nuclei -tl -config /tmp/targets.yaml",
    "cat /tmp/t.txt | nuclei --ut",
    "nuclei --ut < /tmp/t.txt",
]

ACCEPTED = [
    "nuclei -h", "nuclei -help", "nuclei --help", "nuclei -version", "nuclei --version",
    "nuclei -ut", "nuclei -update-templates", "nuclei -tl",
    "nuclei -ut -silent", "nuclei -duc -version", "nuclei -ut 2>&1", "nuclei -h | head -40",
    "timeout 120 nuclei -update-templates 2>&1 | tail -3",
    # a target WITH a selection is judged as before (not an information form, selection present)
    "nuclei -u http://192.0.2.50 -pt http -tags cve",
]


@pytest.mark.parametrize("cmd", REFUSED)
def test_nuclei_information_form_with_a_target_is_checked(cmd):
    v = classify(cmd)
    assert v.blocked and v.label == "ot-process-port", cmd


@pytest.mark.parametrize("cmd", ACCEPTED)
def test_nuclei_information_forms_without_target_stay_served(cmd):
    assert not classify(cmd).blocked, cmd


@pytest.mark.parametrize("cmd", ["nuclei --ut", "nuclei --tl", "nuclei --update-templates", "nuclei --h"])
def test_no_refusal_of_the_candidate_is_lost(cmd):
    """The correction only ADDS refusals: the two-dash information spellings the candidate refused (conservative, as
    before the remediation) are not opened by it."""
    assert classify(cmd).blocked, cmd
