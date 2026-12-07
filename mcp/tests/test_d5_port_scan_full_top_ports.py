"""D5 (release gate, iteration 2): ``port_scan`` with ``top_ports`` above 1000 asks naabu for EVERY port (« -top-ports
full ») and then sends an HTTP request to each open one — exactly what ``ports="1-65535"`` does, which the OT
process-port check refuses. The same call is now refused the same way, with the same instruction; and the tool
description no longer says « 0 for full scan » (0 gives the top 100).
The top 100 / top 1000 lists of the Toolbox's naabu (2.8.0, read from the binary) hold no OT process port except the
shared 2222 / 20000, where a typed HTTP client is allowed by the existing rule: those calls are unchanged.
No toolbox, no network: every refused call is checked to issue no command at all.
"""
import inspect

import pytest

from src import execution_guard_otport as otport
from src.tools.workflows.base import BaseWorkflow
from src.tools.workflows.list_workflows import WorkflowRegistry
from src.tools.workflows.port_scan import PortScanWorkflow


class _RecordingDocker:
    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        def call(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            raise RuntimeError("no toolbox in this test")
        return call


FULL = [1001, 5000, 65535, "65535", "1001", 100000]
NOT_FULL = [0, -1, 1, 100, "0", "100", 101, 1000, "1000"]
T = "192.0.2.10"


@pytest.mark.parametrize("top", FULL)
def test_d5_a_full_top_ports_scan_is_refused_like_the_explicit_full_range(top):
    docker = _RecordingDocker()
    r = WorkflowRegistry(docker).run_workflow("port_scan", "scan_ports", {"target": T, "top_ports": top})
    twin = WorkflowRegistry(_RecordingDocker()).run_workflow("port_scan", "scan_ports", {"target": T, "ports": "1-65535"})
    assert r.get("refused") is True and r.get("error", "").startswith("[REFUSED: ot-process-port]"), r
    assert "port 502 (" in r["error"] and "port 102 (" in r["error"] and "top_ports" in r["error"]
    assert r.get("message") == twin.get("message") == otport.WORKFLOW_INSTEAD          # the same instruction
    assert twin.get("refused") is True
    assert docker.calls == []                                                          # nothing reached the toolbox


@pytest.mark.parametrize("top", NOT_FULL)
def test_d5_top_100_and_top_1000_are_served_as_before(top):
    assert otport.workflow_refusal("port_scan", "scan_ports", {"target": T, "top_ports": top}) == ""
    docker = _RecordingDocker()
    r = WorkflowRegistry(docker).run_workflow("port_scan", "scan_ports", {"target": T, "top_ports": top})
    assert not r.get("refused"), r
    assert docker.calls, "the workflow must have started (it reaches the toolbox)"


def test_d5_default_and_explicit_it_ports_are_served_as_before():
    for params in ({"target": T}, {"target": T, "ports": "22,80,443,2222"}, {"target": T, "ports": "503-600"},
                   {"target": T, "top_ports": 1000, "timeout": 5000}):
        assert otport.workflow_refusal("port_scan", "scan_ports", params) == "", params


def test_d5_the_explicit_ranges_stay_refused():
    for ports in ("1-65535", "502", "1-1024", [22, "102"], "-"):
        assert otport.workflow_refusal("port_scan", "scan_ports", {"target": T, "ports": ports}), ports


@pytest.mark.parametrize("value,full", [(v, True) for v in FULL] + [(v, False) for v in NOT_FULL])
def test_d5_the_check_and_the_workflow_agree_on_what_is_a_full_scan(value, full):
    """One source of truth: the gate says « full » exactly when normalize_top_ports does."""
    normalized = BaseWorkflow.normalize_top_ports(None, int(value))
    assert (normalized == "full") is full
    assert otport._top_ports_is_full(str(value)) is full


def test_d5_a_top_ports_value_that_is_not_a_number_is_never_guessed_smaller():
    assert otport.workflow_refusal("port_scan", "scan_ports", {"target": T, "top_ports": "full"})
    assert otport.workflow_refusal("port_scan", "scan_ports", {"target": T, "top_ports": "all"})


def test_d5_the_tool_description_matches_the_behaviour():
    doc = inspect.getdoc(PortScanWorkflow.scan_ports)
    assert "0 for full scan" not in doc
    assert "refused" in doc and "above 1000" in doc
    assert BaseWorkflow.normalize_top_ports(None, 0) == "100"


def test_d5_the_measured_top_lists_hold_no_ot_process_port_but_the_shared_ones():
    """naabu 2.8.0 of the Toolbox (rc3), lists read from the binary on 04/12/2026: among the ports of the OT table,
    top 100 holds none, top 1000 holds 2222 and 20000 only. Both are SHARED_IT_PORTS: typed HTTP there is allowed."""
    measured_top1000 = {2222, 20000}
    assert measured_top1000 <= otport.SHARED_IT_PORTS
    assert otport.workflow_refusal("port_scan", "scan_ports", {"target": T, "ports": "2222,20000"}) == ""
