"""AN-10 (counter-audit 04/12/2026): list_workflows.py lives on the Community ./workflows volume and outlives the image.

  * rolled back to an OLDER image (no OT gate in it: neither execution_guard_otport nor execution_guard_otev), a
    volume seeded by this version must still run its workflows (before: every run_workflow failed with
    « No module named 'src.execution_guard_otport' »);
  * an image that ships the gate (execution_guard_otev present) but cannot load it refuses (fail-closed): the tolerance
    never applies to the version that carries the gate.
"""
import builtins
import importlib.util

import pytest

from src.tools.workflows.list_workflows import WorkflowRegistry


class _Recorder:
    def __init__(self):
        self.calls = []

    def scan_ports(self, target, ports=None):
        self.calls.append((target, ports))
        return {"ran": True}


def _registry(wf):
    r = WorkflowRegistry.__new__(WorkflowRegistry)
    r.workflows = {"port_scan": wf}
    r.workflow_metadata = {"port_scan": {"methods": {"scan_ports": {"parameters": {
        "target": {"type": "str"}, "ports": {"type": "str"}}}}}}
    return r


@pytest.fixture
def no_otport_module(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "src.execution_guard_otport":
            raise ModuleNotFoundError("No module named 'src.execution_guard_otport'")
        return real_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", fake_import)


def test_gate_present_refuses_ot_port():
    wf = _Recorder()
    r = _registry(wf).run_workflow("port_scan", "scan_ports", {"target": "10.0.0.5", "ports": "80,502"})
    assert r.get("refused") is True and "ot-process-port" in r["error"] and wf.calls == []


def test_older_image_without_gate_runs_workflows(no_otport_module, monkeypatch):
    real_find = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec",
                        lambda name, *a: None if name == "src.execution_guard_otev" else real_find(name, *a))
    wf = _Recorder()
    r = _registry(wf).run_workflow("port_scan", "scan_ports", {"target": "10.0.0.5", "ports": "80,443"})
    assert r == {"ran": True} and wf.calls == [("10.0.0.5", "80,443")]


def test_image_with_gate_that_cannot_load_it_fails_closed(no_otport_module):
    wf = _Recorder()
    for ports in ("80,443", "80,502"):
        r = _registry(wf).run_workflow("port_scan", "scan_ports", {"target": "10.0.0.5", "ports": ports})
        assert r.get("refused") is True and "ot-process-port" in r["error"], r
    assert wf.calls == []
