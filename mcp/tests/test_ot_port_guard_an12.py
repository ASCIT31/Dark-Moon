"""AN-12 (counter-audit 04/12/2026): false refusals of historical IT commands by the OT process-port check, fixed by three
precise rules (src/execution_guard_otport.py, module doc), never a per-tool exemption:
  * a nuclei information / maintenance form without any target;
  * a typed client whose application protocol is IT (zgrab2 ssh|http|tls, git / kubectl on their own URL) on a shared port;
  * a TCP-only client toward a port whose process protocol is UDP-only (UDP_ONLY_PORTS).
Each accepted case has a refused twin: the protection toward the OT ports does not move.
"""
import pytest

from src import execution_guard_otport as otport
from src.execution_guard import classify

ACCEPTED = [
    # nuclei without a target
    "nuclei -h",
    "nuclei -version",
    "nuclei -update-templates",
    "nuclei -ut 2>&1",
    # typed IT clients on the shared IT ports 2222 / 20000
    "zgrab2 ssh --port 2222 -f /tmp/hosts.txt",
    "zgrab2 http --port 20000 -f /tmp/hosts.txt",
    "git ls-remote ssh://git@gitlab.example.test:2222/group/repo.git",
    # TCP-only clients toward UDP-only process ports
    "curl -s http://10.0.0.5:7400/",
    "curl -sk https://10.0.0.5:15118/",
    "httpx -u http://10.0.0.5:47808 -title",
    "psql -h 10.0.0.5 -p 7401 -U postgres -c 'select 1'",
    "redis-cli -h 10.0.0.5 -p 3671 info",
    "kubectl --server https://10.0.0.5:30490 get pods",
]

REFUSED = [
    # nuclei: a target (option or stdin) keeps the template-selection check (decision X1)
    "nuclei -u http://app.example.test",
    "nuclei -ut -u http://app.example.test",
    "nuclei -version -l /tmp/urls.txt",
    "cat /tmp/urls.txt | nuclei -ut",
    "nuclei -ut < /tmp/urls.txt",
    "nuclei -tl -config /tmp/targets.yaml",
    # typed rule: only IT protocols, only the shared ports
    "zgrab2 dnp3 --port 20000 -f /tmp/hosts.txt",
    "zgrab2 http --port 502 -f /tmp/hosts.txt",
    "zgrab2 banner --port 2222 -f /tmp/hosts.txt",
    "git clone git://10.0.0.5:2222/repo",
    "nc -w 3 10.0.0.5 2222",
    # UDP-only rule: TCP-only clients only, TCP schemes only, never the TCP process ports
    "curl --http3 https://10.0.0.5:47808/",
    "curl --http3-only --connect-to ::10.0.0.5:47808 https://app.example.test/",
    "curl tftp://10.0.0.5:47808/x",
    "nc -u 10.0.0.5 47808",
    "nc 10.0.0.5 7400",
    "ssh -L 1080:10.0.0.5:7400 jump",
    "kubectl exec pod -- socat - UDP:10.0.0.5:47808",
    "kubectl exec pod -- nc 10.0.0.5 502",
    "curl -s http://10.0.0.5:502/",
    "curl -s http://10.0.0.5:102/",
    "curl -s http://10.0.0.5:4840/",
    "curl -s http://10.0.0.5:2404/",
    "curl -s http://10.0.0.5:1911/",
    "curl -s http://10.0.0.5:13400/",
    "psql -h 10.0.0.5 -p 502",
    "python3 -c 'import socket; s=socket.socket(); s.connect((\"10.0.0.5\", 7400))'",
]


@pytest.mark.parametrize("command", ACCEPTED)
def test_an12_historical_it_command_accepted(command):
    v = classify(command)
    assert not v.blocked, (command, v.label, otport.analyse(command)[1])


@pytest.mark.parametrize("command", REFUSED)
def test_an12_ot_emission_still_refused(command):
    v = classify(command)
    assert v.blocked and v.label == "ot-process-port", (command, v.label)


def test_an12_workflows_unchanged():
    # run_workflow keeps its own rule: no UDP-only relaxation (port_scan probes every open port with httpx)
    assert otport.workflow_refusal("port_scan", "scan_ports", {"target": "10.0.0.5", "ports": "80,47808"})
    assert otport.workflow_refusal("vulnerability_scan", "scan", {"targets": ["http://10.0.0.5:7400/"]})
    assert not otport.workflow_refusal("vulnerability_scan", "scan", {"targets": ["https://10.0.0.5:20000/"]})
