"""Tests for PortScanWorkflow.scan_ports with a fake docker client (no Docker, no network)."""

import json
import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.models.common import ExecutionResult, ExecutionStatus  # noqa: E402
from src.tools.workflows.port_scan import PortScanWorkflow  # noqa: E402


WEB_PORTS = [80, 443, 8000, 8080, 8443, 8888]


class RecordingDockerClient:
    """Records every command; answers naabu and httpx with canned JSON lines."""

    def __init__(self, naabu_findings=(), httpx_findings=()):
        self.commands = []
        self.naabu_output = "\n".join(json.dumps(f) for f in naabu_findings)
        self.httpx_output = "\n".join(json.dumps(f) for f in httpx_findings)

    def execute_command(self, command, timeout=None, **kwargs):
        self.commands.append(command)
        stdout = ""
        if command.startswith("naabu "):
            stdout = self.naabu_output
        elif command.startswith("httpx "):
            stdout = self.httpx_output
        return ExecutionResult(status=ExecutionStatus.SUCCESS, stdout=stdout)

    def commands_starting(self, prefix):
        return [c for c in self.commands if c.startswith(prefix)]


def run_scan(target, naabu_findings=(), httpx_findings=(), **kwargs):
    client = RecordingDockerClient(naabu_findings, httpx_findings)
    result = PortScanWorkflow(client).scan_ports(target, **kwargs)
    return client, result


def write_file_command(client, filename):
    """Return the printf data payload, destination path, command and parsed argv."""
    commands = [
        c for c in client.commands
        if c.startswith("printf '%s\\n' ") and filename in c
    ]
    (command,) = commands
    args = shlex.split(command)
    assert args[0] == "printf"
    assert args[1] == r"%s\n"
    assert args[3] == ">"
    return args[2], args[4], command, args


def targets_written(client):
    payload, _, _, _ = write_file_command(client, "targets.txt")
    return payload.split("\n")

def test_a_single_string_target_is_normalised_to_a_list():
    client, result = run_scan("scanme.example")

    assert targets_written(client) == ["scanme.example"]
    assert result["target"] == "scanme.example"
    assert result["summary"]["hosts_scanned"] == 1


def test_a_list_of_targets_is_scanned_as_given():
    hosts = ["a.example", "b.example", "c.example", "d.example"]
    client, result = run_scan(hosts)

    assert targets_written(client) == hosts
    assert result["summary"]["hosts_scanned"] == 4
    # naabu reads the same file the targets were written to
    _, targets_path, _, _ = write_file_command(client, "targets.txt")
    (naabu,) = client.commands_starting("naabu ")
    assert naabu.startswith(f"naabu -list {targets_path} ")


def test_a_single_quote_in_a_target_is_escaped_in_the_echo_command():
    client, _ = run_scan("evil'; touch /tmp/pwned; echo '")

    payload, _, _, args = write_file_command(client, "targets.txt")
    # The entire hostile-looking target is one printf argument, not shell syntax.
    assert payload == "evil'; touch /tmp/pwned; echo '"
    assert args[2] == payload
    assert len(args) == 5


def test_naabu_gets_the_normalised_top_ports_value():
    for top_ports, expected in ((50, "100"), (100, "100"), (500, "1000"), (5000, "full")):
        client, _ = run_scan("scanme.example", top_ports=top_ports)
        (naabu,) = client.commands_starting("naabu ")
        assert f"-top-ports {expected} " in naabu
        assert PortScanWorkflow(client).normalize_top_ports(top_ports) == expected


def test_ports_are_grouped_by_host_from_naabu_json_lines():
    naabu = [
        {"host": "a.example", "port": 22},
        {"host": "a.example", "port": 3306},
        {"host": "b.example", "port": 22},
    ]
    _, result = run_scan(["a.example", "b.example"], naabu_findings=naabu)

    port_scan = result["steps"]["port_scan"]
    assert port_scan["by_host"] == {"a.example": [22, 3306], "b.example": [22]}
    assert port_scan["ports"] == [22, 3306]
    assert port_scan["unique_ports"] == 2
    assert port_scan["ports_found"] == 3
    assert port_scan["success"] is True
    assert result["summary"]["hosts_with_ports"] == 2


def test_httpx_is_not_called_without_a_web_port():
    client, result = run_scan("a.example", naabu_findings=[{"host": "a.example", "port": 22}])

    assert client.commands_starting("httpx ") == []
    assert not [c for c in client.commands if "httpx_input.txt" in c and c.startswith("printf ")]
    assert result["steps"]["http_services"] == {"success": True, "web_services_found": 0, "web_services": []}


def test_httpx_checks_every_web_port_that_was_found():
    naabu = [{"host": "a.example", "port": port} for port in [22, *WEB_PORTS]]
    httpx = [{"url": "https://a.example:443"}, {"url": "http://a.example:8080"}]
    client, result = run_scan("a.example", naabu_findings=naabu, httpx_findings=httpx)

    payload, _, _, _ = write_file_command(client, "httpx_input")
    assert payload.split("\n") == [
        "http://a.example:80", "https://a.example:443", "http://a.example:8000",
        "http://a.example:8080", "https://a.example:8443", "http://a.example:8888",
    ]
    assert len(client.commands_starting("httpx ")) == 1
    assert result["steps"]["http_services"]["web_services"] == [
        "https://a.example:443", "http://a.example:8080",
    ]
    assert result["summary"]["http_services"] == 2


# ── live run 18/11/2026: the agent passed `ports`, and a failed scan was read as « no service » ─────────────────

class FailingNaabuClient(RecordingDockerClient):
    def execute_command(self, command, timeout=None, **kwargs):
        if command.startswith("naabu "):
            self.commands.append(command)
            return ExecutionResult(status=ExecutionStatus.FAILED, stdout="",
                                   stderr="[FTL] Could not run enumeration: no valid ipv4 or ipv6 targets were found")
        return super().execute_command(command, timeout, **kwargs)


def test_explicit_ports_replace_top_ports():
    client, result = run_scan("svc.lab", naabu_findings=[{"host": "svc.lab", "port": 1883}], ports="22,445,1883,5432-5433")
    cmd = client.commands_starting("naabu ")[0]
    assert "-p 22,445,1883,5432-5433" in cmd and "-top-ports" not in cmd
    assert result["steps"]["port_scan"]["ports"] == [1883] if "steps" in result else True


def test_ports_as_list_and_invalid_ports_refused():
    client, _ = run_scan("10.0.0.5", ports=[22, "445"])
    assert "-p 22,445" in client.commands_starting("naabu ")[0]
    client, result = run_scan("10.0.0.5", ports="22; rm -rf /")
    assert result["success"] is False and not client.commands_starting("naabu ")


def test_failed_scan_is_marked_incomplete_never_empty():
    client = FailingNaabuClient()
    result = PortScanWorkflow(client).scan_ports("svc.lab", ports="22")
    ps = result["steps"]["port_scan"] if "steps" in result else result["port_scan"]
    assert ps["complete"] is False and "NOT established" in ps["note"]


def test_total_ports_counts_open_ports_not_http_services():
    found = [{"host": "svc.lab", "port": p} for p in (22, 80, 443, 5432)]
    _, result = run_scan("svc.lab", naabu_findings=found)
    assert result["summary"]["total_ports"] == 4
