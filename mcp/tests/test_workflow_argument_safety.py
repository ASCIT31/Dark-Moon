"""Regression tests for workflow argument handling and shell-safe input files."""

import shlex

from src.tools.workflows.port_scan import PortScanWorkflow
from src.tools.workflows.vulnerability_scan import VulnerabilityScanWorkflow
from src.tools.workflows.web_crawler import WebCrawlerWorkflow


class FakeDockerClient:
    def __init__(self):
        self.commands = []

    def execute_command(self, command, **kwargs):
        self.commands.append(command)
        return None


def _stub_execute_step(workflow, captured):
    def execute_step(**kwargs):
        captured.append(kwargs.get("command", ""))
        return True, [], ""
    workflow.execute_step = execute_step


def test_port_scan_rejects_empty_and_multiline_targets_before_execution():
    client = FakeDockerClient()
    workflow = PortScanWorkflow(client)

    empty = workflow.scan_ports([])
    multiline = workflow.scan_ports(["in-scope.example\nattacker.invalid"])

    assert empty["success"] is False
    assert multiline["success"] is False
    assert client.commands == []


def test_vulnerability_scan_rejects_severity_shell_syntax():
    client = FakeDockerClient()
    workflow = VulnerabilityScanWorkflow(client)
    captured = []
    _stub_execute_step(workflow, captured)

    result = workflow.scan_vulnerabilities(
        ["https://in-scope.example"],
        severity="high; touch /tmp/darkmoon-policy-test",
    )

    assert result["success"] is False
    assert captured == []
    assert client.commands == []


def test_vulnerability_scan_quotes_target_file_payload():
    client = FakeDockerClient()
    workflow = VulnerabilityScanWorkflow(client)
    captured = []
    _stub_execute_step(workflow, captured)
    target = "https://in-scope.example/path'; echo PWNED; #"

    result = workflow.scan_vulnerabilities([target])

    assert result["workflow"] == "scan_vulnerabilities"
    assert result["has_errors"] is False
    assert len(client.commands) == 1
    assert shlex.quote(target) in client.commands[0]
    assert "PWNED" not in client.commands[0].split("printf", 1)[0]


def test_web_crawler_rejects_multiline_urls_and_invalid_depth():
    client = FakeDockerClient()
    workflow = WebCrawlerWorkflow(client)

    multiline = workflow.crawl_website(["https://in-scope.example\nhttps://attacker.invalid"])
    invalid_depth = workflow.crawl_website(["https://in-scope.example"], depth=100)

    assert multiline["success"] is False
    assert invalid_depth["success"] is False
    assert client.commands == []


def test_web_crawler_quotes_url_payload_before_shell_write():
    client = FakeDockerClient()
    workflow = WebCrawlerWorkflow(client)
    captured = []
    _stub_execute_step(workflow, captured)
    url = "https://in-scope.example/path'; echo PWNED; #"

    result = workflow.crawl_website([url], include_wayback=False)

    assert result["workflow"] == "crawl_website"
    assert result["has_errors"] is False
    assert len(client.commands) == 1
    assert shlex.quote(url) in client.commands[0]
