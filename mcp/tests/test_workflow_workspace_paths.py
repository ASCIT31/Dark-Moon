"""Regression tests for safe, non-user-derived workflow workspace paths."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.tools.workflows.base import BaseWorkflow  # noqa: E402


def test_workspace_dir_hashes_untrusted_identity():
    workflow = BaseWorkflow(docker_client=None)
    untrusted_target = "example.com;$(touch /tmp/pwned)/../../secret"

    path = workflow.workspace_dir("port_scan", [untrusted_target])

    assert path.startswith("/opt/darkmoon/out/port_scan_")
    assert untrusted_target not in path
    assert ";" not in path
    assert "$" not in path
    assert ".." not in path


def test_workspace_dir_is_stable_and_separates_identities():
    workflow = BaseWorkflow(docker_client=None)

    first = workflow.workspace_dir("web_crawler", ["https://one.example/"])
    repeated = workflow.workspace_dir("web_crawler", ["https://one.example/"])
    second = workflow.workspace_dir("web_crawler", ["https://two.example/"])

    assert first == repeated
    assert first != second


def test_workspace_dir_sanitizes_namespace():
    workflow = BaseWorkflow(docker_client=None)

    path = workflow.workspace_dir("../arbitrary/path", "target")

    assert path.startswith("/opt/darkmoon/out/___arbitrary_path_")
    assert "/" not in path[len("/opt/darkmoon/out/"):]
