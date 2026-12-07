"""D-RC6-1 — server-level cases (the launch line goes through the pre-model socket callback of the MCP server).

Split from test_drc6_1_operator_target_url_credentials.py so that the privacy lot (PR 8) carries the gateway fix and its
unit cases, and these cases, which need the session-aware socket callback of the agents lot (PR 1), live with PR 1.
Synthetic values only, no network."""
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest  # noqa: E402

from test_drc6_1_operator_target_url_credentials import HOST, PW, TARGETS, ran, url_of  # noqa: E402


# ── the real server path: the launch line goes through the pre-model socket callback ────────────────────────────────
@pytest.fixture
def server(monkeypatch):
    import docker
    monkeypatch.setattr(docker, "from_env", lambda *a, **k: mock.MagicMock())
    from src import server as srv
    monkeypatch.setattr(srv, "PRIVACY_ENABLED", True)
    srv._vaults.clear()
    yield srv
    srv._vaults.clear()


def test_drc6_1_server_operator_launch_line_then_request(server):
    out = server._privacy_socket_tokenize(f"TARGET: {TARGETS['slash']} TAG=C1", None,
                                          parent="")
    v = server._get_vault(None)
    assert PW not in out and HOST not in out
    r = server._command_gateway.process_command(f"timeout 10 curl -s -m 8 -i {url_of(v)}/", v)
    assert ran(r.command) == ["timeout", "10", "curl", "-s", "-m", "8", "-i", TARGETS["slash"] + "/"]


@pytest.mark.parametrize("scope", [{"parent": "ses_drc61root"}, {}], ids=["sub-agent", "origin-unknown"])
def test_drc6_1_server_prompt_not_from_the_operator_is_not_trusted(server, scope):
    server._privacy_socket_tokenize(f"TARGET: {TARGETS['slash']}", None, **scope)
    v = server._get_vault(None)
    r = server._command_gateway.process_command(f"curl -s {url_of(v)}", v)
    assert PW not in (r.command or "")
