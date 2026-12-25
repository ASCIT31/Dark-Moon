"""The MCP HTTP transport has no authentication: it must stay on loopback unless the
operator explicitly allows a remote bind (DARKMOON_MCP_ALLOW_REMOTE=1)."""
import pytest

from src.mcp_bind_guard import remote_bind_refusal


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.5", "localhost", "::1", "[::1]", "LOCALHOST"])
def test_loopback_is_allowed(host):
    assert remote_bind_refusal(host, {}) is None


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "10.0.0.2", "mcp.example.test", ""])
def test_remote_bind_is_refused_by_default(host):
    msg = remote_bind_refusal(host, {})
    assert msg and "DARKMOON_MCP_ALLOW_REMOTE=1" in msg


@pytest.mark.parametrize("value", ["0", "true", "yes", ""])
def test_only_the_explicit_value_unlocks(value):
    assert remote_bind_refusal("0.0.0.0", {"DARKMOON_MCP_ALLOW_REMOTE": value})


def test_explicit_opt_in_allows_remote_bind():
    assert remote_bind_refusal("0.0.0.0", {"DARKMOON_MCP_ALLOW_REMOTE": "1"}) is None
