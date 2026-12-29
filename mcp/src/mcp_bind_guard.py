"""Bind guard for the MCP HTTP transport (no network or Docker access at import)."""
from __future__ import annotations


def remote_bind_refusal(host: str, env) -> str | None:
    """Refuse to serve the MCP over HTTP on a non-loopback address unless asked to.

    The HTTP transport has no authentication: whoever reaches it can run toolbox
    commands. It listens on 127.0.0.1 inside the opencode container by default.
    Binding it anywhere else requires DARKMOON_MCP_ALLOW_REMOTE=1, set on purpose
    by an operator who protects the port by other means.
    """
    import ipaddress

    h = (host or "").strip().strip("[]").lower()
    if h == "localhost":
        return None
    try:
        if ipaddress.ip_address(h).is_loopback:
            return None
    except ValueError:
        pass  # a host name other than localhost: treat it as remote
    if str(env.get("DARKMOON_MCP_ALLOW_REMOTE", "")).strip() == "1":
        return None
    return (
        f"Refusing to serve the Darkmoon MCP on {host!r}: the HTTP transport has no "
        "authentication, so it only listens on loopback. Set DARKMOON_MCP_ALLOW_REMOTE=1 "
        "only if this port is protected by other means."
    )
