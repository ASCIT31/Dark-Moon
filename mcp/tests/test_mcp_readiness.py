"""MCP readiness probe (src/mcp_readiness.py) against deterministic fake servers.

The launchers used to call the persistent MCP « up » when its port listened or its privacy socket existed, which is
also true for a half-started or crashed server: opencode was then wired to an MCP that never answered ``initialize``
and the model ran with zero Darkmoon tools. The probe must accept only a protocol-ready MCP exposing the required
tools, stay inside its hard deadline whatever the server does, and always close the session it opened."""
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src import mcp_readiness as R

TOOLS = [{"name": "execute_command"}, {"name": "dashboard_init_campaign"}, {"name": "dashboard_push_finding"}]


class _Fake:
    """A streamable-http MCP double. ``mode`` picks the defect; ``deleted`` records the sessions closed."""

    def __init__(self, mode="ready", sse=False, tools=TOOLS, late_until=0.0):
        self.mode, self.sse, self.tools, self.late_until = mode, sse, tools, late_until
        self.deleted, self.sessions, self.calls = [], [], []
        fake = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _send(self, status, obj=None, raw=None, headers=None):
                if raw is None and obj is not None:
                    raw = json.dumps(obj)
                    if fake.sse:
                        raw = "event: message\ndata: " + raw + "\n\n"
                body = (raw or "").encode()
                self.send_response(status)
                self.send_header("Content-Type", "text/event-stream" if fake.sse else "application/json")
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_DELETE(self):
                fake.deleted.append(self.headers.get("Mcp-Session-Id"))
                self._send(200, raw="")

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                method, rid = req.get("method"), req.get("id")
                fake.calls.append(method)
                mode = fake.mode
                if fake.late_until and time.monotonic() < fake.late_until:
                    return self._send(503, raw="starting")
                if mode == "broken":
                    return self._send(500, raw="Internal Server Error")
                if mode == "half_open":
                    time.sleep(30)
                    return
                if mode == "dribble":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", "100000")
                    self.end_headers()
                    for _ in range(300):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.1)
                    return
                if method == "notifications/initialized":
                    return self._send(202, raw="")
                if method == "initialize":
                    sid = "sess-%d" % len(fake.sessions)
                    fake.sessions.append(sid)
                    result = {"protocolVersion": req["params"]["protocolVersion"],
                              "capabilities": {"tools": {"listChanged": True}},
                              "serverInfo": {"name": "darkmoon", "version": "x"}}
                    if mode == "malformed":
                        return self._send(200, raw="{not json" if not fake.sse else "data: {not json\n\n",
                                          headers={"Mcp-Session-Id": sid})
                    if mode == "result_null":
                        return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": None},
                                          headers={"Mcp-Session-Id": sid})
                    if mode == "wrong_id":
                        return self._send(200, {"jsonrpc": "2.0", "id": "someone-else", "result": result},
                                          headers={"Mcp-Session-Id": sid})
                    if mode == "error":
                        return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32603,
                                                "message": "boom", "data": {"result": result}}},
                                          headers={"Mcp-Session-Id": sid})
                    if mode == "bad_version":
                        result["protocolVersion"] = "1999-01-01"
                    if mode == "no_tools_cap":
                        result["capabilities"] = {"tools": None}
                    return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": result},
                                      headers={"Mcp-Session-Id": sid})
                if method == "tools/list":
                    return self._send(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": fake.tools}})
                return self._send(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "?"}})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.url = "http://127.0.0.1:%d/mcp" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def fake():
    made = []

    def make(**kw):
        f = _Fake(**kw)
        made.append(f)
        return f
    yield make
    for f in made:
        f.close()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.parametrize("sse", [False, True])
def test_ready_server_is_ready_fast_and_session_closed(fake, sse):
    f = fake(sse=sse)
    t0 = time.monotonic()
    res = R.wait_ready(url=f.url, timeout=10)
    assert res.ready and res.attempts == 1, res
    assert time.monotonic() - t0 < 1.0              # nominal path: one probe, well under a second
    assert f.calls == ["initialize", "notifications/initialized", "tools/list"]
    assert f.deleted == f.sessions == ["sess-0"]     # its own session, closed


@pytest.mark.parametrize("mode,why", [
    ("broken", "HTTP 500"),
    ("malformed", "initialize"),
    ("result_null", "result is not an object"),
    ("wrong_id", "no JSON-RPC answer for our request id"),
    ("error", "JSON-RPC error"),
    ("bad_version", "unsupported protocolVersion"),
    ("no_tools_cap", "no tools capability"),
])
@pytest.mark.parametrize("sse", [False, True])
def test_defective_servers_are_not_ready(fake, mode, why, sse):
    f = fake(mode=mode, sse=sse)
    res = R.wait_ready(url=f.url, timeout=1.5)
    assert not res.ready and why in res.reason, res
    assert res.elapsed < 2.0
    assert sorted(f.deleted) == sorted(f.sessions)   # every session it opened was closed


def test_missing_required_tools_is_not_ready_and_session_closed(fake):
    f = fake(tools=[{"name": "execute_command"}, {"name": "get_session"}])
    res = R.wait_ready(url=f.url, timeout=1.2)
    assert not res.ready and "dashboard_init_campaign" in res.reason and "execute_command" not in res.reason
    assert f.sessions and sorted(f.deleted) == sorted(f.sessions)


def test_zero_tools_server_is_not_ready(fake):
    f = fake(tools=[])
    res = R.wait_ready(url=f.url, timeout=1.2)
    assert not res.ready and "execute_command" in res.reason


def test_closed_port_is_not_ready_within_deadline():
    t0 = time.monotonic()
    res = R.wait_ready(url="http://127.0.0.1:%d/mcp" % _free_port(), timeout=2)
    assert not res.ready and res.attempts >= 2      # retried until the deadline
    assert time.monotonic() - t0 < 2.6


def test_late_server_becomes_ready_within_the_wait(fake):
    f = fake(late_until=time.monotonic() + 1.5)
    res = R.wait_ready(url=f.url, timeout=10)
    assert res.ready and res.attempts >= 2 and 1.4 < res.elapsed < 4, res


@pytest.mark.parametrize("mode", ["half_open", "dribble"])
def test_half_open_or_dribbling_server_cannot_hold_the_probe(fake, mode):
    f = fake(mode=mode)
    t0 = time.monotonic()
    res = R.wait_ready(url=f.url, timeout=1.5)
    took = time.monotonic() - t0
    assert not res.ready
    assert took < 2.0, took                          # hard global deadline, not per-recv


def test_ready_timeout_env_is_bounded():
    assert R.ready_timeout({}) == 30.0
    assert R.ready_timeout({"DARKMOON_MCP_READY_TIMEOUT": "12"}) == 12.0
    assert R.ready_timeout({"DARKMOON_MCP_READY_TIMEOUT": "0"}) == 1.0
    assert R.ready_timeout({"DARKMOON_MCP_READY_TIMEOUT": "99999"}) == 300.0
    assert R.ready_timeout({"DARKMOON_MCP_READY_TIMEOUT": "nope"}) == 30.0


def test_url_from_env_and_skip_for_non_persistent_transports():
    assert R.mcp_url({"DARKMOON_MCP_PORT": "9999"}) == "http://127.0.0.1:9999/mcp"
    for t in ("stdio", "sse"):
        res = R.check_for_campaign(env={"DARKMOON_MCP_TRANSPORT": t})
        assert res.ready and res.skipped


def test_cli_exit_codes(fake, capsys):
    f = fake()
    assert R.main(["--url", f.url, "--timeout", "5"]) == R.EXIT_READY
    assert "MCP ready" in capsys.readouterr().out
    g = fake(mode="broken")
    assert R.main(["--url", g.url, "--timeout", "1"]) == R.EXIT_NOT_READY
    assert "MCP NOT READY" in capsys.readouterr().out


def test_real_fastmcp_server_is_ready(tmp_path):
    """The probe against the real FastMCP streamable-http stack (skipped when fastmcp is not installed)."""
    pytest.importorskip("fastmcp")
    import subprocess
    import sys
    port = _free_port()
    srv = tmp_path / "srv.py"
    srv.write_text(
        "from fastmcp import FastMCP\n"
        "m = FastMCP('darkmoon')\n"
        "@m.tool\n"
        "def execute_command(command: str) -> str:\n    return command\n"
        "@m.tool\n"
        "def dashboard_init_campaign(target: str) -> str:\n    return target\n"
        "m.run(transport='http', host='127.0.0.1', port=%d, path='/mcp', show_banner=False)\n" % port)
    proc = subprocess.Popen([sys.executable, str(srv)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        res = R.wait_ready(url="http://127.0.0.1:%d/mcp" % port, timeout=25)
        assert res.ready, res
        res2 = R.wait_ready(url="http://127.0.0.1:%d/mcp" % port, required=["execute_command", "not_a_darkmoon_tool"],
                            timeout=1.5)
        assert not res2.ready and "not_a_darkmoon_tool" in res2.reason
    finally:
        proc.terminate()
        proc.wait(timeout=10)
