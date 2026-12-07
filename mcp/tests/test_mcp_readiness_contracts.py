"""Y5 — exit-code contract of the MCP readiness probe (src/mcp_readiness.py) under answers it does not expect.

The launchers read the probe's exit code: 0 ready, 3 NOT ready, anything else = « no probe in this image » and the
campaign starts WITHOUT the gate (darkmoon.sh, darkmoon-runtime-guard.sh TUI path). So an answer from the MCP port, or
an internal error of an attempt, must end as « not ready » (exit 3), never as an uncaught exception (exit 1), or the
gate opens exactly when the MCP does not speak the protocol."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src import mcp_readiness as R


class _Pathological:
    """Answers every POST with a syntactically valid but absurdly nested JSON document (JSON or SSE)."""

    def __init__(self, sse=False, depth=200_000):
        body = "[" * depth + "]" * depth
        if sse:
            body = "event: message\ndata: " + body + "\n\n"
        raw = body.encode()
        ctype = "text/event-stream" if sse else "application/json"

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_DELETE(self):
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.url = "http://127.0.0.1:%d/mcp" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.mark.parametrize("sse", [False, True])
def test_non_protocol_answer_is_not_ready_never_a_crash(sse, capsys):
    srv = _Pathological(sse=sse)
    try:
        res = R.wait_ready(url=srv.url, timeout=1.5)
        assert not res.ready and res.reason, res
        assert R.main(["--url", srv.url, "--timeout", "1.5"]) == R.EXIT_NOT_READY
        assert "MCP NOT READY" in capsys.readouterr().out
    finally:
        srv.close()


def test_unexpected_error_inside_an_attempt_is_not_ready(monkeypatch, capsys):
    def boom(*a, **k):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(R, "_rpc", boom)
    res = R.wait_ready(url="http://127.0.0.1:9/mcp", timeout=1.2)
    assert not res.ready and "RuntimeError" in res.reason, res
    assert res.attempts >= 1 and res.elapsed < 2.0
    assert R.main(["--url", "http://127.0.0.1:9/mcp", "--timeout", "1.2"]) == R.EXIT_NOT_READY
    assert "MCP NOT READY" in capsys.readouterr().out
