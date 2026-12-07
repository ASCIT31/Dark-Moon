"""Darkmoon MCP readiness: a strict, bounded protocol probe run before a campaign is launched.

The persistent streamable-http Darkmoon MCP can hold its port (or leave its privacy socket behind) while being
unable to serve: still booting, crashed after the bind, or half-open. A port or socket heuristic then reports it
« up », opencode is wired to an MCP that never answers ``initialize`` and the model runs with ZERO Darkmoon tools:
a degraded campaign that spends tokens and looks successful. This module replaces that heuristic, at the moment a
campaign is launched (never at container start: the container, the API and the UI stay up whatever the MCP does).

A probe attempt is ready only when, for the exact ids it sent:
  1. ``initialize`` returns a JSON-RPC 2.0 success (matching id, no ``error``, ``result`` an object) announcing a
     protocol version of the handshake era and a ``tools`` capability object;
  2. ``notifications/initialized`` is accepted (2xx);
  3. ``tools/list`` returns every required tool (``execute_command``, ``dashboard_init_campaign``).
Its own session (``Mcp-Session-Id``) is always closed with a DELETE; nothing else is touched.

Bounds: one hard global deadline (``DARKMOON_MCP_READY_TIMEOUT`` seconds, default 30) for every connect, read,
retry and the session close, enforced by a timer that shuts the socket down, so a server that dribbles bytes or
never answers cannot hold the caller. An attempt is capped at 5 s; attempts are retried every second until the
deadline. A ready MCP answers the first attempt in milliseconds.

The persistent MCP only exists for the http transport: with ``DARKMOON_MCP_TRANSPORT=stdio`` opencode spawns its
own MCP per session and with ``sse`` the endpoint is not streamable-http, so the check is skipped (reported as such).

CLI (used by the shell launchers): exit 0 = ready (or skipped), 3 = NOT ready, 2 = usage error. One line on stdout.
Standard library only.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import urlsplit

REQUIRED_TOOLS: Tuple[str, ...] = ("execute_command", "dashboard_init_campaign")
DEFAULT_TIMEOUT = 30.0       # DARKMOON_MCP_READY_TIMEOUT: hard global deadline of one readiness check (seconds)
MAX_TIMEOUT = 300.0
ATTEMPT_CAP = 5.0            # one attempt (initialize + initialized + tools/list + DELETE) never exceeds this
RETRY_EVERY = 1.0
MAX_BODY = 8 * 1024 * 1024   # a tools/list larger than this is not a Darkmoon MCP
MAX_PAGES = 20
EXIT_READY, EXIT_USAGE, EXIT_NOT_READY = 0, 2, 3

try:  # the SDK pinned with the MCP decides which handshake versions exist; fallback = released handshake versions
    from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS as _SDK_VERSIONS  # type: ignore
except Exception:  # pragma: no cover - depends on the installed SDK
    _SDK_VERSIONS = ()
HANDSHAKE_VERSIONS: Tuple[str, ...] = tuple(_SDK_VERSIONS) or ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
OFFERED_VERSION = HANDSHAKE_VERSIONS[-1]


@dataclass
class Readiness:
    ready: bool
    reason: str
    attempts: int = 0
    elapsed: float = 0.0
    skipped: bool = False
    url: str = ""

    def line(self) -> str:
        if self.skipped:
            return f"MCP readiness: skipped ({self.reason})"
        if self.ready:
            return f"MCP ready ({self.url}, {self.elapsed:.2f}s)"
        return (f"MCP NOT READY ({self.url}): {self.reason} "
                f"[{self.attempts} attempt(s), {self.elapsed:.1f}s]")


class ProbeError(Exception):
    """The MCP answered something that is not a ready Darkmoon MCP (or did not answer)."""


class _Clock:
    def __init__(self, end: float, now: Callable[[], float]):
        self.end, self._now = end, now

    def left(self) -> float:
        return self.end - self._now()


def _env(env: Optional[Mapping[str, str]]) -> Mapping[str, str]:
    return os.environ if env is None else env


def mcp_url(env: Optional[Mapping[str, str]] = None) -> str:
    e = _env(env)
    return "http://%s:%s%s" % (e.get("DARKMOON_MCP_HOST") or "127.0.0.1", e.get("DARKMOON_MCP_PORT") or "8181",
                               e.get("DARKMOON_MCP_PATH") or "/mcp")


def ready_timeout(env: Optional[Mapping[str, str]] = None) -> float:
    raw = (_env(env).get("DARKMOON_MCP_READY_TIMEOUT") or "").strip()
    try:
        value = float(raw) if raw else DEFAULT_TIMEOUT
    except ValueError:
        return DEFAULT_TIMEOUT
    if value != value:  # NaN
        return DEFAULT_TIMEOUT
    return min(max(value, 1.0), MAX_TIMEOUT)


# ── one HTTP exchange, hard-bounded ──────────────────────────────────────────────────────────────

def _shutdown(sock: Optional[socket.socket]) -> None:
    try:
        if sock is not None:
            sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _sse_messages(text: str) -> List[object]:
    out: List[object] = []
    for block in text.replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(ln[5:].lstrip() for ln in block.split("\n") if ln.startswith("data:"))
        if data.strip():
            try:
                out.append(json.loads(data))
            except ValueError:
                out.append(None)
    return out


def _messages(content_type: str, text: str) -> List[object]:
    if "text/event-stream" in content_type:
        return _sse_messages(text)
    if not text.strip():
        return []
    try:
        obj = json.loads(text)
    except ValueError:
        raise ProbeError("malformed response (not JSON)")
    return obj if isinstance(obj, list) else [obj]


def _find(msgs: Iterable[object], msg_id: str) -> Optional[dict]:
    for m in msgs:
        if isinstance(m, dict) and m.get("id") == msg_id and ("result" in m or "error" in m):
            return m
    return None


def _exchange(url: str, method: str, headers: dict, payload: Optional[dict], clock: _Clock,
              want_id: Optional[str] = None, seen: Optional[dict] = None) -> Tuple[int, dict, str]:
    """One request. Returns (status, lower-cased headers, body text). Never outlives ``clock``: a timer shuts the
    socket down at the deadline, and every blocking call also carries the remaining time as its timeout."""
    parts = urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise ProbeError(f"unsupported MCP url {url!r}")
    left = clock.left()
    if left <= 0:
        raise ProbeError("deadline reached")
    conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=left)
    holder: dict = {}
    killer = threading.Timer(left, lambda: _shutdown(holder.get("sock")))
    killer.daemon = True
    killer.start()
    try:
        conn.connect()
        holder["sock"] = conn.sock
        body = json.dumps(payload).encode() if payload is not None else None
        conn.request(method, parts.path or "/", body=body, headers=headers)
        resp = conn.getresponse()
        rh = {k.lower(): v for k, v in resp.getheaders()}
        if seen is not None and rh.get("mcp-session-id"):
            seen["session"] = rh["mcp-session-id"]   # known before the body is judged: closed even if it is junk
        ctype = rh.get("content-type", "")
        buf = b""
        while True:
            left = clock.left()
            if left <= 0:
                raise ProbeError("deadline reached while reading the response")
            holder["sock"].settimeout(left)
            chunk = resp.read1(65536)
            if not chunk:
                break
            buf += chunk
            if len(buf) > MAX_BODY:
                raise ProbeError("response too large")
            # an SSE stream may stay open after our answer: stop as soon as it is there
            if want_id and "text/event-stream" in ctype and buf.endswith((b"\n\n", b"\r\n\r\n")) \
                    and _find(_sse_messages(buf.decode("utf-8", "replace")), want_id):
                break
        return resp.status, rh, buf.decode("utf-8", "replace")
    except ProbeError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if clock.left() <= 0:
            raise ProbeError("deadline reached (no complete answer)")
        raise ProbeError(f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__)
    finally:
        killer.cancel()
        try:
            conn.close()
        except Exception:
            pass


def _rpc(url: str, headers: dict, method: str, params: Optional[dict], clock: _Clock,
         seen: Optional[dict] = None) -> Tuple[dict, dict]:
    msg_id = f"dm-ready-{method.replace('/', '-')}-{uuid.uuid4().hex[:10]}"
    payload = {"jsonrpc": "2.0", "id": msg_id, "method": method, **({"params": params} if params is not None else {})}
    status, rh, text = _exchange(url, "POST", headers, payload, clock, want_id=msg_id, seen=seen)
    if status != 200:
        raise ProbeError(f"{method}: HTTP {status}")
    try:
        msgs = _messages(rh.get("content-type", ""), text)
    except ProbeError as exc:
        raise ProbeError(f"{method}: {exc}")
    msg = _find(msgs, msg_id)
    if msg is None:
        raise ProbeError(f"{method}: no JSON-RPC answer for our request id")
    if msg.get("jsonrpc") != "2.0":
        raise ProbeError(f"{method}: not a JSON-RPC 2.0 answer")
    if "error" in msg:
        err = msg.get("error")
        detail = err.get("message") if isinstance(err, dict) else err
        raise ProbeError(f"{method}: JSON-RPC error {str(detail)[:120]}")
    if not isinstance(msg.get("result"), dict):
        raise ProbeError(f"{method}: result is not an object")
    return msg["result"], rh


def probe_once(url: str, required: Iterable[str], budget: float,
               now: Callable[[], float] = time.monotonic) -> Tuple[bool, str]:
    """One full attempt within ``budget`` seconds (session close included). Returns (ready, reason)."""
    start = now()
    reserve = min(0.5, budget * 0.2)              # kept for closing our session, whatever happens before
    proto = _Clock(start + budget - reserve, now)
    base = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    seen: dict = {}
    try:
        result, _ = _rpc(url, base, "initialize", {
            "protocolVersion": OFFERED_VERSION, "capabilities": {},
            "clientInfo": {"name": "darkmoon-readiness", "version": "1"}}, proto, seen=seen)
        session = seen.get("session")
        version = result.get("protocolVersion")
        if not isinstance(version, str) or version not in HANDSHAKE_VERSIONS:
            return False, f"initialize: unsupported protocolVersion {version!r}"
        caps = result.get("capabilities")
        if not isinstance(caps, dict) or not isinstance(caps.get("tools"), dict):
            return False, "initialize: no tools capability"
        headers = dict(base, **{"MCP-Protocol-Version": version}, **({"Mcp-Session-Id": session} if session else {}))
        status, _, _ = _exchange(url, "POST", headers, {"jsonrpc": "2.0", "method": "notifications/initialized"},
                                 proto)
        if not 200 <= status < 300:
            return False, f"notifications/initialized: HTTP {status}"
        names, cursor = set(), None
        for _ in range(MAX_PAGES):
            listed, _ = _rpc(url, headers, "tools/list", {"cursor": cursor} if cursor else None, proto)
            tools = listed.get("tools")
            if not isinstance(tools, list):
                return False, "tools/list: tools is not a list"
            names.update(t.get("name") for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str))
            cursor = listed.get("nextCursor")
            if not isinstance(cursor, str) or not cursor:
                break
        missing = [t for t in required if t not in names]
        if missing:
            return False, "required tools missing: " + ", ".join(missing)
        return True, "ready"
    except ProbeError as exc:
        return False, str(exc)
    except Exception as exc:  # noqa: BLE001 — anything else the answer provokes is « not ready », never a crash:
        # the launchers read any exit code other than 0/3 as « no probe in this image » and would start the campaign
        # without the gate (Y5: a deeply nested JSON answer raised RecursionError -> exit 1).
        return False, f"unexpected answer ({type(exc).__name__}: {str(exc)[:120]})"
    finally:
        session = seen.get("session")
        if session:
            try:
                _exchange(url, "DELETE", dict(base, **{"Mcp-Session-Id": session}), None,
                          _Clock(start + budget, now))
            except Exception:  # noqa: BLE001 — closing our own session is best effort
                pass


def wait_ready(url: Optional[str] = None, required: Iterable[str] = REQUIRED_TOOLS, timeout: Optional[float] = None,
               env: Optional[Mapping[str, str]] = None, now: Callable[[], float] = time.monotonic,
               sleep: Callable[[float], None] = time.sleep) -> Readiness:
    """Probe until ready or until the hard global deadline (``timeout``, else DARKMOON_MCP_READY_TIMEOUT)."""
    url = url or mcp_url(env)
    required = tuple(required)
    total = ready_timeout(env) if timeout is None else max(0.05, float(timeout))
    start = now()
    end = start + total
    attempts, reason = 0, "not probed"
    answered = None     # last reason given by the server itself (not by our own deadline cutting an attempt short)
    while True:
        left = end - now()
        if left <= 0:
            break
        attempts += 1
        ok, reason = probe_once(url, required, min(ATTEMPT_CAP, left), now=now)
        if ok:
            return Readiness(True, reason, attempts, now() - start, url=url)
        if not reason.startswith("deadline reached"):
            answered = reason
        pause = min(RETRY_EVERY, end - now())
        if pause <= 0:
            break
        sleep(pause)
    if answered and answered != reason and reason.startswith("deadline reached"):
        # the last attempt was only cut by the global deadline: keep what the server actually answered before
        reason = f"{reason} (previous attempt: {answered})"
    return Readiness(False, reason, attempts, now() - start, url=url)


def check_for_campaign(env: Optional[Mapping[str, str]] = None, **kw) -> Readiness:
    """The launch gate: wait (bounded) for the persistent MCP; skipped when no persistent MCP is used."""
    transport = (_env(env).get("DARKMOON_MCP_TRANSPORT") or "http").strip().lower()
    if transport in ("stdio", "sse"):
        return Readiness(True, f"DARKMOON_MCP_TRANSPORT={transport}: no persistent streamable-http MCP to probe",
                         skipped=True)
    return wait_ready(env=env, **kw)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="darkmoon-mcp-readiness", description=(__doc__ or "").split("\n")[0])
    ap.add_argument("--url", help="MCP endpoint (default from DARKMOON_MCP_HOST/PORT/PATH)")
    ap.add_argument("--timeout", type=float, help="hard global deadline in seconds (default DARKMOON_MCP_READY_TIMEOUT"
                                                    f" or {DEFAULT_TIMEOUT:g})")
    ap.add_argument("--require", help="comma-separated required tool names (default: %s)" % ",".join(REQUIRED_TOOLS))
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return EXIT_READY if exc.code == 0 else EXIT_USAGE
    required = tuple(t.strip() for t in a.require.split(",") if t.strip()) if a.require else REQUIRED_TOOLS
    if a.url:
        res = wait_ready(url=a.url, required=required, timeout=a.timeout)
    else:
        res = check_for_campaign(required=required, timeout=a.timeout)
    print(res.line(), flush=True)
    return EXIT_READY if res.ready else EXIT_NOT_READY


if __name__ == "__main__":
    sys.exit(main())
