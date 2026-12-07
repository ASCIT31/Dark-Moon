"""
The agent of an OpenCode session (F7): which Darkmoon agent made a call, read from OpenCode's own store, never from a
name the model writes.

The calling session is the one the Darkmoon OpenCode plugin ``conf/plugins/darkmoon-run-context.ts`` attaches to every
``darkmoon_*`` MCP call (``api/run_context.py``, W15: ``current_session()``, the store fixed for the operation
``frozen()``). This module only maps that exact session id to its agent:

1. the ``agent`` field of the session's latest message (OpenCode records it on every user / assistant message);
2. else the sub-agent title OpenCode gives a child session (« ... (@<agent> subagent) »).

Read-only (``mode=ro``), bounded, never raises: None when the store, the session or a valid agent name is missing,
and the caller then keeps its historical behaviour. When ``api/run_context.py`` is not shipped (a branch without the
W15 plugin), ``caller_agent()`` is None.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

_AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_SUBAGENT_TITLE = re.compile(r"\(@([A-Za-z0-9_.-]{1,64}) subagent\)")
_SESSION_RE = re.compile(r"^ses_[A-Za-z0-9]{8,64}$")
_MAX_MESSAGES = 50


def _valid(name: Any) -> Optional[str]:
    n = str(name or "").strip()
    return n if _AGENT_RE.match(n) else None


def agent_of(db: Optional[Path], session: Optional[str]) -> Optional[str]:
    """The agent of ``session`` in the OpenCode store ``db``; None when unknown."""
    if not session or not _SESSION_RE.match(str(session)) or not db or not Path(db).exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{quote(str(db))}?mode=ro", uri=True, timeout=2)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "message" in tables:
                rows = conn.execute("SELECT data FROM message WHERE session_id = ? ORDER BY time_created DESC, id DESC "
                                    "LIMIT ?", (session, _MAX_MESSAGES)).fetchall()
                for (data,) in rows:
                    try:
                        d = json.loads(data)
                    except (TypeError, ValueError):
                        continue
                    name = _valid(d.get("agent")) if isinstance(d, dict) else None
                    if name:
                        return name
            if "session" in tables:
                row = conn.execute("SELECT title FROM session WHERE id = ?", (session,)).fetchone()
                m = _SUBAGENT_TITLE.search(str(row[0] or "")) if row else None
                if m:
                    return _valid(m.group(1).lower())
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - locked / missing / other schema: unknown, never guessed
        return None
    return None


def caller_agent() -> Optional[str]:
    """The agent of the session that made the CURRENT MCP call (api/run_context.py), or None."""
    try:
        from api import run_context  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - not shipped on this branch: historical behaviour
        return None
    try:
        session = run_context.current_session()
        if not session:
            return None
        db = run_context.frozen() if hasattr(run_context, "frozen") else None
        if db is None:
            from api import live_push
            resolver = getattr(live_push, "_opencode_db", None)
            db = resolver() if callable(resolver) else None
        return agent_of(db, session)
    except Exception:  # noqa: BLE001
        return None
