"""Which OpenCode run a Darkmoon MCP call belongs to (Community), from what the runtime actually provides.

Contract (one chain, every link an exact identifier, never a modification date nor a "latest" guess):

* the OpenCode instance  -> its session store: the file the OpenCode binary itself reports (``opencode db path``,
  exported as ``DARKMOON_OPENCODE_DB`` by the container entrypoint before the MCP starts; OpenCode's own rule
  otherwise: ``OPENCODE_DB``, else ``opencode.db`` of the released channel, else the single ``opencode-<channel>.db``).
  Resolved ONCE per MCP operation (``frozen_db``), so one call never reads two different stores;
* the calling session    -> the Darkmoon OpenCode plugin ``conf/plugins/darkmoon-run-context.ts`` adds the id of the
  session that runs the tool (``tool.execute.before`` hook: the orchestrator's session, or a sub-agent's child
  session) to the arguments of every ``darkmoon_*`` MCP call, under ``SESSION_ARG``. The MCP middleware removes it
  before the tool sees its arguments (``take_session``), so no tool signature changes;
* the root session       -> exact ``parent_id`` walk in that store (nested sub-agents included), read afresh at every
  call (C-01: no cache, an indexed read costs < 0.1 ms): a session deleted, another store, a file replaced, recreated
  or restored at the same path are always answered from what the store holds now; a store that is absent or cannot
  be read right now answers nothing (``unresolved``, refused), never an earlier answer;
* the campaign           -> run key = first 8 hex of sha256(root session id): one key per root session (one campaign
  per ``opencode run``, per TUI session, kept by ``-s`` resume and by an MCP restart). It is the run key of
  ``api/run_binding.py``: the campaign is opened under it and bound to it, so findings, nodes, report and
  finalisation of another run are refused.

A call that carries a session the store cannot resolve (store missing/locked, unknown session, malformed id) is
``unresolved``: it is refused explicitly, never attached to another campaign. A call that carries no session at all
(manual MCP client, tests, plugin disabled) is ``absent``: the historical behaviour applies (see live_push).
"""
from __future__ import annotations

import contextlib
import contextvars
import hashlib
import json
import logging
import os
import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple
from urllib.parse import quote

SESSION_ARG = "__darkmoon_session"          # same literal in conf/plugins/darkmoon-run-context.ts
DB_ENV = "DARKMOON_OPENCODE_DB"              # exported by conf/entrypoint-opencode.sh from `opencode db path`
LOGGER = "darkmoon.mcp.run_context"
UNRESOLVED_ERROR = ("run context unresolved: the OpenCode session of this call is not readable in the session store "
                    "right now; nothing was written, retry the call")
AMBIGUOUS_ERROR = ("run context ambiguous: several OpenCode runs are active and this call carries no session; "
                   "nothing was written (launch the campaign through darkmoon.sh / the TUI so the call is identified)")

_SESSION_RE = re.compile(r"^ses_[A-Za-z0-9]{8,64}$")
_MAX_DEPTH = 64
_INVALID = "\x00invalid"

_caller_session: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("darkmoon_caller_session", default=None)
_frozen_db: contextvars.ContextVar[Optional[Path]] = contextvars.ContextVar("darkmoon_frozen_db", default=None)


def _log() -> logging.Logger:
    return logging.getLogger(LOGGER)


# ------------------------------------------------------------------ session store of the OpenCode instance

def resolve_db_in_dir(data_dir: Path) -> Optional[Path]:
    """OpenCode's own naming in ``data_dir``: ``opencode.db`` (released channels), else the only
    ``opencode-<channel>.db``. Several channel stores and no released one: ambiguous -> None (never "the newest")."""
    released = data_dir / "opencode.db"
    if released.exists():
        return released
    try:
        channel = sorted(p for p in data_dir.glob("opencode-*.db") if p.is_file())
    except OSError:
        return None
    if len(channel) == 1:
        return channel[0]
    if len(channel) > 1:
        _log().warning("run-context: %d OpenCode channel stores in %s and no %s: none chosen (set %s)",
                       len(channel), data_dir, released.name, DB_ENV)
    return None


def resolve_db(data_dir: Path) -> Optional[Path]:
    """The store the OpenCode binary of this container uses: ``DARKMOON_OPENCODE_DB`` (what ``opencode db path``
    printed at container start), else ``OPENCODE_DB`` with OpenCode's rule (absolute, or relative to the data dir),
    else ``resolve_db_in_dir``."""
    reported = (os.environ.get(DB_ENV) or "").strip()
    if reported and reported != ":memory:":
        return Path(reported)
    own = (os.environ.get("OPENCODE_DB") or "").strip()
    if own == ":memory:":
        return None
    if own:
        p = Path(own)
        return p if p.is_absolute() else data_dir / p
    return resolve_db_in_dir(data_dir)


def frozen() -> Optional[Path]:
    """The store fixed for the current operation, if any."""
    return _frozen_db.get()


@contextlib.contextmanager
def frozen_db(resolver) -> Iterator[Optional[Path]]:
    """Fix the store for the whole operation (nested operations keep the outer one)."""
    current = _frozen_db.get()
    if current is not None:
        yield current
        return
    try:
        db = resolver()
    except Exception:  # noqa: BLE001
        db = None
    token = _frozen_db.set(Path(db) if db else Path("/nonexistent/darkmoon-no-opencode-store"))
    try:
        yield _frozen_db.get()
    finally:
        _frozen_db.reset(token)


# ------------------------------------------------------------------ calling session (set by the MCP middleware)

def take_session(arguments: Any) -> Optional[str]:
    """Remove ``SESSION_ARG`` from a tool call's arguments (in place) and return it (``_INVALID`` when malformed,
    None when absent). Called by the MCP middleware before the tool validates its arguments."""
    if not isinstance(arguments, dict) or SESSION_ARG not in arguments:
        return None
    raw = arguments.pop(SESSION_ARG, None)
    v = str(raw or "").strip()
    return v if _SESSION_RE.match(v) else _INVALID


@contextlib.contextmanager
def calling_session(session: Optional[str]) -> Iterator[None]:
    token = _caller_session.set(session)
    try:
        yield
    finally:
        _caller_session.reset(token)


def current_session() -> Optional[str]:
    return _caller_session.get()


# ------------------------------------------------------------------ session -> root -> run key

def _connect(db: Path) -> sqlite3.Connection:
    """Read-only: the MCP never creates nor writes OpenCode's store."""
    return sqlite3.connect(f"file:{quote(str(db))}?mode=ro", uri=True, timeout=2)


def root_of(db: Optional[Path], session: str) -> Optional[str]:
    """Root of ``session`` by exact ``parent_id`` walk in ``db``, read from the store as it is now (C-01: never
    cached); None when there is no store, it cannot be read right now (locked, unreadable, corrupt, schema without
    ``session``), the session is unknown, or the chain is cyclic / too deep."""
    if not db or not Path(db).exists():
        return None
    try:
        conn = _connect(Path(db))
        try:
            cur, seen = session, set()
            for _ in range(_MAX_DEPTH):
                row = conn.execute("SELECT parent_id FROM session WHERE id = ?", (cur,)).fetchone()
                if row is None:
                    return None                         # unknown session in this store
                seen.add(cur)
                parent = row[0]
                if not parent:
                    return cur
                if parent in seen:
                    return None                         # cyclic chain
                cur = str(parent)
            return None                                 # too deep
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - locked, corrupt, schema without `session`: unresolved, never guessed
        return None


def run_key(root_session: str) -> str:
    """The 8-hex run key of a root session (the format of api/run_binding.py)."""
    return hashlib.sha256(str(root_session).encode("utf-8")).hexdigest()[:8]


@dataclass(frozen=True)
class Identity:
    state: str                      # "absent" | "ok" | "unresolved"
    session: Optional[str] = None   # the calling OpenCode session
    root: Optional[str] = None      # its root session
    key: Optional[str] = None       # run key of the root

    @property
    def is_subagent(self) -> bool:
        return self.state == "ok" and self.session != self.root


def identity(db: Optional[Path], session: Optional[str] = None) -> Identity:
    """Identity of the calling run (``session`` defaults to the one the middleware recorded for this call)."""
    s = current_session() if session is None else session
    if s is None:
        return Identity("absent")
    if s == _INVALID:
        return Identity("unresolved")
    root = root_of(db, s)
    if not root:
        return Identity("unresolved", session=s)
    return Identity("ok", session=s, root=root, key=run_key(root))


# ------------------------------------------------------------------ calls without a session (historical path)

ACTIVE_WINDOW_MS = 15 * 60 * 1000


def historical_key(root_session: str) -> str:
    """The campaign key the historical keyless path gives a root session (live_push._run_campaign_frag: first 8
    characters of the id without ``ses_``), i.e. the ``session_id`` of a campaign it opened."""
    clean = str(root_session or "").replace("ses_", "").replace("-", "")
    return clean[:8] if len(clean) >= 8 else clean


def blocking_roots(roots: Any, guessed_key: str, campaigns: Any, terminal: Any) -> list:
    """Active roots that make a keyless init ambiguous (W15, AN-07). The keyless init is given the campaign key of the
    LATEST root (``guessed_key``); it is safe only if no other active root may be the one calling. A root other than
    the guessed one does not block when it has a campaign (under its historical key or its run key) and every such
    campaign is finished (``terminal`` statuses): that run has ended its mission. A root with an open campaign, or
    with no campaign yet (it may be the one opening it now), blocks: the init would be attached to the wrong run."""
    by_key: Dict[str, list] = {}
    for c in campaigns or []:
        if isinstance(c, dict) and not c.get("is_subagent"):
            by_key.setdefault(str(c.get("session_id") or ""), []).append(str(c.get("status") or "running").lower())
    out = []
    for r in sorted(roots or []):
        hk = historical_key(r)
        if hk == guessed_key:
            continue
        statuses = by_key.get(hk, []) + by_key.get(run_key(r), [])
        if statuses and all(st in terminal for st in statuses):
            continue
        out.append(r)
    return out


def root_created_ms(db: Optional[Path], root: Optional[str] = None) -> Optional[Tuple[str, float]]:
    """(root session id, its ``time_created`` in ms) for ``root``, or for the latest created root when ``root`` is None
    (the one the keyless path guesses). None when unknown (no store, unreadable, no such session, older schema)."""
    if not db or not Path(db).exists():
        return None
    try:
        conn = _connect(Path(db))
        try:
            if root is None:
                row = conn.execute("SELECT id, time_created FROM session WHERE parent_id IS NULL "
                                   "ORDER BY time_created DESC LIMIT 1").fetchone()
            else:
                row = conn.execute("SELECT id, time_created FROM session WHERE id = ?", (root,)).fetchone()
        finally:
            conn.close()
        return (str(row[0]), float(row[1])) if row and row[0] and row[1] is not None else None
    except Exception:  # noqa: BLE001
        return None


def active_root_ids(db: Optional[Path], now_ms: float) -> Optional[set]:
    """The root sessions that have activity (their own or a descendant's ``time_updated``) in the last
    ``ACTIVE_WINDOW_MS``; None when unknown (no store, no ``time_updated`` column)."""
    if not db or not Path(db).exists():
        return None
    try:
        conn = _connect(Path(db))
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(session)")}
            if "time_updated" not in cols:
                return None
            rows = conn.execute("SELECT id, parent_id, time_updated FROM session").fetchall()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return None
    parent = {str(r[0]): (str(r[1]) if r[1] else None) for r in rows}
    active = set()
    for sid, _p, t in rows:
        try:
            recent = float(t or 0) >= now_ms - ACTIVE_WINDOW_MS
        except (TypeError, ValueError):
            recent = False
        if not recent:
            continue
        cur, depth = str(sid), 0
        while parent.get(cur) and depth < _MAX_DEPTH:
            cur, depth = parent[cur], depth + 1
        active.add(cur)
    return active


# ---- R-04: a campaign the production Community image opened, proven from OpenCode's own store ---------------------
# That image keyed a campaign on the id of its MCP process (get_session), never on a root session, and one process gave
# the same id to every session it served on a day. What ties such a campaign to one run with certainty is in OpenCode's
# store: the output of the darkmoon_dashboard_init_campaign call that returned its id to a session of that run.

INIT_TOOL = "darkmoon_dashboard_init_campaign"


def _like(value: str) -> str:
    return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _init_output_campaign(data: Any) -> Optional[str]:
    """The campaign id a completed init tool part returned (its output parsed as JSON), else None."""
    try:
        d = json.loads(data)
        st = d.get("state")
        if d.get("type") != "tool" or d.get("tool") != INIT_TOOL or st.get("status") != "completed":
            return None
        out = json.loads(st.get("output") or "")
    except (TypeError, ValueError, AttributeError):
        return None
    cid = out.get("campaign_id") if isinstance(out, dict) and "error" not in out else None
    return cid if isinstance(cid, str) and cid else None


def campaigns_returned_to_run(db: Optional[Path], root: str, campaign_ids: Any) -> set:
    """(R-04) The ids of ``campaign_ids`` that OpenCode's store ties to the run of root session ``root`` with certainty:
    a completed ``darkmoon_dashboard_init_campaign`` call of a session of that run (the root or a descendant, exact
    ``parent_id`` walk) RETURNED exactly that id, and no part of a session outside that run names it (a campaign the
    production MCP gave to several sessions is several runs'). Empty when nothing is proven or the store cannot be
    read. Read-only; the full scan runs only for an id the run's own parts returned."""
    wanted = {str(c) for c in campaign_ids or () if c}
    if not wanted or not root or not _SESSION_RE.match(str(root)) or not db or not Path(db).exists():
        return set()
    try:
        conn = _connect(Path(db))
        try:
            rows = conn.execute("SELECT id, parent_id FROM session").fetchall()
            parent = {str(r[0]): (str(r[1]) if r[1] else None) for r in rows}
            run = set()
            for sid in parent:
                cur, depth = sid, 0
                while parent.get(cur) and depth < _MAX_DEPTH:
                    cur, depth = parent[cur], depth + 1
                if cur == root and not parent.get(cur):
                    run.add(sid)
            returned = set()
            for sid in sorted(run):
                for (data,) in conn.execute("SELECT data FROM part WHERE session_id = ? AND data LIKE ? ESCAPE '\\'",
                                            (sid, _like(INIT_TOOL))):
                    cid = _init_output_campaign(data)
                    if cid in wanted:
                        returned.add(cid)
            for cid in sorted(returned):
                named_by = {str(r[0]) for r in conn.execute(
                    "SELECT DISTINCT session_id FROM part WHERE data LIKE ? ESCAPE '\\'", (_like(cid),))}
                if not named_by <= run:
                    returned.discard(cid)
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - locked, corrupt, older schema without `part`: nothing is proven
        return set()
    return returned

