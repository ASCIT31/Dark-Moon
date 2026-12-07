"""C-01 (code audit, rc6) — api/run_context.py: a session deleted from OpenCode's store (WAL, as OpenCode 1.19.6 writes
it, with its long-lived connection) is unknown at once. The former root cache was keyed on the main file's inode,
mtime and size, which a commit in the -wal does not change: the deleted session kept its former root until a
checkpoint. Roots are now read afresh at every call."""
import os
import sqlite3

from api import run_context as rc

ROOT, CHILD, OTHER = "ses_c01root0000AAAA", "ses_c01child000AAAA", "ses_c01root0000BBBB"


def _wal_store(path):
    w = sqlite3.connect(str(path), isolation_level=None)
    w.execute("PRAGMA journal_mode = WAL")
    w.execute("PRAGMA synchronous = NORMAL")
    w.execute("CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, time_created INTEGER, time_updated INTEGER)")
    w.executemany("INSERT INTO session VALUES (?, ?, 1, 1)", [(ROOT, None), (CHILD, ROOT), (OTHER, None)])
    w.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return w


def _meta(path):
    st = os.stat(path)
    return st.st_ino, st.st_mtime_ns, st.st_size


def test_c01_session_deleted_in_the_wal_is_unknown_at_once(tmp_path):
    db = tmp_path / "opencode.db"
    w = _wal_store(db)
    try:
        assert rc.root_of(db, CHILD) == ROOT                         # resolved once (was: cached)
        before = _meta(db)
        w.execute("DELETE FROM session WHERE id = ?", (CHILD,))      # committed in the -wal, writer still open
        assert _meta(db) == before                                   # precondition: main file metadata unchanged
        assert rc.root_of(db, CHILD) is None                         # deleted: unknown, never its former root
        ident = rc.identity(db, CHILD)
        assert ident.state == "unresolved" and ident.key is None     # the call is refused, attached to no run
    finally:
        w.close()


def test_c01_legitimate_sessions_still_resolve_from_the_wal(tmp_path):
    db = tmp_path / "opencode.db"
    w = _wal_store(db)
    try:
        assert rc.root_of(db, ROOT) == ROOT
        w.execute("DELETE FROM session WHERE id = ?", (CHILD,))
        w.execute("INSERT INTO session VALUES ('ses_c01child001AAAA', ?, 2, 2)", (ROOT,))   # new sub-agent (WAL only)
        w.execute("INSERT INTO session VALUES ('ses_c01nested00AAAA', 'ses_c01child001AAAA', 3, 3)")
        assert rc.root_of(db, ROOT) == ROOT                          # the root of the deleted child is still served
        assert rc.root_of(db, "ses_c01child001AAAA") == ROOT
        assert rc.root_of(db, "ses_c01nested00AAAA") == ROOT         # nested sub-agent: exact parent walk
        assert rc.identity(db, "ses_c01nested00AAAA").key == rc.run_key(ROOT)
        assert rc.root_of(db, OTHER) == OTHER                        # another run keeps its own root
        assert rc.root_of(db, "ses_c01never000AAAA") is None         # never existed: unknown
    finally:
        w.close()
