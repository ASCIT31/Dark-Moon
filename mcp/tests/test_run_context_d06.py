"""D-06 (counter-audit, P3) — api/run_context.py: a store recreated on the same inode or restored in place is read
afresh; C-01: roots are no longer cached, so the same file momentarily unreadable (locked) answers nothing (unresolved)
until it can be read again."""
import os
import sqlite3

from api import run_context as rc


def _mk(path, rows):
    c = sqlite3.connect(str(path))
    c.execute("CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, time_updated INTEGER)")
    c.executemany("INSERT INTO session VALUES (?,?,0)", rows)
    c.commit()
    c.close()


def test_d06_store_recreated_or_restored_in_place_is_read_afresh(tmp_path):
    s, db = "ses_shared0001AAAA", tmp_path / "opencode.db"
    _mk(db, [("ses_rootAAAA0001", None), (s, "ses_rootAAAA0001")])
    assert rc.root_of(db, s) == "ses_rootAAAA0001"
    bk = tmp_path / "bk.db"
    _mk(bk, [("ses_rootBBBB0002", None), (s, "ses_rootBBBB0002")])
    ino = os.stat(db).st_ino
    db.write_bytes(bk.read_bytes())                         # restore in place: same inode, other content
    assert os.stat(db).st_ino == ino and rc.root_of(db, s) == "ses_rootBBBB0002"
    db.write_bytes(b"")
    db.unlink()
    _mk(db, [("ses_rootCCCC0003", None)])                   # recreated (inode possibly reused), session gone
    assert rc.root_of(db, s) is None


def test_d06_same_file_momentarily_unreadable_is_unresolved_then_read_again(tmp_path):
    s, db = "ses_shared0002AAAA", tmp_path / "opencode.db"
    _mk(db, [("ses_rootAAAA0001", None), (s, "ses_rootAAAA0001")])
    assert rc.root_of(db, s) == "ses_rootAAAA0001"
    c = sqlite3.connect(str(db))
    c.execute("INSERT INTO session VALUES ('ses_other0001', NULL, 0)")    # OpenCode writes: mtime/size change
    c.commit()
    c.close()
    lock = sqlite3.connect(str(db), isolation_level=None)
    lock.execute("PRAGMA locking_mode=EXCLUSIVE")
    lock.execute("BEGIN EXCLUSIVE")
    try:
        assert rc.root_of(db, s) is None                    # locked: unresolved (C-01: no earlier answer kept)
        assert rc.root_of(db, "ses_other0001") is None      # never resolved: unknown, never guessed
    finally:
        lock.execute("ROLLBACK")
        lock.close()
    assert rc.root_of(db, s) == "ses_rootAAAA0001"         # readable again: read afresh
    other = tmp_path / "other.db"
    _mk(other, [("ses_rootZZZZ0009", None), (s, "ses_rootZZZZ0009")])
    os.replace(other, db)                                   # another file at the path: nothing stale survives
    assert rc.root_of(db, s) == "ses_rootZZZZ0009"
