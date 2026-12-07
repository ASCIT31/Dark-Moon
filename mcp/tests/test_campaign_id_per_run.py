"""Community: each `opencode run` (one ROOT opencode session) gets its own campaign. The released opencode writes
« opencode.db » (a dev build « opencode-dev.db »); the hard-coded « opencode-dev.db » never existed in the image, so
every run of a container fell back to the MCP SESSION_ID and two campaigns merged into one (reproduced 02/12/2026:
a Juice Shop run and an embedded run both reported camp_20261202_d06ee281)."""
import sqlite3
import time

from api import live_push


def _db(path, roots):
    c = sqlite3.connect(str(path))
    c.execute("CREATE TABLE session (id TEXT, parent_id TEXT, time_created INTEGER)")
    for i, sid in enumerate(roots):
        c.execute("INSERT INTO session VALUES (?, NULL, ?)", (sid, i))
    c.commit(); c.close()


def test_released_db_name_is_resolved(tmp_path, monkeypatch):
    monkeypatch.setattr(live_push, "_OPENCODE_DB", None)
    monkeypatch.setattr(live_push, "_OPENCODE_DATA_DIR", tmp_path)
    _db(tmp_path / "opencode.db", ["ses_aaaa1111x"])
    assert live_push._opencode_db() == tmp_path / "opencode.db"
    assert live_push._run_campaign_frag("d06ee281") == "aaaa1111"


def test_two_runs_get_two_campaign_keys(tmp_path, monkeypatch):
    monkeypatch.setattr(live_push, "_OPENCODE_DB", None)
    monkeypatch.setattr(live_push, "_OPENCODE_DATA_DIR", tmp_path)
    _db(tmp_path / "opencode.db", ["ses_aaaa1111x"])
    first = live_push._run_campaign_frag("d06ee281")
    c = sqlite3.connect(str(tmp_path / "opencode.db")); c.execute("INSERT INTO session VALUES ('ses_bbbb2222y', NULL, 9)"); c.commit(); c.close()
    second = live_push._run_campaign_frag("d06ee281")
    assert first != second and "d06ee281" not in (first, second)


def test_newest_db_wins_and_absent_falls_back(tmp_path, monkeypatch):
    monkeypatch.setattr(live_push, "_OPENCODE_DB", None)
    monkeypatch.setattr(live_push, "_OPENCODE_DATA_DIR", tmp_path)
    assert live_push._run_campaign_frag("d06ee281") == "d06ee281"      # no DB at all: unchanged fallback
    _db(tmp_path / "opencode-dev.db", ["ses_cccc3333z"]); time.sleep(0.01)
    _db(tmp_path / "opencode.db", ["ses_dddd4444w"])
    assert live_push._opencode_db().name == "opencode.db"
