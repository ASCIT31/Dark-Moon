"""W15 — api/run_context.py: store resolution, exact root walk, run key, argument stripping, one store per operation."""
import os
import re
import sqlite3
import time
from pathlib import Path

import pytest

from api import live_push as lp
from api import run_context as rc

PLUGIN = Path(__file__).resolve().parents[2] / "conf" / "plugins" / "darkmoon-run-context.ts"
APPLY = Path(__file__).resolve().parents[2] / "conf" / "apply-settings.sh"
ENTRY = Path(__file__).resolve().parents[2] / "conf" / "entrypoint-opencode.sh"


def _store(path, rows, updated=True):
    c = sqlite3.connect(str(path))
    cols = "id TEXT, parent_id TEXT, time_created INTEGER" + (", time_updated INTEGER" if updated else "")
    c.execute(f"CREATE TABLE session ({cols})")
    now = int(time.time() * 1000)
    for sid, parent in rows:
        c.execute(f"INSERT INTO session VALUES ({'?,?,?,?' if updated else '?,?,?'})",
                  (sid, parent, now, now) if updated else (sid, parent, now))
    c.commit()
    c.close()
    return path


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv(rc.DB_ENV, raising=False)
    monkeypatch.delenv("OPENCODE_DB", raising=False)
    yield


def test_plugin_and_mcp_share_the_argument_and_the_plugin_is_registered():
    text = PLUGIN.read_text("utf-8")
    assert re.search(r'const SESSION_ARG = "([^"]+)"', text).group(1) == rc.SESSION_ARG
    assert '"tool.execute.before"' in text and 'MCP_PREFIX = "darkmoon_"' in text
    # AN-07: listed in opencode.json's plugin list next to the privacy plugin, in both editions (Pro used to drop a
    # copy into ~/.opencode/plugins instead, and its CLI/TUI calls reached the MCP without a session)
    lists = [ln for ln in APPLY.read_text("utf-8").splitlines() if '"plugin"' in ln and "darkmoon-privacy.ts" in ln]
    assert len(lists) == 1 and "file:///opt/darkmoon/plugins/darkmoon-run-context.ts" in lists[0]
    if not (ENTRY.parents[1] / "mcp" / "api" / "routes_run.py").exists():
        # Community (root container, the entrypoint starts the MCP): the store the binary reports is exported for it.
        # Pro: `opencode db path` = <OPENCODE_DATA_DIR>/opencode.db, what resolve_db finds by OpenCode's naming rule.
        assert "opencode db path" in ENTRY.read_text("utf-8") and rc.DB_ENV in ENTRY.read_text("utf-8")


def test_store_resolution_follows_the_runtime_not_the_mtime(tmp_path, monkeypatch):
    assert rc.resolve_db(tmp_path) is None
    _store(tmp_path / "opencode-dev.db", [])
    assert rc.resolve_db(tmp_path) == tmp_path / "opencode-dev.db"          # the only store: a dev build's
    _store(tmp_path / "opencode.db", [])
    assert rc.resolve_db(tmp_path) == tmp_path / "opencode.db"              # released name wins, whatever the mtime
    (tmp_path / "opencode.db").unlink()
    _store(tmp_path / "opencode-local.db", [])
    assert rc.resolve_db(tmp_path) is None                                  # two channel stores: ambiguous
    monkeypatch.setenv("OPENCODE_DB", "custom.db")
    assert rc.resolve_db(tmp_path) == tmp_path / "custom.db"                # OpenCode's own rule
    monkeypatch.setenv(rc.DB_ENV, "/srv/oc/opencode.db")
    assert rc.resolve_db(tmp_path) == Path("/srv/oc/opencode.db")           # what the binary reported wins


def test_exact_root_walk_nested_unknown_cycle(tmp_path):
    db = _store(tmp_path / "opencode.db", [("ses_root0001AAAA", None), ("ses_child001AAAA", "ses_root0001AAAA"),
                                           ("ses_grand001AAAA", "ses_child001AAAA"),
                                           ("ses_cyc00001AAAA", "ses_cyc00002AAAA"),
                                           ("ses_cyc00002AAAA", "ses_cyc00001AAAA")])
    assert rc.root_of(db, "ses_grand001AAAA") == "ses_root0001AAAA"
    assert rc.root_of(db, "ses_root0001AAAA") == "ses_root0001AAAA"
    assert rc.root_of(db, "ses_unknown1AAAA") is None
    assert rc.root_of(db, "ses_cyc00001AAAA") is None
    assert rc.root_of(tmp_path / "absent.db", "ses_never001AAAA") is None
    assert rc.root_of(None, "ses_grand001AAAA") is None   # Y2: no store, no cached root (was: kept if the store goes)
    assert not (tmp_path / "absent.db").exists()                            # read-only: never creates a store


def test_identity_and_run_key(tmp_path):
    db = _store(tmp_path / "opencode.db", [("ses_root0001AAAA", None), ("ses_child001AAAA", "ses_root0001AAAA")])
    assert rc.identity(db, None).state == "absent"
    ok = rc.identity(db, "ses_child001AAAA")
    assert ok.state == "ok" and ok.root == "ses_root0001AAAA" and ok.is_subagent and re.match(r"^[0-9a-f]{8}$", ok.key)
    assert rc.identity(db, "ses_root0001AAAA").key == ok.key
    assert rc.run_key("ses_dc832a26fffeA") != rc.run_key("ses_dc832a26fffeB")  # same 16 ms prefix, distinct keys
    assert rc.identity(db, "ses_nothere01AAAA").state == "unresolved"


def test_arguments_are_stripped_and_malformed_ids_rejected():
    args = {"campaign_id": "c", rc.SESSION_ARG: "ses_root0001AAAA"}
    assert rc.take_session(args) == "ses_root0001AAAA" and rc.SESSION_ARG not in args
    bad = {rc.SESSION_ARG: "../../etc"}
    assert rc.identity(None, rc.take_session(bad)).state == "unresolved"
    assert rc.take_session({"x": 1}) is None and rc.take_session(None) is None


def test_ambiguity_counts_active_runs_including_subagent_activity(tmp_path):
    db = _store(tmp_path / "opencode.db", [("ses_root0001AAAA", None), ("ses_root0002BBBB", None)])
    assert len(rc.active_root_ids(db, time.time() * 1000)) == 2
    assert len(rc.active_root_ids(db, time.time() * 1000 + rc.ACTIVE_WINDOW_MS * 2)) == 0
    legacy = _store(tmp_path / "legacy.db", [("ses_root0001AAAA", None)], updated=False)
    assert rc.active_root_ids(legacy, time.time() * 1000) is None              # no time_updated: unknown


def test_one_store_per_operation(tmp_path, monkeypatch):
    """The store is resolved once per init, even if the data dir changes during the operation."""
    calls = []
    real = lp._resolve_opencode_db

    def counting():
        calls.append(1)
        return real()
    monkeypatch.setattr(lp, "_resolve_opencode_db", counting)
    with rc.frozen_db(lp._resolve_opencode_db):
        first = lp._opencode_db()
        assert lp._opencode_db() == first and lp._opencode_db() == first
    assert len(calls) == 1


# ---------------------------------------------------------------- Y2: the root cache is scoped to the store actually read

def test_y2_same_session_in_two_stores_resolves_against_each_store(tmp_path):
    """Owner counter-audit point 2: a session -> root cache keyed by the session alone served the root of the first
    store for the same session id read from a second store."""
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = _store(tmp_path / "a" / "opencode.db", [("ses_root000AAAAAA", None), ("ses_same0001AAAA", "ses_root000AAAAAA")])
    b = _store(tmp_path / "b" / "opencode.db", [("ses_root000BBBBBB", None), ("ses_same0001AAAA", "ses_root000BBBBBB")])
    assert rc.root_of(a, "ses_same0001AAAA") == "ses_root000AAAAAA"
    assert rc.root_of(b, "ses_same0001AAAA") == "ses_root000BBBBBB"
    assert rc.root_of(a, "ses_same0001AAAA") == "ses_root000AAAAAA"
    assert rc.identity(b, "ses_same0001AAAA").key == rc.run_key("ses_root000BBBBBB")
    alias = tmp_path / "alias.db"                                           # same file through another path: same store
    alias.symlink_to(b)
    assert rc.root_of(alias, "ses_same0001AAAA") == "ses_root000BBBBBB"


def test_y2_replaced_store_file_invalidates_the_cache(tmp_path):
    db = _store(tmp_path / "opencode.db", [("ses_root000AAAAAA", None), ("ses_same0001AAAA", "ses_root000AAAAAA")])
    assert rc.root_of(db, "ses_same0001AAAA") == "ses_root000AAAAAA"
    new = _store(tmp_path / "opencode.db.new", [("ses_root000BBBBBB", None), ("ses_same0001AAAA", "ses_root000BBBBBB")])
    new.replace(db)                                                         # atomic replacement at the same path
    assert rc.root_of(db, "ses_same0001AAAA") == "ses_root000BBBBBB"
    gone = _store(tmp_path / "opencode.db.empty", [("ses_other001CCCC", None)])
    gone.replace(db)                                                        # replaced by a store without the session
    assert rc.root_of(db, "ses_same0001AAAA") is None


def test_y2_unavailable_store_never_serves_a_cached_root(tmp_path):
    db = _store(tmp_path / "opencode.db", [("ses_root000AAAAAA", None), ("ses_same0001AAAA", "ses_root000AAAAAA")])
    assert rc.root_of(db, "ses_same0001AAAA") == "ses_root000AAAAAA"
    assert rc.root_of(None, "ses_same0001AAAA") is None                     # no store: nothing to answer from
    hidden = tmp_path / "moved-away.db"
    db.rename(hidden)
    try:
        assert rc.root_of(db, "ses_same0001AAAA") is None                   # store absent: no stale value
        assert rc.identity(db, "ses_same0001AAAA").state == "unresolved"
        _store(db, [("ses_root000BBBBBB", None), ("ses_same0001AAAA", "ses_root000BBBBBB")])
        assert rc.root_of(db, "ses_same0001AAAA") == "ses_root000BBBBBB"    # another file at the path: read, not cached
        db.unlink()
    finally:
        hidden.rename(db)
    assert rc.root_of(db, "ses_same0001AAAA") == "ses_root000AAAAAA"


def test_y2_same_store_momentarily_unreadable_is_unresolved_then_read_again(tmp_path):
    """C-01: roots are no longer cached, so the same file that cannot be opened right now answers nothing (unresolved:
    the call is refused and retried), even for a session it resolved before; readable again, it is read afresh."""
    db = _store(tmp_path / "opencode.db", [("ses_root000AAAAAA", None), ("ses_same0001AAAA", "ses_root000AAAAAA")])
    assert rc.root_of(db, "ses_same0001AAAA") == "ses_root000AAAAAA"
    db.chmod(0)
    try:
        if os.access(db, os.R_OK):
            pytest.skip("running as a user that ignores file modes")
        assert rc.root_of(db, "ses_same0001AAAA") is None                   # unreadable: unresolved, no earlier answer
        assert rc.root_of(db, "ses_root000AAAAAA") is None                  # never resolved in this store: unresolved
    finally:
        db.chmod(0o644)
    assert rc.root_of(db, "ses_same0001AAAA") == "ses_root000AAAAAA"        # readable again: read afresh
