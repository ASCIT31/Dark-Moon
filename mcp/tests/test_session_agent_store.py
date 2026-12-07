"""F7 — api/session_agent.py on a store WITH OpenCode's ``message`` table (H-03 of the counter-audit: every fixture so far
had only the ``session`` table, so rule 1 — the agent of the session's latest message — and ``caller_agent()`` were
never executed). Runs where the evidence lot (session_agent) is merged; skipped on a branch without it."""
import json
import sqlite3
import time

import pytest

sa = pytest.importorskip("api.session_agent", reason="session_agent (evidence lot) is not in this tree")
from api import run_context as rc  # noqa: E402

ROOT, CHILD = "ses_root0001AAAAAAAA", "ses_child0002BBBBBBB"


def _store(path, messages=(), titles=None, with_message=True):
    c = sqlite3.connect(str(path))
    c.execute("CREATE TABLE session (id TEXT PRIMARY KEY, parent_id TEXT, title TEXT, time_updated INTEGER)")
    for sid, (parent, title) in (titles or {}).items():
        c.execute("INSERT INTO session VALUES (?,?,?,0)", (sid, parent, title))
    if with_message:
        c.execute("CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT)")
        for i, (sid, t, data) in enumerate(messages):
            c.execute("INSERT INTO message VALUES (?,?,?,?)", (f"msg_{i:04d}", sid, t, data))
    c.commit()
    c.close()
    return path


def test_latest_message_agent_wins_over_older_ones_and_over_the_title(tmp_path):
    db = _store(tmp_path / "opencode.db",
                messages=[(CHILD, 1, json.dumps({"role": "user", "agent": "pentest"})),
                          (CHILD, 3, json.dumps({"role": "assistant", "agent": "graphql"})),
                          (CHILD, 2, json.dumps({"role": "assistant", "agent": "php"})),
                          (ROOT, 9, json.dumps({"role": "assistant", "agent": "pentest"}))],
                titles={ROOT: (None, "campaign"), CHILD: (ROOT, "task (@wordpress subagent)")})
    assert sa.agent_of(db, CHILD) == "graphql"                      # time_created DESC, not insertion order
    assert sa.agent_of(db, ROOT) == "pentest"


def test_unusable_latest_messages_fall_back_to_an_older_valid_one(tmp_path):
    db = _store(tmp_path / "opencode.db",
                messages=[(CHILD, 1, json.dumps({"agent": "php"})),
                          (CHILD, 2, "{not json"),
                          (CHILD, 3, json.dumps({"agent": "Bad Name; rm"})),
                          (CHILD, 4, json.dumps(["agent", "x"])),
                          (CHILD, 5, json.dumps({"role": "assistant"}))],
                titles={CHILD: (ROOT, "task (@wordpress subagent)")})
    assert sa.agent_of(db, CHILD) == "php"


def test_title_is_only_the_fallback(tmp_path):
    only_bad = _store(tmp_path / "a.db", messages=[(CHILD, 1, "{bad")],
                      titles={CHILD: (ROOT, "task (@WordPress subagent)")})
    assert sa.agent_of(only_bad, CHILD) == "wordpress"              # no valid message agent: the sub-agent title
    no_table = _store(tmp_path / "b.db", titles={CHILD: (ROOT, "task (@nodejs subagent)")}, with_message=False)
    assert sa.agent_of(no_table, CHILD) == "nodejs"
    plain = _store(tmp_path / "c.db", titles={ROOT: (None, "campaign")})
    assert sa.agent_of(plain, ROOT) is None


def test_never_guessed(tmp_path):
    db = _store(tmp_path / "opencode.db", messages=[(CHILD, 1, json.dumps({"agent": "php"}))],
                titles={CHILD: (ROOT, "x")})
    assert sa.agent_of(db, "ses_unknown0003CCCC") is None           # another session's messages are never used
    assert sa.agent_of(db, "not-a-session") is None and sa.agent_of(db, None) is None
    assert sa.agent_of(tmp_path / "absent.db", CHILD) is None and sa.agent_of(None, CHILD) is None
    many = _store(tmp_path / "many.db",
                  messages=[(CHILD, 1, json.dumps({"agent": "php"}))]
                  + [(CHILD, 10 + i, json.dumps({"role": "assistant"})) for i in range(60)])
    assert sa.agent_of(many, CHILD) is None                         # bounded: only the latest 50 messages are read
    within = _store(tmp_path / "within.db",
                    messages=[(CHILD, 1, json.dumps({"agent": "php"}))]
                    + [(CHILD, 10 + i, json.dumps({"role": "assistant"})) for i in range(40)])
    assert sa.agent_of(within, CHILD) == "php"                      # ...but all of those 50
    odd = _store(tmp_path / "odd.db", messages=[("ses-not-an-id", 1, json.dumps({"agent": "php"}))])
    assert sa.agent_of(odd, "ses-not-an-id") is None                # a malformed id is never looked up


def test_caller_agent_is_the_agent_of_the_session_of_the_current_call(tmp_path, monkeypatch):
    from api import live_push
    db = _store(tmp_path / "opencode.db",
                messages=[(CHILD, int(time.time()), json.dumps({"agent": "graphql"})),
                          (ROOT, 1, json.dumps({"agent": "pentest"}))],
                titles={ROOT: (None, "campaign"), CHILD: (ROOT, "task (@graphql subagent)")})
    assert sa.caller_agent() is None                                # no identified call
    with rc.frozen_db(lambda: db), rc.calling_session(CHILD):
        assert sa.caller_agent() == "graphql"
    with rc.frozen_db(lambda: db), rc.calling_session(ROOT):
        assert sa.caller_agent() == "pentest"
    monkeypatch.setattr(live_push, "_opencode_db", lambda: db)
    with rc.frozen_db(lambda: tmp_path / "absent.db"), rc.calling_session(CHILD):
        assert sa.caller_agent() is None                            # the operation's store, never another one


def test_caller_agent_without_a_frozen_store_uses_the_resolved_one(tmp_path, monkeypatch):
    from api import live_push
    db = _store(tmp_path / "opencode.db", messages=[(CHILD, 1, json.dumps({"agent": "php"}))],
                titles={CHILD: (ROOT, "x")})
    monkeypatch.setattr(live_push, "_opencode_db", lambda: db)
    with rc.calling_session(CHILD):
        assert rc.frozen() is None and sa.caller_agent() == "php"
