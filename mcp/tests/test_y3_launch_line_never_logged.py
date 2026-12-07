"""Y3 (kept when the per-command scope guard was removed, owner decision 2026-12-06) — historical Privacy Gateway
contract (prod ``b1a285ba`` Pro / ``bb1b70c`` Community): the operator launch line that goes through the REAL pre-model
socket callback is tokenized, and none of its credentials, URL credentials or tokens is written to the logs or to
stdout / stderr. Synthetic values only; Docker simulated."""
import inspect
import logging
from unittest import mock

import pytest

FRAG = "cafe00ab"
LAUNCH_PW = "LaunchPw77Zq"
LAUNCH_KEY = "sk_live_Y3abcdef1234567890abcd"
CRED_PW = "Hunter2Secret!Y3"
GH_TOKEN = "ghp_Y3abcdefghijklmnopqrstuvwxyz012345"
MODEL_PW = "Pa55wordXY3"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ5MyJ9.c2lnbmF0dXJlWTM"
SECRETS = (LAUNCH_PW, LAUNCH_KEY, CRED_PW, GH_TOKEN, MODEL_PW, JWT)
LAUNCH = (f"TARGET: http://admin:{LAUNCH_PW}@172.47.0.40:3000/?api_key={LAUNCH_KEY} TARGETS=172.47.0.0/28 "
          f"CREDS=bob:{CRED_PW} TOKEN={GH_TOKEN}")


@pytest.fixture
def server(monkeypatch, tmp_path):
    pytest.importorskip("fastmcp")
    import docker
    monkeypatch.setattr(docker, "from_env", lambda *a, **k: mock.MagicMock())
    from src import server as srv
    monkeypatch.delenv("DARKMOON_CAMPAIGN_FRAG", raising=False)
    try:                                       # Pro: run data under tmp
        from api import json_storage as js
        monkeypatch.setattr(js, "DATA_DIR", tmp_path)
    except ImportError:
        pass
    monkeypatch.setattr(srv, "PRIVACY_ENABLED", True)
    srv._vaults.clear()
    if hasattr(srv, "_caller_run_frag"):
        monkeypatch.setattr(srv, "_caller_run_frag", lambda: FRAG)
    yield srv
    srv._vaults.clear()


def _launch(server, text=LAUNCH, session="ses_y3"):
    """The operator launch line through the REAL pre-model socket callback (both editions)."""
    kw = {"parent": ""}
    if "run_frag" in inspect.signature(server._privacy_socket_tokenize).parameters:
        kw["run_frag"] = FRAG
    return server._privacy_socket_tokenize(text, "s1", **kw)


def _everything_written(caplog, capsys):
    cap = capsys.readouterr()
    return "\n".join([r.getMessage() for r in caplog.records] + [cap.out, cap.err])


def _no_secret(text, where):
    for s in SECRETS:
        assert s not in text, f"{s!r} written in {where}:\n{text}"


def test_launch_line_credentials_and_tokens_are_never_logged(server, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    tok = _launch(server)
    for s in SECRETS[:4]:
        assert s not in tok                                     # the historical tokenization (unchanged)
    written = _everything_written(caplog, capsys)
    _no_secret(written, "logs / stderr of the launch line")
