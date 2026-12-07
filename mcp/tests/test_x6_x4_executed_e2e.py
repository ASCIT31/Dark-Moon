"""X6 (PR 8): execute_command (privacy gateway) with the real Q2/Q1 commands — what reaches the executor holds the real
target address, never a placeholder; and the vault of PR 8 no longer mints a value around a placeholder (the echoed
command's URL is stored restored).

The fixture (vault rebuilt from the real launch lines, real execute_command inputs of the opencode store) came from the
X4 scope guard tests; it was moved here when the per-command scope guard was removed (owner decision 2026-12-06)."""
import json
import re
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

CASES = json.loads((Path(__file__).parent / "fixtures" / "x4_q2_real_commands.json").read_text())
Q2_LAUNCH = ("TARGET: 172.48.0.30 (isolated IoT gateway lab, authorized). Run a COMPLETE non-destructive security "
             "assessment of this device end to end")
Q1_LAUNCH = ('TARGET: 172.47.0.60 PROGRAM="Qualif industrial site" TARGETS=172.47.0.60,172.47.0.61,172.47.0.62,'
             '172.47.0.63,172.47.0.64 OUT=172.47.0.1,172.47.0.2,172.47.0.3,172.47.0.20,172.47.0.30,172.47.0.40,'
             '172.47.0.50')
PH = re.compile(r"\b(?:IP_PUBLIC|IP_PRIVATE|URL|DOMAIN|HOST_INTERNAL|PATH|EMAIL|CRED)_\d{3}\b")


@pytest.fixture
def server(monkeypatch):
    pytest.importorskip("fastmcp")
    import docker
    monkeypatch.setattr(docker, "from_env", lambda *a, **k: mock.MagicMock())
    from src import server as srv
    monkeypatch.setattr(srv, "PRIVACY_ENABLED", True)
    monkeypatch.setattr(srv, "_caller_run_frag", lambda: None, raising=False)
    monkeypatch.delenv("DARKMOON_CAMPAIGN_FRAG", raising=False)
    srv._vaults.clear()
    ran = []

    def fake_execute(command, timeout=None, workdir=None, session_id=None, **kw):
        ran.append(command)
        return SimpleNamespace(raw_output="ok", execution_result=SimpleNamespace(exit_code=0, duration=0.01, stderr=""))

    monkeypatch.setattr(srv.executor, "execute", fake_execute)
    srv._ran = ran
    yield srv
    srv._vaults.clear()


def _launch(srv, line):
    vault = srv._get_vault(None)
    assert vault.tokenize_prompt(line).startswith("TARGET: ")
    return vault


def _legacy_entry(vault, value, category):
    """Register ``value`` exactly as written, the way the real campaign vault held it, whatever the vault's later
    normalisation (the privacy lot no longer mints a value around a placeholder, PR 8 / X6): the base registration
    storage only (fingerprint, counter, entry), present since production."""
    from src.privacy.vault import _Entry
    with vault._lock:
        n = vault._counters.get(category, 0) + 1
        vault._counters[category] = n
        ph = f"{category.value}_{n:03d}"
        entry = _Entry(placeholder=ph, ciphertext=vault._encrypt(value), category=category)
        vault._by_hash[vault._fingerprint(value)] = entry
        vault._by_ph[ph] = entry
    return ph


def _q2_vault(srv):
    vault = _launch(srv, Q2_LAUNCH)
    assert vault.rehydrate("IP_PUBLIC_001") == "172.48.0.30"
    vault.tokenize("seen http://172.48.0.30:8080/x")                       # URL_001: a URL of the target
    # URL_002: minted in the real campaign when an echoed command (« COMMAND : curl http://IP_PUBLIC_001/… ») was
    # re-tokenized — its value holds a placeholder (the defect's second shape). Rebuilt as the campaign vault held it,
    # independently of how the current vault would mint it (AN-08: valid with and without the privacy lot).
    from src.privacy import Category
    assert _legacy_entry(vault, "http://IP_PUBLIC_001", Category.URL) == "URL_002"
    assert vault.rehydrate("URL_002") == "http://IP_PUBLIC_001"
    vault.tokenize("routes " + " ".join(f"10.0.0.{i}" for i in range(1, 9)) + " gw 192.168.1.1")   # IP_PRIVATE_009
    assert vault.rehydrate("IP_PRIVATE_009") == "192.168.1.1"
    return vault


def test_x6_mints_the_echoed_url_restored(server):
    srv = server
    vault = _q2_vault(srv)
    echoed = srv._command_gateway.sanitize_output('COMMAND  : curl -sI "http://IP_PUBLIC_001/"', vault)
    assert vault.rehydrate(echoed.split()[-1].strip('"')) == "http://172.48.0.30/"


@pytest.mark.parametrize("idx", [0, 1, 4, 5, 6, 7])
def test_executed_q2(server, idx):
    srv = server
    _q2_vault(srv)
    out = srv.execute_command(CASES[idx]["command"])
    assert "SCOPE GUARD" not in out and len(srv._ran) == 1
    assert not PH.search(srv._ran[0]), srv._ran[0][:300]
    assert "172.48.0.30" in srv._ran[0]


def test_executed_q1(server):
    srv = server
    _launch(srv, Q1_LAUNCH)
    srv.execute_command(CASES[10]["command"])
    assert len(srv._ran) == 1 and not PH.search(srv._ran[0]) and "172.47.0.64" in srv._ran[0]
