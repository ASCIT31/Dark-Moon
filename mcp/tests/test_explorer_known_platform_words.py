"""Terminal Explorer: a word of Darkmoon's own vocabulary is never a « known secret ».

The Explorer masks what it shows with the vendored redaction engine, whose known-secret index is learned from the store
files and the run logs. A tool output holding « password: critical » taught it « critical »; every critical finding then showed its
severity as «redacted:known-secret» (read « Unrated »), while high / medium / low were fine (too short to be indexed).
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "mcp"))


@pytest.fixture
def er():
    spec = importlib.util.spec_from_file_location(
        "dm_vendor_evidence_redaction_platform_words",
        ROOT / "conf" / "plugins" / "darkmoon-explorer" / "_vendor" / "evidence_redaction.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.reset_known_cache()
    yield mod
    mod.reset_known_cache()


CID = "camp_20261222_5e7a0002"
SECRET = "Sv" + "Pw-7781-qZ"


def test_a_stored_password_slot_never_masks_a_severity(er):
    from api import json_storage as js
    js.VULNERABILITIES_DIR.mkdir(parents=True, exist_ok=True)
    path = js.VULNERABILITIES_DIR / f"{CID}.json"
    vulns = [
        {"id": "v1", "severity": "critical", "status": "confirmed", "cvss_score": 9.2, "title": "PHP2Shell RCE",
         "description": f"debug page printed DB_PASSWORD={SECRET}"},
        {"id": "v2", "severity": "medium", "status": "confirmed", "cvss_score": 5.4, "title": "Session cookie"},
    ]
    path.write_text(json.dumps(vulns), encoding="utf-8")
    logs = js.DATA_DIR / "campaign_logs"
    logs.mkdir(parents=True, exist_ok=True)
    log = logs / "run_20261222_100000_5e7a0002.jsonl"
    log.write_text(json.dumps({"type": "tool_use", "part": {"tool": "darkmoon_execute_command", "state": {
        "input": {"command": "curl -s http://www.example.test/debug"}, "output": "X-Powered-By: PHP/8.1.34\npassword: critical\n"}}}) + "\n",
        encoding="utf-8")
    try:
        known = er.store_known()
        assert SECRET in known and "critical" not in known
        shown = [er.redact_finding(v, list_view=True) for v in vulns]
        assert [v["severity"] for v in shown] == ["critical", "medium"]
        assert SECRET not in json.dumps(shown, ensure_ascii=False)
    finally:
        path.unlink(missing_ok=True)
        log.unlink(missing_ok=True)


@pytest.mark.parametrize("word", ["critical", "Critical", "confirmed", "exploited", "unconfirmed"])
def test_platform_words_are_never_knownable(er, word):
    assert not er._knownable(word, password=True)
