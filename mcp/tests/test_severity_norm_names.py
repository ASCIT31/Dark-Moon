"""CVSS 9.2 findings read « Unrated »; a project of contoso.ua named « X7Q2M9KD4P »."""
import json

import pytest

from api import json_storage as js
from api import severity_norm
from api.project_names import auto_project_name, repair_stored_names


@pytest.mark.parametrize("raw,cvss,expected", [
    ("critical", 9.2, "critical"),
    ("Critical", 9.2, "critical"),
    ("CRITICAL (CVSS 9.2)", 9.2, "critical"),
    ("Critical - unauthenticated RCE", None, "critical"),
    ("critique", None, "critical"),
    ("élevée", None, "high"),
    ("moderate", None, "medium"),
    ("", 9.2, "critical"),
    (None, "9.2", "critical"),
    ("unknown", 7.5, "high"),
    ("P1", 5.0, "medium"),
    ("unknown", 0, "unknown"),        # 0 is the tool's default: never rated reassuring
    ("weird", None, "weird"),          # nothing recognisable: left as is (reads « Unrated »)
    ("info", 9.8, "info"),             # a known level is never overridden by the score
])
def test_normalize(raw, cvss, expected):
    assert severity_norm.normalize(raw, cvss)[0] == expected


def test_apply_keeps_the_agents_word():
    f = {"severity": "Critical (CVSS 9.2)", "cvss_score": 9.2}
    severity_norm.apply(f)
    assert f["severity"] == "critical" and f["severity_reported"] == "Critical (CVSS 9.2)"
    g = {"severity": "high", "cvss_score": 9.2}
    severity_norm.apply(g)
    assert g == {"severity": "high", "cvss_score": 9.2}


def test_repair_stored_findings_and_counts(tmp_path, monkeypatch):
    vdir, cdir = tmp_path / "vulnerabilities", tmp_path / "campaigns"
    vdir.mkdir(); cdir.mkdir()
    monkeypatch.setattr(js, "VULNERABILITIES_DIR", vdir)
    monkeypatch.setattr(js, "CAMPAIGNS_DIR", cdir, raising=False)
    monkeypatch.setattr(js, "_shared_lock_dir", lambda: tmp_path)
    cid = "camp_20261218_5c0a0001"
    (vdir / f"{cid}.json").write_text(json.dumps([
        {"id": "v1", "title": "PHP2Shell", "severity": "Critical (CVSS 9.2)", "cvss_score": 9.2, "status": "confirmed"},
        {"id": "v2", "title": "PHP JIT", "severity": "", "cvss_score": 9.2, "status": "confirmed"},
        {"id": "v3", "title": "Cookie", "severity": "medium", "cvss_score": 5.4, "status": "confirmed"},
    ]))
    saved = {}
    monkeypatch.setattr(js, "load_campaign", lambda c: {"id": c, "stats": {"critical": 0}} if c == cid else None)
    monkeypatch.setattr(js, "save_campaign", lambda c: saved.update(c))
    assert severity_norm.repair_stored() == 2
    stored = json.loads((vdir / f"{cid}.json").read_text())
    assert [v["severity"] for v in stored] == ["critical", "critical", "medium"]
    assert saved["stats"]["critical"] == 2 and saved["stats"]["medium"] == 1
    assert severity_norm.repair_stored() == 0          # idempotent


def test_push_normalises_the_severity(tmp_path, monkeypatch):
    from api import live_push
    monkeypatch.setattr(js, "_shared_lock_dir", lambda: tmp_path)
    monkeypatch.setattr(js, "VULNERABILITIES_DIR", tmp_path)
    if hasattr(live_push, "_js"):                      # editions differ in how live_push reaches the store dir
        monkeypatch.setattr(live_push._js, "VULNERABILITIES_DIR", tmp_path)
    if hasattr(live_push, "VULNERABILITIES_DIR"):
        monkeypatch.setattr(live_push, "VULNERABILITIES_DIR", tmp_path)
    monkeypatch.setattr(live_push, "load_campaign", lambda c: {"id": c, "project_id": "p", "target_id": "t", "stats": {}})
    monkeypatch.setattr(live_push, "save_campaign", lambda c: None, raising=False)
    cid = "camp_20261218_5c0a0002"
    try:
        live_push.push_finding(cid, {"title": "PHP2Shell", "severity": "Critical (CVSS 9.2)", "cvss_score": 9.2,
                                     "status": "confirmed", "endpoint": "/"})
    except Exception:
        pass   # what follows the store (stats, events) may need a full data dir: the stored record is what matters
    stored = json.loads((tmp_path / f"{cid}.json").read_text())
    assert stored[0]["severity"] == "critical" and stored[0]["severity_reported"] == "Critical (CVSS 9.2)"


@pytest.mark.parametrize("proposed,host,expected", [
    ("X7Q2M9KD4P", "contoso.ua", "Assessment contoso.ua"),
    ("CONTOSO2026", "contoso.ua", "CONTOSO2026"),
    ("Контосо Україна", "contoso.ua", "Контосо Україна"),
    ("Acme BB 2026", "app.acme.com", "Acme BB 2026"),
    ("PCI-DSS", "x.com", "PCI-DSS"),
])
def test_project_name(proposed, host, expected):
    assert auto_project_name(proposed, host) == expected


def test_repair_stored_project_names(tmp_path, monkeypatch):
    pf = tmp_path / "projects.json"
    pf.write_text(json.dumps([
        {"id": "proj_a", "name": "X7Q2M9KD4P", "description": "Assessment on https://contoso.ua"},
        {"id": "proj_b", "name": "CONTOSO2026", "description": "Assessment on contoso.ua"},
        {"id": "proj_c", "name": "Контосо Україна", "description": "Assessment on contoso.ua"},
    ], ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(js, "PROJECTS_FILE", pf)
    monkeypatch.setattr(js, "_shared_lock_dir", lambda: tmp_path)
    assert repair_stored_names() == 1
    got = json.loads(pf.read_text(encoding="utf-8"))
    assert [p["name"] for p in got] == ["Assessment contoso.ua", "CONTOSO2026", "Контосо Україна"]
    assert got[0]["name_reported"] == "X7Q2M9KD4P"
    assert "Контосо" in pf.read_text(encoding="utf-8")          # Cyrillic stored as text, not escaped
    assert repair_stored_names() == 0
