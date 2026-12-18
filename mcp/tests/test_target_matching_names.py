"""on-demand campaigns filed under the wrong project, .

1. « www.fabrikam.com » landed in the target of an unrelated site: both inits sent the IP « unresolved », and a
   textual IP matched. 2. « www.northwind-components.test » opened a new « Darkmoon Assessment » project instead of
   joining the existing « http://northwind-components.test/ » one. 
"""
import json
import shutil

import pytest

from api import json_storage as js
from api.json_storage import find_target_by_host_or_ip, host_key, ip_key
from api.live_push import init_live_campaign


@pytest.fixture
def store():
    root = js.DATA_DIR
    if root.exists():
        shutil.rmtree(root)
    for d in (js.CAMPAIGNS_DIR, js.INFRASTRUCTURE_DIR, js.VULNERABILITIES_DIR, js.REPORTS_DIR):
        d.mkdir(parents=True, exist_ok=True)
    js._write_json(js.PROJECTS_FILE, [])
    js._write_json(js.TARGETS_FILE, [])
    return root


# ── matching ──

def test_site_identity():
    assert host_key("http://northwind-components.test/") == host_key("www.northwind-components.test")
    assert host_key("https://WWW.Contoso.in:443/fr?x=1") == "contoso.in"
    assert host_key("app.example.org:8443") == "app.example.org:8443"
    assert ip_key("unresolved") == "" and ip_key("N/A") == "" and ip_key("www.fabrikam.com") == ""
    assert ip_key("10.0.0.1") == "10.0.0.1"


def test_textual_ip_never_joins_two_sites(store):
    a = init_live_campaign("s1", "contoso.co.uk", "unresolved", project_name="contoso.co.uk")
    b = init_live_campaign("s2", "www.fabrikam.com", "unresolved", project_name="Fabrikam")
    assert a["target_id"] != b["target_id"] and a["project_id"] != b["project_id"]
    assert js.load_target(a["target_id"])["host"] == "contoso.co.uk"
    assert js.load_project(b["project_id"])["name"] == "Fabrikam"


def test_shared_ip_never_joins_two_named_sites(store):
    a = init_live_campaign("s1", "one.example", "203.0.113.5", project_name="One")
    b = init_live_campaign("s2", "two.example", "203.0.113.5", project_name="Two")
    assert a["target_id"] != b["target_id"]
    # an address-only target is still the same machine
    c = init_live_campaign("s3", "203.0.113.9", "203.0.113.9", project_name="Lab")
    d = init_live_campaign("s4", "203.0.113.9", "203.0.113.9", project_name="Lab again")
    assert c["target_id"] == d["target_id"]


def test_same_site_other_spelling_joins_its_project(store):
    first = init_live_campaign("s1", "http://northwind-components.test/", "unresolved-at-initialization",
                               project_name="Northwind")
    again = init_live_campaign("s2", "www.northwind-components.test", "unresolved",
                               project_name="Darkmoon Assessment")
    assert again["project_id"] == first["project_id"] and again["target_id"] == first["target_id"]
    assert js.load_project(first["project_id"])["name"] == "Northwind"
    assert len(js.load_projects()) == 1


def test_parent_domain_target_keeps_its_host_and_real_ip(store):
    a = init_live_campaign("s1", "example.org", "198.51.100.4", project_name="Example")
    b = init_live_campaign("s2", "wp.example.org", "unresolved", project_name="Example WP")
    assert b["target_id"] == a["target_id"]
    t = js.load_target(a["target_id"])
    assert t["host"] == "example.org" and t["ip"] == "198.51.100.4"


def test_default_name_becomes_the_site(store):
    r = init_live_campaign("s1", "www.northwind-components.test", "unresolved", project_name="Darkmoon Assessment")
    assert js.load_project(r["project_id"])["name"] == "northwind-components"


def test_legacy_textual_ip_targets_no_longer_match(store):
    js._write_json(js.TARGETS_FILE, [{"id": "tgt_old", "host": "contoso.co.uk", "ip": "unresolved"}])
    assert find_target_by_host_or_ip("www.fabrikam.com", "unresolved") is None
    assert find_target_by_host_or_ip("www.contoso.co.uk", "")["id"] == "tgt_old"


# ── delete ──

def _login(client, users_file, name, role="admin"):
    users_file(name, f"{name}-password-1", role=role)
    r = client.post("/api/v1/auth/login", json={"username": name, "password": f"{name}-password-1"})
    assert r.status_code == 200, r.text
    client.cookies.clear()
    return {"Authorization": f"Bearer {r.json()['token']}"}


def _seed(store):
    js._write_json(js.PROJECTS_FILE, [{"id": "proj_a", "name": "A", "target_id": "tgt_a"},
                                      {"id": "proj_b", "name": "B", "target_id": "tgt_b"}])
    js._write_json(js.TARGETS_FILE, [{"id": "tgt_a", "host": "a.example", "project_id": "proj_a"},
                                     {"id": "tgt_b", "host": "b.example", "project_id": "proj_b"}])
    for cid, pid, tid, status in (("camp_1", "proj_a", "tgt_a", "completed"), ("camp_2", "proj_a", "tgt_a", "aborted"),
                                  ("camp_3", "proj_b", "tgt_b", "completed")):
        js.save_campaign({"id": cid, "project_id": pid, "target_id": tid, "status": status,
                          "report_path": f"reports/{cid}.md"})
        js.save_vulnerabilities(cid, [{"id": f"v_{cid}", "campaign_id": cid, "project_id": pid}])
        js.save_infrastructure(cid, [{"id": f"n_{cid}"}])
        (js.REPORTS_DIR / f"{cid}.md").write_text("report", encoding="utf-8")
    (store / "policies").mkdir(exist_ok=True)
    (store / "policies" / "proj_a.json").write_text("{}", encoding="utf-8")
