"""D-PROD-1 (recette rc6 v1 D1, v3 DEF-1) — the privacy vault lives in memory and restarts its placeholder numbering at
_001 with every MCP process (container restart, update, rollback) while the local store keeps what was written before.

Before: dashboard_init_campaign stored the target under its PLACEHOLDER (targets.json host « URL_001 », « Assessment on
URL_001 ») and matched later campaigns on that string; dashboard_finalize_campaign restored the report with the vault of
the moment. After a restart another client received the same placeholder: its campaign was filed under the first
client's project/target, a campaign opened before the restart and finalised after it got a report « Target: » naming
another client, and the Explorer showed placeholders.

Contract: the stored target identity is the real value the server knew when it was written (never a secret), a
placeholder that may belong to another vault generation never names a stored target, and a campaign's stored
placeholders are restored only by the vault generation (lineage) that minted them; otherwise they stay as they are
(undetermined), never replaced by another context's value. Calls are made through the real MCP (in-memory FastMCP
client, middleware included), the way the OpenCode plugins make them; a restart is a new server module."""
import json
import re
import time

import pytest

from api import json_storage as js
from api import live_push as lp
from test_campaign_identity_scenarios import REPORT_MIN, Store, _restart, call, cid_of, env, refused  # noqa: F401

PH = re.compile(r"\b(?:URL|DOMAIN|IP_PRIVATE|IP_PUBLIC|HOST_INTERNAL|USER|CRED|EMAIL|PATH)_\d{3,}\b")


def _privacy_on(e):
    """The server as it runs in the container: privacy on, pre-model socket up."""
    e.mp.setattr(e.srv, "PRIVACY_ENABLED", True)
    e.mp.setattr(e.srv, "_privacy_socket_up", [True])
    e.mp.setattr(e.srv, "_privacy_plugin_last_seen_ms", [None])
    e.mp.delenv("DARKMOON_PROMPT_TOKENIZE", raising=False)
    e.mp.delenv("DARKMOON_PRIVACY_POLICY", raising=False)
    e.mp.delenv("DARKMOON_PRIVACY_TTL", raising=False)


@pytest.fixture
def com(env):
    _privacy_on(env)
    return env


def restart(e):
    """Container / MCP restart: the vault is gone, the store and the OpenCode sessions stay."""
    time.sleep(0.05)
    _restart(e)
    _privacy_on(e)
    time.sleep(0.05)


def launch(e, root, text):
    """What darkmoon-privacy.ts does with the operator's launch line of a root session; returns what the model gets."""
    # The plugin posts to the pre-model socket AFTER the root session exists, so _privacy_plugin_last_seen_ms is >=
    # the synthetic session's time_created on any runner (same ordering the `gate` fixture of
    # test_privacy_plugin_effective relies on); without it the init gate flakes when a late session's +_n ms is
    # still ahead of the real clock on a fast runner.
    time.sleep(0.02)
    return e.srv._privacy_socket_tokenize(text, None, parent="")


def ph_of(tokenized, key="TARGET"):
    m = re.search(key + r"[=:]\s*(\S+)", tokenized)
    assert m and PH.fullmatch(m.group(1)), tokenized
    return m.group(1)


def init(e, root, ph, name):
    return call(e, root, "dashboard_init_campaign", session_id=e.srv.SESSION_ID, target_host=ph, target_ip=ph,
                project_name=name)


def push(e, root, cid, title, ph=""):
    return call(e, root, "dashboard_push_finding", campaign_id=cid, title=title, severity="high", cvss_score=8.0,
                category="sql_injection", status="confirmed", description=f"synthetic finding {title} on {ph}".strip(),
                endpoint=f"{ph}/{title}" if ph else f"/{title}", discovered_by_agent="pentest")


def finalize(e, root, cid, summary="synthetic run"):
    res = call(e, root, "dashboard_finalize_campaign", campaign_id=cid, duration_seconds=60,
               executive_summary=summary, report_markdown=REPORT_MIN)
    assert res.get("status") == "completed", res
    return res


def report(cid):
    camp = js.load_campaign(cid)
    name = camp["report_path"].rsplit("/", 1)[-1]
    return name, (js.REPORTS_DIR / name).read_text(encoding="utf-8")


def target_line(text):
    m = re.search(r"\*\*Target:\*\*\s*(\S+)", text)
    return m.group(1) if m else None


def where(cid):
    camp = js.load_campaign(cid)
    return camp["project_id"], camp["target_id"]


def host_of(cid):
    return js.load_target(js.load_campaign(cid)["target_id"])["host"]


# ------------------------------------------------------------------------- the recette journey P3-restart, at the MCP

def test_dprod1_p3_restart_journey_no_client_mixing(com):
    """Recette v1 P3-restart (scenario.sh): V1A, V2A, restart, V3A, V5A, restart, V6A, resume V5B."""
    oc = Store(com.dir / "opencode.db")
    r1 = oc.session("ses_d1p30001rootV1AAAAAAAAA")
    t1 = launch(com, r1, "TARGET=https://intranet.secret-corp.example CREDS=admin:SyntheticPw0rd9 TAG=V1A")
    c1 = cid_of(init(com, r1, ph_of(t1), "r3 V1A"))
    push(com, r1, c1, "F-V1A-1", ph_of(t1))
    finalize(com, r1, c1)
    r2 = oc.session("ses_d1p30002rootV2AAAAAAAAA")
    t2 = launch(com, r2, "TARGET: 10.66.77.88 TAG=V2A")
    c2 = cid_of(init(com, r2, ph_of(t2), "r3 V2A"))
    finalize(com, r2, c2)

    restart(com)                                                         # docker compose restart opencode
    r3 = oc.session("ses_d1p30003rootV3AAAAAAAAA")
    t3 = launch(com, r3, "TARGET=https://other-client.example CREDS=bob:OtherClientPw77 TAG=V3A")
    assert ph_of(t3) == ph_of(t1)                                        # the numbering restarted: same placeholder
    c3 = cid_of(init(com, r3, ph_of(t3), "r3 V3A"))
    push(com, r3, c3, "F-V3A-1", ph_of(t3))
    finalize(com, r3, c3)
    r5 = oc.session("ses_d1p30005rootV5AAAAAAAAA")
    t5 = launch(com, r5, "TARGET=https://fifth-client.example TAG=V5A")
    c5 = cid_of(init(com, r5, ph_of(t5), "r3 V5A"))
    push(com, r5, c5, "F-V5A-1", ph_of(t5))

    restart(com)
    r6 = oc.session("ses_d1p30006rootV6AAAAAAAAA")
    t6 = launch(com, r6, "TARGET=https://wrong-a.example REF=https://wrong-b.example TAG=V6A")
    assert ph_of(t6, "REF") == ph_of(t5)                                 # wrong-b now holds fifth-client's placeholder
    c6 = cid_of(init(com, r6, ph_of(t6), "r3 V6A"))
    push(com, r6, c6, "F-V6A-1", ph_of(t6))
    finalize(com, r6, c6)
    assert not refused(push(com, r5, c5, "F-V5B-2", ph_of(t5)))         # ./darkmoon.sh -s <V5A>: the model still
    finalize(com, r5, c5, f"V5B resumed on {ph_of(t5)}")                 # holds the placeholder of the old generation

    # (a) one client = one project/target: nobody filed under another client's project
    projects = {c: where(c)[0] for c in (c1, c2, c3, c5, c6)}
    assert len(set(projects.values())) == 5, projects
    assert len({where(c)[1] for c in (c1, c2, c3, c5, c6)}) == 5
    # (c) the store (and the Explorer that reads it) holds the real target, never a placeholder, never a secret
    assert host_of(c1) == "https://intranet.secret-corp.example" and host_of(c3) == "https://other-client.example"
    assert host_of(c5) == "https://fifth-client.example" and host_of(c6) == "https://wrong-a.example"
    assert host_of(c2) == "10.66.77.88"
    stored = js.TARGETS_FILE.read_text() + js.PROJECTS_FILE.read_text()
    assert not PH.search(stored), stored
    for secret in ("SyntheticPw0rd9", "OtherClientPw77"):
        assert secret not in stored
    # (b) the campaign opened before the restart and finalised after it: its own client, nothing of another context
    name5, text5 = report(c5)
    assert target_line(text5) == "https://fifth-client.example", text5[:600]
    assert "fifth-client" in name5 and "wrong" not in name5
    for other in ("wrong-b", "wrong-a", "other-client", "intranet.secret-corp"):
        assert other not in text5, other
    assert "F-V5A-1" in text5 and "F-V5B-2" in text5
    # the same-generation reports keep their restored values
    assert target_line(report(c3)[1]) == "https://other-client.example"
    assert target_line(report(c6)[1]) == "https://wrong-a.example" and "wrong-a.example/F-V6A-1" in report(c6)[1]
    assert "intranet.secret-corp.example/F-V1A-1" in report(c1)[1]


def test_dprod1_v3_control_new_host_after_restart_gets_its_own_project(com):
    """Recette v3 ctl / ctl6: campaign A, container restart, campaign B on another host (both DOMAIN_001)."""
    oc = Store(com.dir / "opencode.db")
    ra = oc.session("ses_d1ctl001rootKAAAAAAAAAA")
    ta = launch(com, ra, "TARGET: alpha.lab.example\nA6PLAN=init,push,fin TAG=KA")
    ca = cid_of(init(com, ra, ph_of(ta), "a6 KA"))
    finalize(com, ra, ca)
    restart(com)
    rb = oc.session("ses_d1ctl002rootKBBBBBBBBBB")
    tb = launch(com, rb, "TARGET: beta.lab.example\nA6PLAN=init,push,fin TAG=KB")
    assert ph_of(tb) == ph_of(ta) == "DOMAIN_001"
    cb = cid_of(init(com, rb, ph_of(tb), "a6 KB"))
    finalize(com, rb, cb)
    assert where(ca)[0] != where(cb)[0] and where(ca)[1] != where(cb)[1]
    assert js.load_project(where(cb)[0])["name"] == "a6 KB"
    assert host_of(ca) == "alpha.lab.example" and host_of(cb) == "beta.lab.example"
    assert target_line(report(cb)[1]) == "beta.lab.example" and "a6 KA" not in report(cb)[1]


def test_dprod1_same_client_after_restart_keeps_its_project(com):
    """Legitimate: the same real target after a restart is the same project/target (identity = the real value)."""
    oc = Store(com.dir / "opencode.db")
    r1 = oc.session("ses_d1same01rootAAAAAAAAAAA")
    c1 = cid_of(init(com, r1, ph_of(launch(com, r1, "TARGET: https://same-client.example")), "same 1"))
    finalize(com, r1, c1)
    restart(com)
    r2 = oc.session("ses_d1same02rootBBBBBBBBBBB")
    launch(com, r2, "TARGET: https://unrelated.example")                    # takes URL_001 in the new generation
    c2 = cid_of(init(com, r2, ph_of(launch(com, r2, "TARGET: https://same-client.example")), "same 2"))
    assert where(c2) == where(c1) and host_of(c2) == "https://same-client.example"


def test_dprod1_resumed_run_reinit_after_restart_stays_in_its_campaign(com):
    """-s after a restart, the model re-calls init with the placeholder it holds (now another client's in the new
    generation): the run keeps its campaign, project and stored target; nothing new is created, nothing is replaced."""
    oc = Store(com.dir / "opencode.db")
    r1 = oc.session("ses_d1rein01rootAAAAAAAAAAA")
    ph = ph_of(launch(com, r1, "TARGET: https://resumed-client.example"))
    c1 = cid_of(init(com, r1, ph, "resumed"))
    push(com, r1, c1, "F-before", ph)
    before = (json.loads(js.TARGETS_FILE.read_text()), json.loads(js.PROJECTS_FILE.read_text()))
    restart(com)
    r2 = oc.session("ses_d1rein02rootBBBBBBBBBBB")
    assert ph_of(launch(com, r2, "TARGET: https://third-party.example")) == ph   # same name, another client
    res = init(com, r1, ph, "resumed")
    assert res.get("campaign_id") == c1, res
    after = (json.loads(js.TARGETS_FILE.read_text()), json.loads(js.PROJECTS_FILE.read_text()))
    assert [t["host"] for t in after[0]] == [t["host"] for t in before[0]] == ["https://resumed-client.example"]
    assert len(after[1]) == len(before[1]) == 1 and where(c1) == (before[1][0]["id"], before[0][0]["id"])
    push(com, r1, c1, "F-after", ph)
    finalize(com, r1, c1)
    name, text = report(c1)
    assert target_line(text) == "https://resumed-client.example" and "third-party" not in text + name


def test_dprod1_resumed_run_new_campaign_after_restart_is_undetermined_never_another_client(com):
    """A run older than the server opens a NEW campaign with a placeholder of its old generation: its target cannot be
    established, so it is kept as written (undetermined), never matched to a stored target, never resolved."""
    oc = Store(com.dir / "opencode.db")
    r1 = oc.session("ses_d1newc01rootAAAAAAAAAAA")
    ph = ph_of(launch(com, r1, "TARGET: https://first-mission.example"))
    c1 = cid_of(init(com, r1, ph, "first"))
    finalize(com, r1, c1)
    restart(com)
    r2 = oc.session("ses_d1newc02rootBBBBBBBBBBB")
    assert ph_of(launch(com, r2, "TARGET: https://other-tenant.example")) == ph
    c2 = cid_of(init(com, r2, ph, "other"))
    c3 = cid_of(init(com, r1, ph, "second"))                             # same old session, new mission
    assert c3 not in (c1, c2)
    assert len({where(c)[0] for c in (c1, c2, c3)}) == 3
    assert host_of(c3) == ph and host_of(c2) == "https://other-tenant.example"
    push(com, r1, c3, "F-stale", ph)
    finalize(com, r1, c3, f"second mission on {ph}")
    name, text = report(c3)
    assert target_line(text) == ph and "other-tenant" not in text + name and "first-mission" not in text + name
    c4 = cid_of(init(com, r1, "literal-host.example", "third"))          # even with a target written in clear, the
    push(com, r1, c4, "F-stale-2", ph)                                   # old run's placeholders are not restored
    finalize(com, r1, c4)
    name, text = report(c4)
    assert target_line(text) == "literal-host.example" and "other-tenant" not in text and f"{ph}/F-stale-2" in text


def test_dprod1_historical_placeholder_data_is_never_restored_nor_matched(com):
    """Data written by the production code (target stored as « URL_001 », campaign without vault generation): a new
    client receiving URL_001 is never filed there; the old campaign, resumed and finalised, keeps URL_001 (undetermined)
    instead of the new client's value; nothing of it is guessed."""
    oc = Store(com.dir / "opencode.db")
    old_root = oc.session("ses_d1hist01rootOLDDDDDDDDD", age_s=7200)
    from api import run_context
    key = run_context.historical_key(old_root)
    js.save_project({"id": "proj_hist01", "name": "legacy client", "description": "Assessment on URL_001",
                     "created_at": "2026-12-01T10:00:00Z", "target_id": "tgt_hist01", "tags": []})
    js.save_target({"id": "tgt_hist01", "project_id": "proj_hist01", "host": "URL_001", "ip": "URL_001", "ports": [],
                    "technologies": [], "os": "", "status": "scanned", "risk_level": "none",
                    "first_seen": "2026-12-01T10:00:00Z", "last_seen": "2026-12-01T10:00:00Z"})
    hist = f"camp_20261201_{key}"
    js.save_campaign({"id": hist, "project_id": "proj_hist01", "target_id": "tgt_hist01", "session_id": key,
                      "is_subagent": False, "date": "2026-12-01T10:00:00Z", "duration_seconds": 0, "status": "running",
                      "methodology": "m", "agents_dispatched": [], "cascade_depth": 0, "overall_risk": "none",
                      "stats": {"total_findings": 0}, "report_path": "", "executive_summary": ""})
    lp._write_json(js.vulnerabilities_path(hist), [])
    restart(com)                                                         # the update: a new image, a new process
    rn = oc.session("ses_d1hist02rootNEWWWWWWWWW")
    assert ph_of(launch(com, rn, "TARGET: https://new-client.example")) == "URL_001"
    cn = cid_of(init(com, rn, "URL_001", "new client"))
    assert where(cn)[0] != "proj_hist01" and host_of(cn) == "https://new-client.example"
    res = init(com, old_root, "URL_001", "legacy client")                # -s of the old session, adopted (AN-18)
    assert res.get("campaign_id") == hist, res
    assert where(hist) == ("proj_hist01", "tgt_hist01") and js.load_target("tgt_hist01")["host"] == "URL_001"
    assert len(json.loads(js.PROJECTS_FILE.read_text())) == 2              # nothing orphaned
    push(com, old_root, hist, "F-legacy", "URL_001")
    finalize(com, old_root, hist, "legacy on URL_001")
    name, text = report(hist)
    assert target_line(text) == "URL_001" and "new-client" not in text + name


def test_dprod1_vault_ttl_rollover_never_reissues_a_placeholder(com):
    """The vault TTL (DARKMOON_PRIVACY_TTL) also starts a new generation inside one process: the numbering continues
    (the old mapping is not kept), so a placeholder the model still holds is never minted again for another value."""
    oc = Store(com.dir / "opencode.db")
    ra = oc.session("ses_d1ttl001rootAAAAAAAAAAA")
    pa = ph_of(launch(com, ra, "TARGET: https://long-campaign.example"))
    ca = cid_of(init(com, ra, pa, "long"))
    push(com, ra, ca, "F-early", pa)
    vault = com.srv._vaults[com.srv.SESSION_ID]
    vault.created_at -= vault.ttl_seconds + 1                            # six hours later
    rb = oc.session("ses_d1ttl002rootBBBBBBBBBBB")
    pb = ph_of(launch(com, rb, "TARGET: https://later-client.example"))
    assert pb != pa
    cb = cid_of(init(com, rb, pb, "later"))
    assert where(cb) != where(ca)
    res = init(com, ra, pa, "long")                                      # the long run re-inits with its placeholder
    assert res.get("campaign_id") == ca and host_of(ca) == "https://long-campaign.example"
    push(com, ra, ca, "F-late", pa)
    finalize(com, ra, ca)
    name, text = report(ca)
    assert target_line(text) == "https://long-campaign.example" and "later-client" not in text + name


def test_dprod1_target_identity_never_stores_credentials(com):
    """The stored identity of an authenticated URL target keeps scheme, host and path, never its userinfo."""
    oc = Store(com.dir / "opencode.db")
    r = oc.session("ses_d1cred01rootAAAAAAAAAAA")
    ph = ph_of(launch(com, r, "TARGET: http://svc-user:Synth3ticPw@auth.lab.example/app"))
    c = cid_of(init(com, r, ph, "auth"))
    assert host_of(c) == "http://auth.lab.example/app"
    finalize(com, r, c)
    stored = js.TARGETS_FILE.read_text() + js.PROJECTS_FILE.read_text() + js.load_campaign(c)["report_path"]
    assert "Synth3ticPw" not in stored and "svc-user" not in stored


def test_dprod1_privacy_off_unchanged(com):
    """DARKMOON_PRIVACY=off: values are real already; stored and matched as before."""
    com.mp.setattr(com.srv, "PRIVACY_ENABLED", False)
    oc = Store(com.dir / "opencode.db")
    r1 = oc.session("ses_d1off001rootAAAAAAAAAAA")
    c1 = cid_of(init(com, r1, "plain.example", "plain"))
    finalize(com, r1, c1)
    r2 = oc.session("ses_d1off002rootBBBBBBBBBBB")
    c2 = cid_of(init(com, r2, "plain.example", "plain again"))
    assert where(c2) == where(c1) and host_of(c2) == "plain.example"
