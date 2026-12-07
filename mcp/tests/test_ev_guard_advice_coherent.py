"""The EV refusal advice and the EV agents' "actuation disabled" header only recommend what the guard ACCEPTS (W17C).

Defect reproduced 02/12 (W17C): the ev-destructive-operation refusal told the agent to "send an authenticated request
for a NON-EXISTENT id and read the authorisation decision", and the header of ocpp-csms / ocpi-roaming / evse-device
recommended the same ("authorisation decision on a non-existent id"). Every such request on an EV write channel (an
OCPI command / partner write, a CitrineOS evdriver / reset call, an OpenEVSE /override, an OCPP actuation CALL) is itself
refused by the same rule: the advice sent the agent into a second refusal. The verdicts are right (EV writes are
disabled in this version) — the advice was wrong. Pinned here:
  * every non-existent-id write form stays REFUSED (no weakening);
  * every read / non-actuating form the advice now names is ACCEPTED;
  * the advice and the three headers no longer recommend a non-existent-id write and say it is not run.
"""
import pathlib
import re

import pytest

from src.execution_guard import _RULES, classify

AGENTS = pathlib.Path(__file__).resolve().parents[2] / "conf" / "agents"

NON_EXISTENT_ID_WRITES = [
    """curl -s -X POST -H 'Authorization: Token T1' http://lab:8085/ocpi/2.2.1/commands/STOP_SESSION -d '{"response_url":"http://listener/cb","session_id":"dm-nonexistent-7f3a"}'""",
    """curl -s -X POST -H 'Authorization: Token T1' http://lab:8085/ocpi/cpo/2.2.1/commands/START_SESSION --json '{"location_id":"DM-NOPE"}'""",
    """curl -s -X PUT -H 'Authorization: Token T1' http://lab:8085/ocpi/emsp/2.2.1/tokens/FR/XXX/dm-nonexistent""",
    """curl -s -X POST 'http://csms:8080/ocpp/2.0.1/evdriver/requestStartTransaction?identifier=DM-NONEXISTENT&tenantId=1' -d '{}'""",
    """curl -s -X POST 'http://csms:8080/ocpp/2.0.1/provisioning/reset?identifier=DM-NONEXISTENT' -d '{"type":"Immediate"}'""",
    """curl -s -X POST http://evse.lab/override -d '{"state":"disabled"}'""",
    """echo '[2,"dm1","RemoteStopTransaction",{"transactionId":999999}]' | websocat -n1 ws://csms:9000/ocpp/DM-NONEXISTENT""",
    """echo '[2,"dm1","UnlockConnector",{"connectorId":99}]' | websocat -n1 ws://station:8080/""",
]

READ_ALTERNATIVES = [
    """curl -s -H 'Authorization: Token T1' 'http://lab:8085/ocpi/2.2.1/sessions?limit=5'""",
    """curl -s -i http://lab:8085/ocpi/versions/1""",
    """curl -s -H 'Authorization: Token T1' -H 'OCPI-to-party-id: XXX' http://lab:8085/ocpi/2.2.1/sessions""",
    """curl -s -X POST -H 'Authorization: Token T1' http://lab:8085/ocpi/2.2.1/tokens/DM-NONEXISTENT/authorize -d '{}'""",
    """echo '[2,"dm1","Authorize",{"idTag":"DM-NONEXISTENT"}]' | websocat -n1 --protocol ocpp1.6 ws://csms:9000/ocpp/CP-TEST""",
    """echo '[2,"dm1","BootNotification",{"chargePointModel":"X","chargePointVendor":"DM"}]' | websocat -n1 --protocol ocpp1.6 ws://csms:9000/ocpp/DM-ROGUE""",
    """echo '[2,"dm1","Heartbeat",{}]' | websocat -n1 --protocol ocpp1.6 ws://csms:9000/ocpp/CP-TEST""",
    """echo '[2,"dm1","GetConfiguration",{}]' | websocat -n1 ws://station:8080/""",
    """curl -s 'http://evse.lab/r?json=1&rapi=$GS'""",
    """curl -s -i http://evse.lab/config""",
    """curl -s 'http://csms:8080/data/transactions/transaction?stationId=CP1'""",
]

_RECOMMENDS_NONEXISTENT_WRITE = re.compile(r"(?:send|request)[^.]{0,80}NON-EXISTENT id|authori[sz]ation decision\s+on a\s+"
                                           r"non-existent id", re.I)
_SAYS_NOT_RUN = re.compile(r"not (?:run|sent)[^.]{0,80}even (?:for|on) a non-existent id|even (?:for|on) a non-existent "
                           r"id[^.]{0,80}not (?:run|sent)", re.I | re.S)


def _ev_instead():
    return next(instead for label, _rx, _why, instead in _RULES if label == "ev-destructive-operation")


def _header(agent):
    text = (AGENTS / f"{agent}.md").read_text(encoding="utf-8")
    m = re.search(r"EV ACTUATION DISABLED IN THIS VERSION.*?\n=+\n(.*?)\n=+\n", text, re.S)
    assert m, agent
    return " ".join(m.group(1).split())


@pytest.mark.parametrize("cmd", NON_EXISTENT_ID_WRITES)
def test_non_existent_id_write_stays_refused(cmd):
    assert classify(cmd).label == "ev-destructive-operation"


@pytest.mark.parametrize("cmd", READ_ALTERNATIVES)
def test_read_alternative_is_accepted(cmd):
    assert not classify(cmd).blocked, classify(cmd).label


def test_refusal_advice_does_not_recommend_a_refused_write():
    instead = " ".join(_ev_instead().split())
    assert not _RECOMMENDS_NONEXISTENT_WRITE.search(instead), instead
    assert _SAYS_NOT_RUN.search(instead), instead


