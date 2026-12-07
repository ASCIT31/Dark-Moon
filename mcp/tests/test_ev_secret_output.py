"""EV: the shared Privacy Gateway output sanitizer masks EV secret field names (ocpp_authkey, loadsharing_group_key,
BasicAuthPassword) in a tool output BEFORE the model sees them — in both editions — while keeping descriptive fields.
This is the tool-output layer (the model never gets the secret to paste); P6 adds a findings/report layer in Pro."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.privacy.gateway import CommandGateway
from src.privacy.vault import PrivacyVault
from src.privacy.keyblocks import is_secret_name


def san(t):
    return CommandGateway().sanitize_output(t, PrivacyVault(session_id="t"))


def test_ev_secret_fields_masked_in_tool_output():
    for t in ('{"ocpp_authkey": "Ak9mP2qR7vLnW4bZ"}',
              '{"loadsharing_group_key": "Gk7xP2mQ9vLnW4"}',
              '{"BasicAuthPassword": "Xk9mP2qR7vLnW4bZ"}',
              'ocpp_authkey=Ak9mP2qR7vLnW4bZ',
              'ocpp_authkey: Ak9mP2qR7vLnW4bZ'):
        assert "Ak9mP2qR7vLnW4bZ" not in san(t) and "Gk7xP2mQ9vLnW4" not in san(t) and "Xk9mP2qR7vLnW4bZ" not in san(t), t


def test_ev_descriptive_fields_not_over_masked():
    for t in ('{"ocpp_auth_auto": true}', '{"ocpp_idtag": "DefaultIdTag"}', '{"mqtt_port": 1883}',
              '{"www_authenticate": "Basic realm=x"}'):
        assert san(t) == t, t


def test_is_secret_name_ev():
    assert is_secret_name("ocpp_authkey") and is_secret_name("loadsharing_group_key")
    assert not is_secret_name("ocpp_auth_auto") and not is_secret_name("ocpp_idtag")


# IDEX point 4c — the HISTORICAL leak shapes actually observed in the EV campaigns/findings must be masked in a tool
# output BEFORE the model sees them. Each fragment is reconstructed from a real finding; the secret substring must NOT
# survive the output sanitizer. (Values are representative lab secrets, masked here = the fix works.)
HISTORICAL_LEAKS = [
    # "OCPP Charging Station BasicAuth Passwords Exposed via GraphQL" — a DB row dumped into evidence
    ('{"stationId": "cp-01", "BasicAuthPassword": "LabP@ssw0rd-cp01-9f3a"}', "LabP@ssw0rd-cp01-9f3a"),
    # "Unauthenticated Station Password Modification via Variable A" — the leaked `password: ...` evidence log line
    ("VariableAttribute AuthorizationKey set; password: SecuStationPw-7781 accepted", "SecuStationPw-7781"),
    # "Sensitive Configuration Parameters Stored as Plaintext NVS Keys" — ocpp_authkey returned in clear from /config
    ('{"ocpp_authkey": "LabOcppKey-5519aa", "mqtt_port": 1883}', "LabOcppKey-5519aa"),
    # load-sharing group key read from a station config
    ("loadsharing_group_key=LabGroupKey-33ce11", "LabGroupKey-33ce11"),
    # a raw `cat` of a credentials file pasted into evidence_commands / evidence_logs
    ("$ cat /etc/evse/creds\nwww_password=LabAdminPass-3302zz\napi_key=LabApiKey-8841qq", "LabAdminPass-3302zz"),
]


def test_ev_historical_leaks_are_masked_in_tool_output():
    for fragment, secret in HISTORICAL_LEAKS:
        out = san(fragment)
        assert secret not in out, f"historical leak NOT masked: {secret} in {fragment!r} -> {out!r}"
