"""Azure DevOps PATs are masked in a tool output before the model sees them (84-character « AZDO » format and a
labelled ADO/VSTS token), while an ordinary 52-character lowercase host / pod name is NOT over-masked (the bare
base32 legacy form is deliberately not matched — the operator's own PAT is masked by value)."""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.privacy.gateway import CommandGateway
from src.privacy.vault import PrivacyVault


def san(t):
    return CommandGateway().sanitize_output(t, PrivacyVault(session_id="ado"))


PAT84 = "A" * 20 + "b7" * 28 + "AZDO" + "Qx9z"   # 76 + AZDO + 4 = 84


def test_azdo_signature_pat_masked():
    assert len(PAT84) == 84
    for t in (f"token={PAT84}", f'"pat": "{PAT84}"', f"found {PAT84} in pipeline.yml"):
        assert PAT84 not in san(t), t


def test_labelled_ado_token_masked():
    for t in ("AZDO_PAT=k3j4h5g6f7d8s9a0q1w2e3r4t5y6", "azure-devops token: k3j4h5g6f7d8s9a0q1w2e3r4t5y6"):
        assert "k3j4h5g6f7d8s9a0q1w2e3r4t5y6" not in san(t), t


def test_52_char_hostname_not_over_masked():
    host = "abcdefghij" * 5 + "kl"   # 52 lowercase letters, base32-shaped
    assert len(host) == 52
    for t in (f"host {host} up", f"pod/{host} Running", f"id={host}"):
        assert host in san(t), t


def test_new_patterns_linear_on_adversarial_input():
    blob = ("azdo_pat=" + "a" * 19 + " ") * 4000 + "A" * 100_000
    t0 = time.time()
    san(blob)
    assert time.time() - t0 < 30


# AN-01 (counter-audit C-01): a value the vault ALREADY holds stays masked whole behind an ADO label — the labelled
# rule used to mint only its alphanumeric prefix (« ADO_PAT: CRED_002.eyJ… »), which defeated the by-value pass.
JWT = ("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJhdWQiOiJhbi0wMS1zeW50aCIsInN1YiI6ImFkbyJ9"
       ".c2lnbmF0dXJlLWFuLTAxLXN5bnRoLTAwMDE")
B64 = "0CIYPoCvIf0RaeRZ2cysO/pTN6gPAXDaq43ohVPU7A+qDERVafBPN/VPBW59KA+1dE6OKIadVDub4R/M2weKXg=="


def _known(secret):
    v = PrivacyVault(session_id="ado-known")
    v.tokenize_prompt(f"TARGET: https://dev.azure.com/an01 TOKEN={secret}")
    ph = next(p for p in v.known_placeholders() if v.rehydrate(p, allow_secret=True) == secret)
    return v, ph


def test_known_secret_masked_whole_behind_ado_label():
    for secret in (JWT, B64, PAT84 + ".tail-x9"):
        for line in (f"ADO_PAT: {secret}", f"azure devops pat = {secret}", f"VSTS_TOKEN={secret}", f"{secret} end"):
            v, ph = _known(secret)
            out = CommandGateway().sanitize_output(line, v)
            assert out == line.replace(secret, ph), (line, out)          # the operator's placeholder, nothing else


def test_unknown_token_behind_ado_label_masked_whole():
    for secret in (JWT, B64):
        out = san(f"ADO_PAT: {secret}")
        assert not any(seg in out for seg in secret.split(".") if len(seg) > 8), out
        assert out.startswith("ADO_PAT: CRED_") and out.count("CRED_") == 1, out
    out = san(f"ado_pat={PAT84};next")                                   # the slot still stops at a separator
    assert PAT84 not in out and out.endswith(";next"), out
