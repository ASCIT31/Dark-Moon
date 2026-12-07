"""R1-F02 (release gate, residue of AN-01): a secret the vault ALREADY holds, re-printed by a tool behind a label, is
masked WHOLE — a pattern never mints a piece of it.

Before: a slot stops at its own delimiters, the captured piece was minted (« ADO_PAT: CRED_002;rest »), the whole value
was no longer in the text for the by-value pass, and the rest of the secret reached the model. Production masked these
values whole (the labels did not exist there). All values below are synthetic.

Also kept, and asserted here: an UNKNOWN secret behind the same labels is still detected (the improvement the extension
brought), a legitimate slot value is restored exactly, nothing is minted around a placeholder, and a second pass over
the model-bound text changes nothing."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.privacy.gateway import CommandGateway, GatewayPolicy
from src.privacy.vault import Category, PLACEHOLDER_ANY_RE, PrivacyVault

HEAD24 = "Qm7TzL0pXv4RkW9sHc2NdY6b"                      # 24 characters
TAIL14 = "u3FjGa8ZeK1oPi5M"[:14]
SIGNED84 = "h8" * 38 + "AZDO" + "Qx9z"                    # the 84-character signed form
CONN = "AccountName=r1f02acct;AccountKey=bXlTeW50aGV0aWNLZXkwMTIzNDU2Nzg5QUJDREVG;EndpointSuffix=core.r1f02.example"


def _vault(*known):
    v = PrivacyVault(session_id="r1f02")
    return v, [v.register(k, Category.CRED) for k in known]


def _restore(out, v):
    return PLACEHOLDER_ANY_RE.sub(lambda m: v.rehydrate(m.group("ph"), allow_secret=True) or m.group("ph"), out)


def _longest_readable(secret, out):
    """Length of the longest piece of ``secret`` (4+ characters) the model can read in ``out``."""
    best = 0
    for i in range(len(secret)):
        j = i + max(best, 3) + 1
        while j <= len(secret) and secret[i:j] in out:
            best, j = j - i, j + 1
    return best


def _check_whole(text, secret, expected, policy=None):
    v, (ph,) = _vault(secret)
    gw = CommandGateway(policy)
    out = gw.sanitize_output(text, v)
    assert out == expected.replace("<PH>", ph), out
    assert _longest_readable(secret, out) == 0, out
    assert _restore(out, v) == text                       # exact local restoration, one level
    assert gw.sanitize_output(out, v) == out              # idempotent
    assert v.stats() == {"CRED": 1}                       # no piece minted, nothing minted around the placeholder


ADO_LABELS = ["ADO_PAT: {s}", "AZDO_PAT={s}", "azure devops pat = {s}", "vsts_token: {s}", "AZURE_DEVOPS_EXT_PAT={s}",
              "VSTS personal access token: {s}"]
SEPARATORS = [",", ";", "|", "&", "<", ">", "'", '"', " "]


@pytest.mark.parametrize("label", ADO_LABELS)
@pytest.mark.parametrize("sep", SEPARATORS)
def test_known_secret_behind_ado_label_is_masked_whole(label, sep):
    """R1-F02 (a): « ADO_PAT: <known secret with , ; | & < > ' " or a blank after 20+ characters> »."""
    secret = HEAD24 + sep + TAIL14
    _check_whole(label.format(s=secret), secret, label.format(s="<PH>"))


@pytest.mark.parametrize("label", ["--authkey={s}", "auth_key: {s}", "auth-key={s}", "group_key: {s}", "authkey={s}"])
@pytest.mark.parametrize("sep", [",", ";", "|", "&", "<", ">"])
@pytest.mark.parametrize("head", [HEAD24, HEAD24[:6]])
def test_known_secret_behind_authkey_label_is_masked_whole(label, sep, head):
    """R1-F02 (b): the labels the extension added to the generic rule, separator after 4+ characters."""
    secret = head + sep + TAIL14 + "x9"
    _check_whole(label.format(s=secret), secret, label.format(s="<PH>"))


@pytest.mark.parametrize("template", ["found value {s} in the dump", "{s}", "x={s}", "result: {s}", "({s})",
                                      "| app | {s} | active |", "AZURE_DEVOPS_EXT_PAT={s}", "password: {s}",
                                      "> Authorization: Bearer {s}.", "login app:{s}@10.61.7.25"])
@pytest.mark.parametrize("sep", ["!", ":"])
def test_known_secret_starting_like_a_signed_pat_is_masked_whole(template, sep):
    """R1-F02 (c): the signed 84-character form followed by « ! » or « : » and the rest of the known secret."""
    secret = SIGNED84 + sep + "ZBLkRkCjtbla"
    v, (ph,) = _vault(secret)
    gw = CommandGateway()
    out = gw.sanitize_output(template.format(s=secret), v)
    assert _longest_readable(secret, out) == 0, out
    assert ph in out and gw.sanitize_output(out, v) == out
    assert sum(1 for p in v.known_placeholders() if v.category_of(p) is Category.CRED) == 1


@pytest.mark.parametrize("policy", [GatewayPolicy.STRICT, GatewayPolicy.DEGRADE])
def test_same_result_under_both_policies(policy):
    secret = HEAD24 + ";" + TAIL14
    _check_whole(f"ADO_PAT: {secret}", secret, "ADO_PAT: <PH>", policy)


def test_every_occurrence_in_one_output_is_masked_whole():
    """A labelled and a bare occurrence in the same output: the bare one holds a host name the category pass used to
    cut out (« …;EndpointSuffix=DOMAIN_001 »), which hid the value from the by-value pass."""
    v, (ph,) = _vault(CONN)
    gw = CommandGateway()
    text = f"ado_token={CONN}\nagain: value {CONN} end\npassword: {CONN}"
    out = gw.sanitize_output(text, v)
    assert out == f"ado_token={ph}\nagain: value {ph} end\npassword: {ph}"
    assert _restore(out, v) == text and gw.sanitize_output(out, v) == out
    assert v.stats() == {"CRED": 1}


def test_known_secret_starting_like_a_vendor_token_is_not_minted_twice():
    """« ADO_PAT: ghp_…<more> » : the vendor-prefix pattern took the head, the label minted a CRED around that
    placeholder (« CRED_003 » = « CRED_002.rest »); the restoration was no longer exact."""
    secret = "ghp_" + "a1B2c3D4e5F6" * 3 + ".1hCvrCM2fGUIDVPUd1ph/w390X7"
    _check_whole(f"ADO_PAT: {secret}", secret, "ADO_PAT: <PH>")


def test_launch_prompt_seen_again_masks_the_held_secret_whole():
    secret = HEAD24 + ";" + TAIL14
    v, (ph,) = _vault(secret)
    assert v.tokenize_prompt(f"ADO_PAT: {secret}") == f"ADO_PAT: {ph}"
    assert v.stats() == {"CRED": 1}


# --- what must NOT change -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, secret", [
    ("ADO_PAT: k3j4h5g6f7d8s9a0q1w2e3r4t5y6", "k3j4h5g6f7d8s9a0q1w2e3r4t5y6"),
    ("azure-devops token: Zk3j4h5g6f7-d8s9a0q1_w2e3r4t5y6==", "Zk3j4h5g6f7-d8s9a0q1_w2e3r4t5y6=="),
    ("tailscale up --authkey=tskey-kR1F02xyz9CNTRL-abcdefghij0123456789", "tskey-kR1F02xyz9CNTRL-abcdefghij0123456789"),
    ("group_key: 0f1e2d3c4b5a69788796a5b4c3d2e1f0", "0f1e2d3c4b5a69788796a5b4c3d2e1f0"),
    (f"found {SIGNED84} in pipeline.yml", SIGNED84),
    (f"token {SIGNED84}.", SIGNED84),
])
def test_unknown_secret_behind_the_new_labels_is_still_detected(text, secret):
    """The improvement of the extension is kept: nothing known, the label / the signed form still protects."""
    v, _ = _vault()
    out = CommandGateway().sanitize_output(text, v)
    assert _longest_readable(secret, out) == 0, out
    assert _restore(out, v) == text and v.stats() == {"CRED": 1}


def test_unknown_secret_next_to_a_held_one_is_still_minted():
    known, unknown = HEAD24 + ";" + TAIL14, "n0tKn0wnT0Th3Vault-77aa88bb99"
    v, (ph,) = _vault(known)
    text = f"ADO_PAT: {known}\nAZDO_PAT={unknown}"
    out = CommandGateway().sanitize_output(text, v)
    assert out.startswith(f"ADO_PAT: {ph}\nAZDO_PAT=CRED_") and unknown not in out
    assert _restore(out, v) == text and v.stats() == {"CRED": 2}


@pytest.mark.parametrize("tail", ["", ".", ")", ":", "!", "/x9", "-suffix"])
@pytest.mark.parametrize("label", ["ado_token={s}", "token: {s}", "password={s}", "--authkey={s}"])
def test_slot_that_contains_the_whole_held_value_is_restored_exactly(label, tail):
    """Legitimate restoration (the rejected « by value first » prototype broke it): the slot takes the held value AND
    what is glued to it, in one piece, and no credential is minted around a placeholder."""
    secret = "S3cr3tV4lu3" + HEAD24
    v, _ = _vault(secret)
    gw = CommandGateway()
    text = label.format(s=secret) + tail
    out = gw.sanitize_output(text, v)
    assert secret not in out and _longest_readable(secret, out) == 0
    assert _restore(out, v) == text                       # ONE level: no placeholder inside a stored value
    assert not any(PLACEHOLDER_ANY_RE.search(v.rehydrate(p, allow_secret=True)) for p in v.known_placeholders())
    assert gw.sanitize_output(out, v) == out


def test_held_value_glued_inside_a_longer_word_is_not_hunted():
    """Whole tokens only, like the by-value pass: « Z<known> » is another value, minted by the label as before."""
    secret = HEAD24 + ";" + TAIL14
    v, (ph,) = _vault(secret)
    out = CommandGateway().sanitize_output(f"ADO_PAT: Z{secret}", v)
    assert ph not in out and "Z" + HEAD24 not in out


def test_dictionary_word_held_as_a_credential_is_not_hunted():
    v, (ph,) = _vault("postgres")
    out = CommandGateway().sanitize_output("role postgres owns db; key=po", v)
    assert out == "role postgres owns db; key=po"


def test_partial_reprint_of_a_held_secret_is_left_to_the_label():
    """Only a part of the held value is printed: nothing to mask by value, the label rule applies as before."""
    secret = HEAD24 + ";" + TAIL14
    v, (ph,) = _vault(secret)
    out = CommandGateway().sanitize_output(f"ADO_PAT: {HEAD24}", v)
    assert HEAD24 not in out and ph not in out and v.stats() == {"CRED": 2}


def test_secret_placeholder_already_in_a_slot_is_not_minted_again():
    """Second pass over model-bound text (idempotence): « token=CRED_001. » used to mint a credential AROUND the
    placeholder. A slot holding a non-secret placeholder keeps its legacy treatment."""
    v, (ph,) = _vault("S3cr3tV4lu3" + HEAD24)
    user = v.register("svc-r1f02", Category.USER)
    gw = CommandGateway()
    assert gw.sanitize_output(f"token={ph}", v) == f"token={ph}"
    assert gw.sanitize_output(f"token={ph}.", v) == f"token={ph}."          # never a CRED around « CRED_001. »
    out = gw.sanitize_output(f"auth={user}:{ph}", v)
    assert ph in out or "CRED_" in out


def test_other_slots_of_the_same_rule_before_and_after_are_still_minted():
    """Several matches of ONE rule in one output: the held value between two unknown secrets."""
    known = HEAD24[:6] + "," + TAIL14 + "x9"
    v, (ph,) = _vault(known)
    gw = CommandGateway()
    text = f"password: Unkn0wnA1-first\n--authkey={known}\npassword: Unkn0wnB2-second\n--authkey={known} end"
    out = gw.sanitize_output(text, v)
    assert out == f"password: CRED_002\n--authkey={ph}\npassword: CRED_003\n--authkey={ph} end"
    assert _restore(out, v) == text and gw.sanitize_output(out, v) == out


def test_held_value_that_holds_a_slot_of_its_own_is_masked_whole():
    """The held value contains « ;token=… » and more text is glued to it: a second match of the same rule straddles
    its end. No piece of the value is readable, and the local restoration (to the fixed point) is exact."""
    known = "aaaa1111bbbb;token=cccc2222dddd"
    v, (ph,) = _vault(known)
    gw = CommandGateway()
    text = f"password: {known}.ee"
    out = gw.sanitize_output(text, v)
    assert _longest_readable(known, out) == 0 and "token" not in out, out
    back = out
    for _ in range(4):
        back = _restore(back, v)
    assert back == text and gw.sanitize_output(out, v) == out
