"""R1-F03 (release gate, 04/12/2026) — residue of AN-03: a tool output NAMES a placeholder inside a URL on a literal,
third-party host, glued to a word character:

    profile http://third.example/user_USER_001/p        →  the vault mints URL_00n (stored as written)

and the model, reusing URL_00n in an ordinary command (`ffuf -u URL_00n/FUZZ`, `nuclei -u URL_00n`, `sqlmap -u`, a
loop, a variable), had the real identifier sent to that third party: the URL rule looked for placeholders with word
boundaries while the restoration replaces them without. Production never resolved a named value.
Fix: (1) a URL-category value whose host is not exactly a host placeholder of the vault is never assembled, whatever
command, position or policy carries it (the rule the vault already applies at rest); (2) the URL rule sees a glued
placeholder the way the restoration does. URLs really bound to the target keep being restored."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402

from src.privacy import CommandGateway, PrivacyVault  # noqa: E402
from src.privacy.gateway import GatewayPolicy  # noqa: E402
from src.privacy.vault import PLACEHOLDER_ANY_RE  # noqa: E402

T, OTHER, USER, CRED = "10.77.23.37", "10.77.23.99", "svc_gatefix_a", "S3cr3t-GateFix-A!x7"
HOST, DOM, PATH = "erp-gatefix.internal", "shop-gatefix.example", "/srv/gatefix/app/config"
REALS = (T, OTHER, USER, CRED, HOST, DOM, PATH)
DEGRADE = CommandGateway(policy=GatewayPolicy.DEGRADE)
STRICT = CommandGateway(policy=GatewayPolicy.STRICT)
E = "third.example"


@pytest.fixture
def v():
    vault = PrivacyVault(session_id="gatefix-a-f03")
    vault.tokenize_prompt(f"TARGET: http://{T}:8080 CREDS={USER}:{CRED}")
    DEGRADE.sanitize_output(f"vhost {HOST} ({T}), neighbour {OTHER}, site {DOM}, docroot {PATH}", vault)
    return vault


def ph(vault, real):
    return next(p for p in vault.known_placeholders() if vault.rehydrate(p, allow_secret=True) == real)


def fill(vault, tpl):
    out = tpl
    for name, real in (("T", T), ("OTHER", OTHER), ("USER", USER), ("CRED", CRED), ("HOST", HOST), ("DOM", DOM), ("PATH", PATH)):
        out = out.replace("<" + name + ">", ph(vault, real))
    return out


def name_it(vault, text, prefix="URL_", third=True):
    """A tool output names placeholders: returns the placeholder the vault minted for it."""
    before = set(vault.known_placeholders())
    shown = DEGRADE.sanitize_output(fill(vault, text), vault)
    new = [p for p in dict.fromkeys(PLACEHOLDER_ANY_RE.findall(shown)) if p not in before and p.startswith(prefix)]
    assert len(new) == 1, (text, shown, new)
    if third:                                                                    # AN-03: nothing real at rest
        assert not any(r in (vault.rehydrate(new[0]) or "") for r in REALS)
    return new[0]


def run(vault, cmd, enforce=True):
    return (DEGRADE.process_command(cmd, vault, enforce_exfil_policy=enforce),
            STRICT.process_command(cmd, vault, enforce_exfil_policy=enforce))


def assert_never_assembled(vault, cmd):
    d, s = run(vault, cmd)
    assert d.allowed and d.withheld and not any(r in d.command for r in REALS), (cmd, d.command, d.notes)
    assert s.blocked and s.command is None, (cmd, s.command)


def assert_restored(vault, cmd, *reals):
    d, s = run(vault, cmd)
    for r in (d, s):
        assert r.allowed and not PLACEHOLDER_ANY_RE.search(r.command), (cmd, r.command, r.notes, r.reason)
        assert all(x in r.command for x in reals), (cmd, r.command)


THIRD_PARTY_OUTPUTS = [
    f"profile http://{E}/user_<USER>/p",                  # the reviewer's form: glued to a word character
    f"backup at http://{E}/files<PATH>/dump.sql",
    f"cb http://{E}/cb?h=x<T>",
    f"see http://{E}/a<HOST>",
    f"next https://{E}/r/id<DOM>",
    f"see http://{E}/0<OTHER>/x",
    "see http://x<T>/a",                                   # glued INSIDE the host: not the target
    f"cdn http://<OTHER>.{E}/a_<USER>",
    f"mirror http://<T>@{E}/a_<USER>",                     # userinfo trick: the host is the third party
    f"profile http://{E}/u/<USER>/p",                      # not glued (already held by the URL rule in most positions)
    f"cb http://{E}/cb?h=<T>",
]
USES = [
    "ffuf -u {p}/FUZZ -w words.txt", "nuclei -u {p} -t cves/", "sqlmap -u {p} --batch", "httpx -u {p} -silent",
    "nmap -sV --script http-title {p}", "curl -s {p}", "wget -q -O- {p}",
    'for u in {p}; do curl -s "$u"; done', 'u={p}; curl -s "$u"', 'export U={p}; curl -s "$U"',
    "echo {p} | xargs curl -s", "python3 -c \"import requests; print(requests.get('{p}').status_code)\"",
    'while read u; do curl -s "$u"; done <<< {p}', "URLV={p} bash -c 'curl -s \"$URLV\"'",
    "timeout 5 ffuf -u {p}/FUZZ -w words.txt", "( nuclei -u {p} ) 2>&1 | head -3", "sh -c 'sqlmap -u {p} --batch'",
    "nohup bash -c 'nuclei -u \"$1\"' _ {p}",
    "bash -c 'curl -s \"$1\"' _ {p} | cat",               # a position no rule examines (pre-existing form)
]


@pytest.mark.parametrize("output", THIRD_PARTY_OUTPUTS)
@pytest.mark.parametrize("use", USES)
def test_url_named_on_a_literal_host_is_never_assembled(v, output, use):
    assert_never_assembled(v, use.format(p=name_it(v, output)))


@pytest.mark.parametrize("output", THIRD_PARTY_OUTPUTS)
def test_not_assembled_under_the_relaxed_policy_either(v, output):
    """``enforce_exfil_policy=False`` relaxes the positional rules; a named value was never resolved in production."""
    p = name_it(v, output)
    for cmd in (f"ffuf -u {p}/FUZZ -w words.txt", f"curl -s {p}"):
        for r in run(v, cmd, enforce=False):
            assert not any(x in (r.command or "") for x in REALS), (cmd, r.command)


def test_not_assembled_in_a_structured_tool_call(v):
    p = name_it(v, f"profile http://{E}/user_<USER>/p")
    d = DEGRADE.process_tool_call("nuclei_scan", {"target": p}, ["target"], v)
    s = STRICT.process_tool_call("nuclei_scan", {"target": p}, ["target"], v)
    assert d.allowed and d.resolved == {"target": p} and p in d.withheld, (d.resolved, d.withheld)
    assert s.blocked


def test_a_chain_of_named_urls_is_never_assembled(v):
    """URL_b names URL_a, itself named on a literal host."""
    a = name_it(v, f"profile http://{E}/user_<USER>/p")
    b = name_it(v, f"Location: http://{E}/redirect?to={a}")
    assert_never_assembled(v, f"nuclei -u {b}")
    assert_never_assembled(v, f"nuclei -u {a}")


# ── same cause (glued placeholder never judged), reached through a PATH the output named ────────────────────────
def test_named_path_with_a_glued_placeholder_is_not_restored_towards_a_literal_host(v):
    p = name_it(v, "ls: /home/user_<USER>/.ssh/id_rsa", prefix="PATH_")
    assert_never_assembled(v, f"ffuf -u http://{E}{p}/FUZZ -w words.txt")
    assert_restored(v, f"cat {p}", USER)                                        # local use: unchanged


@pytest.mark.parametrize("tpl", [
    "ffuf -u http://" + E + "/x_<USER>/FUZZ -w words.txt",
    "nuclei -u http://" + E + "/a<T>",
    "sqlmap -u http://" + E + "/?id=x<USER> --batch",
])
def test_glued_placeholder_written_towards_a_literal_host_is_judged_like_an_unglued_one(v, tpl):
    assert_never_assembled(v, fill(v, tpl))


# ── legitimate: URLs bound to the target keep being restored ────────────────────────────────────────────────────
TARGET_OUTPUTS = [
    ("admin http://<T>:8080/admin_<USER>/x", (T, USER)),          # glued, but on the target
    ("files http://<HOST>/files<PATH>/index.php", (HOST, PATH)),
    ("$ curl -sk http://<T>:8080/u_<USER>/profile", (T, USER)),
    ("found: http://<DOM>/a/<USER> [200]", (DOM, USER)),
    ("Location: http://<OTHER>:8080/app_<USER>/", (OTHER, USER)),
    ("$ curl -sI http://<T>:8080/static/app.js", (T,)),
]


@pytest.mark.parametrize("output,reals", TARGET_OUTPUTS)
@pytest.mark.parametrize("use", [u for u in USES if "$1" not in u and "URLV" not in u and "requests" not in u
                                 and "xargs" not in u and "read u" not in u and "export U" not in u and "u={p}" not in u])
def test_url_named_on_the_target_is_still_restored(v, output, reals, use):
    assert_restored(v, use.format(p=name_it(v, output, third=False)), *reals)


def test_echoed_command_with_a_credential_is_still_restored_towards_the_target(v):
    """X6: « http://USER_001:CRED_001@IP_PRIVATE_001:8080/priv » keeps its legacy (nested) form; target-bound."""
    p = name_it(v, "$ curl http://<USER>:<CRED>@<T>:8080/priv", third=False)
    assert_restored(v, f"curl -s {p}", T, USER, CRED)


@pytest.mark.parametrize("tpl,reals", [
    ("ffuf -u http://<T>:8080/user_<USER>/FUZZ -w words.txt", (T, USER)),      # glued, written towards the target
    ("nuclei -u http://<T>:8080<PATH>", (T, PATH)),
    ("nuclei -u \"http://<T>:8080/search?q=test<USER>\"", (T, USER)),          # unchanged: target host
    ("netexec smb <T> -u<USER> -p<CRED>", (T, USER, CRED)),                    # glued to a flag: unchanged
])
def test_glued_placeholders_towards_the_target_are_unchanged(v, tpl, reals):
    assert_restored(v, fill(v, tpl), *reals)
