"""RT-14 (Darkmoon 2027): no agent gets opencode's built-in shell (or another native exec/write tool).

Invariant 1 of docs/AGENTS.md: the model never gets a shell; commands go through the MCP execute_command
(allow-list + privacy gateway, run in the toolbox). P6 traces showed 22 calls to opencode's built-in
`bash`, run in the brain container, because apply-settings.sh wrote `"permission": {"*": "allow"}`.
The gate is tools/agent-build/validate.py --opencode-permissions, which emulates opencode's resolution
(Permission.disabled / evaluate: last matching rule wins) on the opencode.json written by
conf/apply-settings.sh and on the agent front-matter. Each negative case below re-enables a tool in a way
opencode would honour and must make the gate fail.

Community (lot X5, port of Pro RT-14): Community prod wrote the same "*": "allow", which handed the orchestrator and
every sub-agent opencode's native bash/write/webfetch in the opencode container (python3, the MCP server files, the
docker CLI and socket), outside execute_command, the privacy gateway, execution_guard and the ledger. Observed in the
Community qualification campaign C3: 8 native bash calls by pentest (findings store and the rehydrated report read
back into the model) and 1 native write by headless-browser (a script written to the wrong container). Same
permission block as Pro; the Community-only checks are at the end of this file.
"""
import copy
import os
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("_ab_validate_rt14_com", ROOT / "tools" / "agent-build" / "validate.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

CFG = V.opencode_config_from_apply_settings(str(ROOT / "conf" / "apply-settings.sh"))


def test_repository_config_denies_every_native_exec_or_write_tool():
    assert V.check_opencode_permissions(str(ROOT / "conf" / "apply-settings.sh"), str(ROOT / "conf" / "agents")) == []


def test_every_registered_agent_is_checked():
    # Community: pentest + 50 specialists, all registered in apply-settings.sh (no remediation agent in Community)
    assert len(CFG["agent"]) >= 51 and "pentest" in CFG["agent"]
    assert CFG["agent"]["pentest"]["mode"] == "primary"


def test_gate_cli_passes():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "agent-build" / "validate.py"), "--opencode-permissions"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def _errs(cfg):
    return V.opencode_permission_errors(cfg)


def test_previous_allow_all_config_is_refused():
    cfg = copy.deepcopy(CFG)
    cfg["permission"] = {"*": "allow"}          # the config before the fix
    errs = _errs(cfg)
    assert any("'bash' is not denied" in e for e in errs)


@pytest.mark.parametrize("mutation", [
    ("global", {"bash": "allow"}),                                # appended after the deny: last rule wins
    ("global", {"*": "allow"}),                                   # a trailing catch-all re-allows everything
    ("agent", {"permission": {"bash": "allow"}}),
    ("agent", {"permission": {"bash": {"*": "ask"}}}),
    ("agent", {"permission": {"edit": "allow"}}),                 # write / apply_patch come back with edit
    ("agent", {"tools": {"bash": True}}),                         # deprecated tools map
    ("agent", {"tools": {"write": True}}),
    ("agent", {"permission": {"read": {"*": "allow"}}}),          # brain-wide read (.env, auth.json…)
])
def test_re_enabling_a_native_tool_fails_the_gate(mutation):
    cfg = copy.deepcopy(CFG)
    where, patch = mutation
    if where == "global":
        # appended LAST (a dict update would keep an existing key at its original position)
        perm = {k: v for k, v in cfg["permission"].items() if k not in patch}
        cfg["permission"] = {**perm, **patch}
    else:
        cfg["agent"]["php"] = {**cfg["agent"]["php"], **patch}
    assert _errs(cfg), mutation


def test_required_tools_stay_available():
    cfg = copy.deepcopy(CFG)
    cfg["agent"]["pentest"] = {**cfg["agent"]["pentest"], "permission": {"task": "deny"}}
    assert any("required native tool 'task'" in e for e in _errs(cfg))


def test_read_is_limited_to_the_registry_the_agent_files_and_tool_outputs():
    rules = V._rules(CFG["permission"])
    for p in V.READ_ALLOWED:
        assert V._evaluate("read", p, rules) == "allow", p
    for p in V.READ_DENIED:
        assert V._evaluate("read", p, rules) == "deny", p


@pytest.mark.parametrize("front", [
    "---\nid: x\nname: x\ndescription: d\ntools:\n  bash: true\n---\n",
    "---\nid: x\nname: x\ndescription: d\npermission:\n  bash: allow\n---\n",
    "---\nid: x\nname: x\ndescription: d\npermission:\n  edit: ask\n---\n",
    '---\nid: x\nname: x\ndescription: d\npermission: {"*": "allow"}\n---\n',
])
def test_agent_front_matter_cannot_re_enable_a_native_tool(front):
    assert V.frontmatter_permission_errors(front + "body\n")


def test_agent_front_matter_may_deny():
    assert V.frontmatter_permission_errors("---\nid: x\nname: x\ndescription: d\npermission:\n  bash: deny\n---\n") == []


def test_unknown_future_tool_is_denied_by_default():
    """review 16/11: deny-by-default, a native tool added to the fork later stays off."""
    cfg = copy.deepcopy(CFG)
    cfg["permission"] = {"*": "allow", **{k: v for k, v in cfg["permission"].items() if k != "*"}}
    assert any("unknown tools are not denied by default" in e for e in _errs(cfg))


@pytest.mark.parametrize("front", [
    "---\nid: x\nname: x\ndescription: d\ntools:\n  bash: True\n---\n",
    "---\nid: x\nname: x\ndescription: d\ntools:\n  Bash: yes\n---\n",
    "---\r\nid: x\r\nname: x\r\ndescription: d\r\npermission:\r\n  bash: allow\r\n---\r\n",
    "---\nid: x\nname: x\ndescription: d\npermission: {'bash': 'allow'}\n---\n",
])
def test_front_matter_bypasses_are_caught(front):
    assert V.frontmatter_permission_errors(front + "body\n")


def test_deny_all_without_external_directory_breaks_the_tool_output_read():
    """counter-review 16/11: « *: deny » also denies opencode's external_directory check (reads of opencode's truncated
    tool outputs happen outside the cwd) and doom_loop; the gate must see it."""
    cfg = copy.deepcopy(CFG)
    cfg["permission"] = {k: v for k, v in cfg["permission"].items() if k not in ("external_directory", "doom_loop")}
    errs = _errs(cfg)
    assert any("external_directory denies /root/.local/share/opencode/tool-output" in e for e in errs)
    assert any("doom_loop is denied" in e for e in errs)


# ---------------------------------------------------------------------------------------------------------------------
# Community-only checks (lot X5)
# ---------------------------------------------------------------------------------------------------------------------

def test_permission_block_is_the_pro_rt14_block():
    """Same mechanism as Pro (RT-14, b1a285ba): the global permission block, keys, order and values, is Pro's."""
    assert list(CFG["permission"]) == ["*", "external_directory", "doom_loop", "darkmoon_*", "task", "todowrite",
                                       "todoread", "invalid", "bash", "edit", "glob", "grep", "list", "lsp",
                                       "webfetch", "websearch", "codesearch", "skill", "question", "read"]
    assert CFG["permission"]["*"] == "deny"
    assert CFG["permission"]["read"] == {"*": "deny",
                                         "/root/.local/share/opencode/tool-output/*": "allow",
                                         "root/.local/share/opencode/tool-output/*": "allow",
                                         "*..*": "deny"}


def test_no_agent_block_narrows_or_widens_the_global_permission():
    """Community has no specialists: no agent block narrows or widens the global permission (no per-agent block)."""
    typed = {}
    for name, block in CFG["agent"].items():
        assert "tools" not in block, name
        assert block.get("permission") == typed.get(name), name


def test_c3_native_calls_are_now_refused():
    """The native calls actually made in the Community qualification campaign C3 resolve to « tool disabled »."""
    rules = V._rules(CFG["permission"])
    for tool in ("bash", "write"):                      # 8 x bash (pentest), 1 x write (headless-browser)
        assert V._disabled(tool, rules), tool
    for path in ("/root/.local/share/opencode/vulnerabilities/camp_20261202_dc834496.json",
                 "/root/.local/share/opencode/reports/pentest_report_http___172.48.0.20_3000_20261202-1835.md",
                 "/opt/darkmoon/mcp/server/data/reports/pentest_report_x.md"):
        for form in (path, os.path.relpath(path, "/")):
            assert V._evaluate("read", form, rules) == "deny", form


def test_the_mcp_covers_what_the_c3_bash_calls_did():
    """The C3 orchestrator used native bash for: the findings count (finalize returns it), copying the report to
    /root/.local/share/opencode/reports (the server writes it there itself: REPORTS_DIR = DATA_DIR/reports, the
    bind-mounted ./reports), and reading the report back (forbidden after finalize, and the report is rehydrated:
    real values must not go back to the model)."""
    server = (ROOT / "mcp" / "src" / "server.py").read_text()
    assert "def dashboard_finalize_campaign(" in server and "def get_session(" in server
    storage = (ROOT / "mcp" / "api" / "json_storage.py").read_text()
    assert 'REPORTS_DIR = DATA_DIR / "reports"' in storage
    assert 'Path.home() / ".local" / "share" / "opencode"' in storage
    live = (ROOT / "mcp" / "api" / "live_push.py").read_text()
    assert "(REPORTS_DIR / fname).write_text(report_markdown" in live
    assert '"total_findings"' in live
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "./reports:/root/.local/share/opencode/reports/" in compose
