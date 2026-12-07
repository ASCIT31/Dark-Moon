"""D-PROD-2: a campaign started without an explicit agent runs on the Darkmoon orchestrator « pentest ».

Recette rc6 (v2 D2, v1 O1): `./darkmoon.sh "TARGET: …"` and the TUI started on OpenCode's generic « build » agent (system
prompt « You are opencode, an interactive CLI tool… »): no default agent was configured. OpenCode 1.19.6 reads the native
key `default_agent` (packages/opencode/src/agent/agent.ts: defaultInfo() for a prompt without agent — `opencode run`,
`run -s` —, list() order for the TUI's initial agent). apply-settings.sh now writes it into the generated opencode.json,
the lowest-priority configuration: an explicit --agent, the TUI agent switch and a user opencode.jsonc keep precedence.
These tests run the real script with its /root paths redirected to a temporary directory.
"""
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "conf" / "apply-settings.sh"
MANAGED = REPO / "conf" / "opencode-managed.json"
PENTEST_MD = REPO / "conf" / "agents" / "pentest.md"


@pytest.fixture
def generated(tmp_path):
    script = SCRIPT.read_text().replace("/root/.config/opencode", str(tmp_path / "cfg")) \
                               .replace("/root/.local/share/opencode", str(tmp_path / "share"))
    s = tmp_path / "apply-settings.sh"
    s.write_text(script)
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "DARKMOON_MCP_TRANSPORT": "stdio",
           "OPENCODE_LOCAL_MODE": "true", "OPENCODE_LOCAL_PROVIDER_ID": "local",
           "OPENCODE_LOCAL_PROVIDER_NAME": "Local model", "OPENCODE_LOCAL_BASE_URL": "https://llm.example.com/v1",
           "OPENCODE_LOCAL_MODEL": "gpt-test", "OPENCODE_LOCAL_API_KEY": "k-test"}
    p = subprocess.run(["bash", str(s)], env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    return json.loads((tmp_path / "cfg" / "opencode.json").read_text())


def test_generated_config_makes_pentest_the_default_agent(generated):
    """D-PROD-2: without it OpenCode falls back to « build » for `opencode run` and the TUI."""
    assert generated.get("default_agent") == "pentest"


def test_default_agent_is_a_valid_primary_agent(generated):
    """D-PROD-2: OpenCode refuses a default agent that is a sub-agent or hidden (agent.ts defaultInfo)."""
    declared = (generated.get("agent") or {}).get("pentest") or {}
    assert declared.get("mode", "all") != "subagent" and declared.get("hidden") is not True
    assert declared.get("disable") is not True
    front = PENTEST_MD.read_text().split("---")[1]
    assert re.search(r"^name:\s*pentest\s*$", front, re.M)
    assert not re.search(r"^mode:\s*subagent", front, re.M) and not re.search(r"^hidden:\s*true", front, re.M)


def test_specialists_stay_subagents(generated):
    """D-PROD-2 (negative): only the orchestrator becomes the default; no specialist turns primary."""
    agents = generated.get("agent") or {}
    others = {k: v for k, v in agents.items() if k != "pentest"}
    assert others and all(v.get("mode") == "subagent" for v in others.values())


def test_managed_config_does_not_force_the_agent():
    """D-PROD-2 (legitimate customisation): the managed /etc/opencode config is merged LAST and would override a
    user's own default_agent; the default stays in the generated, overridable opencode.json only."""
    managed = json.loads(MANAGED.read_text())
    assert "default_agent" not in managed and "agent" not in managed
