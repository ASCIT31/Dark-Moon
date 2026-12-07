"""darkmoon.sh (CLI/TUI launcher) refuses a campaign when the Darkmoon MCP is not ready.

Runs the REAL darkmoon.sh with a fake `docker` on PATH that records every call: when the in-container probe says
« not ready » (exit 3) the script exits 3 with a clear message and never execs opencode (TUI or `opencode run`), so
no model is called; when it says ready the launch is unchanged. The probe runs in the container through
`docker compose exec`: the container itself is never stopped or restarted by the gate."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

FAKE_DOCKER = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_LOG"
case "$*" in
  "compose version") exit 0 ;;
  "inspect --format {{.State.Status}} opencode") echo running; exit 0 ;;
  inspect*|logs*) exit 1 ;;
esac
case "$*" in
  *mcp_readiness*) echo "MCP NOT READY (http://127.0.0.1:8181/mcp): fake reason"; exit "${FAKE_PROBE_RC:-0}" ;;
  *ANTHROPIC_BASE_URL*) exit 0 ;;
  *opencode.json*) echo "anthropic/claude-x"; exit 0 ;;
  *"bash -lc"*) echo "LAUNCHED" >> "$FAKE_LOG"; exit 0 ;;
esac
exit 0
"""


@pytest.fixture
def cli(tmp_path):
    if not shutil.which("bash"):
        pytest.skip("bash required")
    work = tmp_path / "dm"
    work.mkdir()
    shutil.copy(ROOT / "darkmoon.sh", work / "darkmoon.sh")
    (work / "docker-compose.yml").write_text("services: {}\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    docker = bindir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(0o755)
    log = tmp_path / "docker.log"

    def run(args, probe_rc, extra_env=None):
        log.write_text("")
        env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", FAKE_LOG=str(log),
                   FAKE_PROBE_RC=str(probe_rc), **(extra_env or {}))
        env.pop("DARKMOON_MCP_READY_TIMEOUT", None)
        env.update(extra_env or {})
        p = subprocess.run(["bash", "./darkmoon.sh", *args], cwd=work, env=env, capture_output=True, text=True,
                           timeout=60, stdin=subprocess.DEVNULL)
        return p, log.read_text()
    return run


@pytest.mark.parametrize("args", [["scan http://172.20.0.2"], [], ["-s", "ses_123"]])
def test_not_ready_mcp_refuses_the_campaign_without_launching_opencode(cli, args):
    p, calls = cli(args, probe_rc=3)
    assert p.returncode == 3
    assert "MCP is not ready" in p.stderr and "no model call" in p.stderr and "fake reason" in p.stderr
    assert "LAUNCHED" not in calls and "bash -lc" not in calls       # no TUI, no `opencode run`
    assert "restart" not in calls and " stop" not in calls and " down" not in calls   # container untouched


@pytest.mark.parametrize("args,expect", [(["scan http://172.20.0.2"], "run"), ([], None)])
def test_ready_mcp_launches_as_before(cli, args, expect):
    p, calls = cli(args, probe_rc=0)
    assert p.returncode == 0, p.stderr
    assert "LAUNCHED" in calls
    assert calls.index("mcp_readiness") < calls.index("bash -lc")    # probed before the launch
    if expect:
        assert 'exec "$app" run' in calls


def test_help_is_not_gated(cli):
    p, calls = cli(["--help"], probe_rc=3)
    assert p.returncode == 0 and "mcp_readiness" not in calls and "LAUNCHED" in calls


def test_image_without_probe_keeps_the_old_behaviour(cli):
    p, calls = cli(["scan http://172.20.0.2"], probe_rc=1)
    assert p.returncode == 0 and "probe unavailable" in p.stderr and "LAUNCHED" in calls


def test_timeout_override_is_passed_to_the_probe(cli):
    p, calls = cli(["scan http://172.20.0.2"], probe_rc=0, extra_env={"DARKMOON_MCP_READY_TIMEOUT": "7"})
    probe = next(line for line in calls.splitlines() if "mcp_readiness" in line)
    assert "-e DARKMOON_MCP_READY_TIMEOUT=7" in probe
