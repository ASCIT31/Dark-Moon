"""Privacy before the model (release closure, priority 1) — same file in Pro and Community. The shipped "plugin" list
lived only in ~/.config/opencode/opencode.json, where OpenCode 1.19.6 lets the "plugin" key of a user opencode.jsonc of
the SAME directory replace it (config.ts loadGlobal: plain mergeDeep): the privacy plugin was then not loaded and the
launch prompt reached the model untokenised. The two essential plugins are now ALSO declared in OpenCode's managed
configuration (/etc/opencode/opencode.json, merged last and additively), which no user or project configuration can
remove. The launcher refuses, before any model call, the launches where OpenCode runs without plugins whatever the
configuration says (--pure / OPENCODE_PURE, plugin file missing or unreadable), unless privacy is switched off on
purpose. The effect itself is qualified on the real OpenCode binary (see the lot's runtime results), not here."""
import json
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANAGED = ROOT / "conf" / "opencode-managed.json"
ESSENTIAL = ("darkmoon-privacy.ts", "darkmoon-run-context.ts")


def test_managed_configuration_declares_the_two_essential_plugins():
    cfg = json.loads(MANAGED.read_text())
    assert [p.rsplit("/", 1)[-1] for p in cfg["plugin"]] == list(ESSENTIAL)
    assert all(p.startswith("file:///opt/darkmoon/plugins/") for p in cfg["plugin"])
    assert all((ROOT / "conf" / "plugins" / name).is_file() for name in ESSENTIAL)
    assert set(cfg) <= {"$schema", "plugin"}                       # nothing else is forced on the user's configuration


def test_managed_plugins_use_the_same_urls_as_opencode_json():
    """OpenCode de-duplicates plugins on the exact file URL: same URLs = each plugin is loaded once."""
    listed = re.search(r'"plugin": \[("file://[^\]]*)\]', (ROOT / "conf" / "apply-settings.sh").read_text()).group(1)
    assert set(json.loads(MANAGED.read_text())["plugin"]) <= set(json.loads("[" + listed + "]"))


def test_image_installs_it_where_opencode_reads_managed_settings():
    docker = (ROOT / "Dockerfile.opencode").read_text()
    assert "COPY conf/opencode-managed.json /etc/opencode/opencode.json" in docker
    assert docker.index("COPY conf/plugins/ /opt/darkmoon/plugins/") < docker.index("COPY conf/opencode-managed.json")


# ------------------------------------------------------------------------------------------------ launcher gate

FAKE_DOCKER = r'''#!/usr/bin/env bash
# compose version | compose exec [-it|-T] [-e K=V]... opencode bash -c|-lc <script> [args...]
[ "$1 $2" = "compose version" ] && exit 0
case "$1" in inspect) case "$*" in *State.Status*) echo running;; *) echo "";; esac; exit 0;; logs) exit 0;; exec) exit 0;; esac
shift 2; envs=()
while [ $# -gt 0 ]; do case "$1" in -T|-it) shift;; -e) envs+=("$2"); shift 2;; *) break;; esac; done
shift                                    # service
[ "$1" = bash ] || exit 0
script="$3"; shift 3
case "$script" in
  *darkmoon-privacy.ts*) script="${script//\/etc\/opencode\/opencode.json/$FAKE_ROOT/managed.json}"
                         script="${script//\/opt\/darkmoon\/plugins\/darkmoon-privacy.ts/$FAKE_ROOT/darkmoon-privacy.ts}"
                         exec env -i PATH="$PATH" $(cat "$FAKE_ROOT/container.env") "${envs[@]}" bash -c "$script" ;;
  *mcp_readiness*) exit 0 ;;
  *'exec "$1"'*|*'exec "$app"'*) echo "LAUNCHED $*"; exit 0 ;;
  *) exit 0 ;;
esac
'''


@pytest.fixture
def launcher(tmp_path):
    bindir, root = tmp_path / "bin", tmp_path / "container"
    bindir.mkdir(); root.mkdir()
    fake = bindir / "docker"
    fake.write_text(FAKE_DOCKER)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    (root / "managed.json").write_text(MANAGED.read_text())
    (root / "darkmoon-privacy.ts").write_text("// plugin\n")
    (root / "container.env").write_text("")

    def run(*args, env=""):
        (root / "container.env").write_text(env)
        return subprocess.run(["bash", str(ROOT / "darkmoon.sh"), *args], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                              env={"PATH": f"{bindir}:/usr/bin:/bin", "FAKE_ROOT": str(root), "HOME": str(tmp_path)}, timeout=60)
    run.root = root
    return run


def refused(r):
    return r.returncode == 3 and "LAUNCHED" not in r.stdout and "Prompt privacy cannot be guaranteed" in r.stderr


def test_gate_serves_a_standard_launch(launcher):
    for args in (["scan TARGET: https://a.example"], [], ["-s", "ses_x", "resume"]):
        r = launcher(*args)
        assert r.returncode == 0 and "LAUNCHED" in r.stdout, (args, r.stdout, r.stderr)


@pytest.mark.parametrize("args,env", [(["--pure"], ""), (["a prompt", "--pure"], ""), (["a prompt"], "OPENCODE_PURE=1"),
                                      (["a prompt"], "OPENCODE_PURE=true")])
def test_gate_refuses_a_launch_without_plugins_before_the_model(launcher, args, env):
    r = launcher(*args, env=env)
    assert refused(r) and ("--pure" in r.stderr or "OPENCODE_PURE" in r.stderr), (r.stdout, r.stderr)


def test_gate_refuses_a_missing_plugin_file_but_serves_an_older_image(launcher):
    """An image older than the managed declaration keeps working (rollback); a plugin file OpenCode cannot read is refused."""
    (launcher.root / "managed.json").unlink()
    r = launcher("a prompt")
    assert r.returncode == 0 and "LAUNCHED" in r.stdout, (r.stdout, r.stderr)
    (launcher.root / "darkmoon-privacy.ts").unlink()
    r = launcher("a prompt")
    assert refused(r) and "missing or unreadable" in r.stderr


@pytest.mark.parametrize("env", ["DARKMOON_PROMPT_TOKENIZE=0", "DARKMOON_PRIVACY=off", "DARKMOON_PRIVACY=0", "DARKMOON_PROMPT_TOKENIZE=OFF"])
def test_gate_serves_the_documented_off_modes_whatever_the_rest(launcher, env):
    (launcher.root / "managed.json").unlink()
    r = launcher("a prompt", "--pure", env=env + "\nOPENCODE_PURE=1")
    assert r.returncode == 0 and "LAUNCHED" in r.stdout, (r.stdout, r.stderr)


def test_gate_does_not_run_for_help_and_version(launcher):
    (launcher.root / "managed.json").unlink()
    for flag in ("--help", "--version"):
        assert launcher(flag).returncode == 0
