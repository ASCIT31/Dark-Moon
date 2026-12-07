"""Community upgrade path: the workflows directory is a host bind mount seeded only when empty. An existing install
must still receive the workflows a newer image ships (ot_assess, ado_audit) — only MISSING files, never overwriting
a file already there (a customer's customisation stays)."""
import re
import subprocess
from pathlib import Path

ENTRY = Path(__file__).resolve().parents[2] / "conf" / "entrypoint-opencode.sh"


def _upgrade_block() -> str:
    text = ENTRY.read_text()
    m = re.search(r'(  for wf in "\$DEFAULT_WORKFLOWS"/\*\.py; do.*?\n  done\n)', text, re.S)
    assert m, "missing-workflow upgrade loop not found in the entrypoint"
    return m.group(1)


def test_missing_shipped_workflows_are_added_and_existing_ones_kept(tmp_path):
    default, wdir = tmp_path / "default", tmp_path / "workflows"
    default.mkdir(); wdir.mkdir()
    (default / "port_scan.py").write_text("shipped\n")
    (default / "ot_assess.py").write_text("new workflow\n")
    (wdir / "port_scan.py").write_text("CUSTOMISED\n")
    script = 'log(){ :; }\n' + _upgrade_block()
    subprocess.run(["bash", "-c", script], check=True,
                   env={"DEFAULT_WORKFLOWS": str(default), "WORKFLOWS_DIR": str(wdir), "PATH": "/usr/bin:/bin"})
    assert (wdir / "port_scan.py").read_text() == "CUSTOMISED\n"
    assert (wdir / "ot_assess.py").read_text() == "new workflow\n"


def _engine_block() -> str:
    m = re.search(r'(  for engine in list_workflows\.py base\.py __init__\.py; do.*?\n  done\n)', ENTRY.read_text(), re.S)
    assert m, "workflow engine refresh loop not found in the entrypoint"
    return m.group(1)


def test_engine_files_of_an_older_image_are_refreshed_after_backup_and_workflows_kept(tmp_path):
    """AN-09: the registry (run_workflow's OT gate) of an install seeded by an older image is replaced by the image's,
    after a backup; every workflow file (shipped-and-customised, user) is left as it is; a second start changes nothing."""
    default, wdir = tmp_path / "default", tmp_path / "workflows"
    default.mkdir(); wdir.mkdir()
    for name, body in (("list_workflows.py", "NEW ENGINE (gate)\n"), ("base.py", "base\n"), ("__init__.py", ""),
                       ("port_scan.py", "shipped\n")):
        (default / name).write_text(body)
    (wdir / "list_workflows.py").write_text("OLD ENGINE (no gate) + user edit\n")
    (wdir / "base.py").write_text("base\n")
    (wdir / "port_scan.py").write_text("CUSTOMISED\n")
    (wdir / "my_wf.py").write_text("USER WORKFLOW\n")
    script = 'log(){ :; }\nfatal(){ echo "$*" >&2; exit 1; }\n' + _engine_block()
    env = {"DEFAULT_WORKFLOWS": str(default), "WORKFLOWS_DIR": str(wdir), "PATH": "/usr/bin:/bin"}
    subprocess.run(["bash", "-c", script], check=True, env=env)
    assert (wdir / "list_workflows.py").read_text() == "NEW ENGINE (gate)\n"
    baks = sorted(wdir.glob("list_workflows.py.bak-*"))
    assert len(baks) == 1 and baks[0].read_text() == "OLD ENGINE (no gate) + user edit\n"
    assert (wdir / "port_scan.py").read_text() == "CUSTOMISED\n" and (wdir / "my_wf.py").read_text() == "USER WORKFLOW\n"
    assert not list(wdir.glob("base.py.bak-*")) and not list(wdir.glob("*.bak-*.py"))
    subprocess.run(["bash", "-c", script], check=True, env=env)
    assert len(list(wdir.glob("*.bak-*"))) == 1
