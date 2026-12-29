"""AZURE_BASE_URL rule (azure-base-url block of conf/apply-settings.sh, install.sh and darkmoon.sh): the same block in
the three scripts, checked against mcp/tests/azure_base_url_cases.tsv (the same cases as Darkmoon Pro)."""
import re
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = [REPO / "conf" / "apply-settings.sh", REPO / "install.sh", REPO / "darkmoon.sh"]


def block(path):
    m = re.search(r"^# >>> azure-base-url.*?^# <<< azure-base-url\n", path.read_text(), re.M | re.S)
    assert m, path
    return m.group(0)


def cases():
    for line in (REPO / "mcp" / "tests" / "azure_base_url_cases.tsv").read_text().splitlines():
        if line and not line.startswith("#"):
            inp, _, exp = line.partition("\t")
            inp = re.sub(r"\\u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), inp.replace("\\n", "\n"))
            yield inp, exp


CASES = list(cases())


def test_block_is_the_same_in_the_three_scripts():
    assert block(SCRIPTS[0]) == block(SCRIPTS[1]) == block(SCRIPTS[2])


def test_cases_cover_accepted_and_refused():
    assert sum(1 for _, e in CASES if e) >= 8 and sum(1 for _, e in CASES if not e) >= 15


@pytest.mark.parametrize("value,expected", CASES)
def test_rule(value, expected, tmp_path):
    s = tmp_path / "b.sh"
    s.write_text("set -euo pipefail\n" + block(SCRIPTS[0]) + '_dm_azure_base_url "$1"\n')
    p = subprocess.run(["bash", str(s), value], capture_output=True, text=True, timeout=30)
    assert p.returncode == 0 and p.stdout == expected, (p.stdout, p.stderr)
