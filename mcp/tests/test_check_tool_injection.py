"""darkmoon_check_tool: the tool name is data, never shell text. Before the fix « which {name} » and
« {name} --version » ran through bash -c, so check_tool("x; id") executed « id » in the toolbox (any agent holding the
darkmoon_* tools). Refusal tests use a fake client: nothing is executed."""
import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.docker_client import DarkmoonDockerClient, is_tool_name  # noqa: E402
from src.tools.core.health import HealthChecker  # noqa: E402

INJECTIONS = ["x; id", "x && id", "x|id", "$(id)", "`id`", "x\nid", "-rf", "../../bin/sh", "nuclei id", "", None,
              "a" * 65, ".hidden", "x>y", "x'y", 'x"y', "x*"]


class FakeClient:
    def __init__(self, available=True):
        self.calls, self.available = [], available

    def execute_command(self, command, timeout=None, **kw):
        self.calls.append(command)
        return SimpleNamespace(success=self.available, stdout="tool v1.2.3\n", stderr="")

    check_tool_available = DarkmoonDockerClient.check_tool_available


def test_tool_name_charset():
    for good in ("naabu", "nuclei", "testssl.sh", "esptool.py", "c++filt", "smbclient", "python3"):
        assert is_tool_name(good), good
    for bad in INJECTIONS:
        assert not is_tool_name(bad), bad


def test_injection_never_reaches_the_toolbox():
    for bad in INJECTIONS:
        fc = FakeClient()
        out = HealthChecker(fc).check_tool(bad)
        assert out["available"] is False and "error" in out, bad
        assert fc.calls == [], (bad, fc.calls)


def test_availability_and_version_are_argv_with_the_name_as_data():
    fc = FakeClient()
    out = HealthChecker(fc).check_tool("nuclei")
    assert out["available"] is True and out["version"] == "tool v1.2.3"
    assert all(isinstance(c, list) for c in fc.calls), fc.calls
    for c in fc.calls:
        assert c[:2] == ["bash", "-c"] and c[-1] == "nuclei" and "nuclei" not in c[2]


def test_version_probe_only_for_allow_listed_tools():
    fc = FakeClient()
    out = HealthChecker(fc).check_tool("reboot")   # exists on most systems, never allow-listed
    assert out["version"] is None and len(fc.calls) == 1  # availability only, the binary is never run


def test_check_tool_available_refuses_without_executing():
    fc = FakeClient()
    assert fc.check_tool_available("x; id") is False and fc.calls == []
