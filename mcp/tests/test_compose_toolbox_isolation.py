"""The toolbox container (service `darkmoon`) runs the commands chosen by the agents.

It must not receive the host Docker socket (a mounted socket is root on the host) nor
the operator's kubeconfig by default. The kubeconfig is opt-in through
docker-compose.kube.yml, read-only. The MCP server (service `opencode`) keeps the socket:
it is how it reaches the toolbox.
"""
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
BASE_FILES = ["docker-compose.yml", "docker-compose-dev.yml"]


def _volumes(compose: dict, service: str) -> list[str]:
    return [str(v) for v in (compose["services"][service].get("volumes") or [])]


@pytest.mark.parametrize("name", BASE_FILES)
def test_toolbox_has_no_host_docker_socket(name):
    compose = yaml.safe_load((ROOT / name).read_text())
    assert not [v for v in _volumes(compose, "darkmoon") if "docker.sock" in v]


@pytest.mark.parametrize("name", BASE_FILES)
def test_toolbox_has_no_kubeconfig_by_default(name):
    compose = yaml.safe_load((ROOT / name).read_text())
    assert not [v for v in _volumes(compose, "darkmoon") if ".kube" in v]


@pytest.mark.parametrize("name", BASE_FILES)
def test_mcp_service_still_reaches_the_toolbox(name):
    compose = yaml.safe_load((ROOT / name).read_text())
    assert any(v.startswith("/var/run/docker.sock:") for v in _volumes(compose, "opencode"))


def test_kube_overlay_is_read_only_and_toolbox_only():
    overlay = yaml.safe_load((ROOT / "docker-compose.kube.yml").read_text())
    assert set(overlay["services"]) == {"darkmoon"}
    vols = _volumes(overlay, "darkmoon")
    assert vols == ["~/.kube:/root/.kube:ro"]


def test_installer_mounts_kubeconfig_only_on_request():
    script = (ROOT / "install.sh").read_text()
    assert 'DARKMOON_KUBECONFIG:-0}" = "1"' in script
    assert "-f docker-compose.kube.yml" in script
