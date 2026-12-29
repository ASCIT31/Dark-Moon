"""Values written into opencode.json are JSON-escaped (custom URL, provider id and name, model ids).

apply-settings.sh builds opencode.json with a heredoc. A quote, a backslash or a line break in .opencode.env used to
break the file (opencode then fails to start), and a crafted base URL could add keys next to "baseURL". These tests
run the real script with its /root paths redirected to a temporary directory: the file must stay valid JSON, the
value must be kept as written (control characters other than tab / CR / LF dropped), and no key may be added.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "conf" / "apply-settings.sh"

LOCAL = {"OPENCODE_LOCAL_MODE": "true", "OPENCODE_LOCAL_PROVIDER_ID": "local",
         "OPENCODE_LOCAL_PROVIDER_NAME": "Local model", "OPENCODE_LOCAL_BASE_URL": "https://llm.example.com/v1",
         "OPENCODE_LOCAL_MODEL": "gpt-test", "OPENCODE_LOCAL_API_KEY": "k-test"}


@pytest.fixture
def run_settings(tmp_path):
    script = SCRIPT.read_text().replace("/root/.config/opencode", str(tmp_path / "cfg")) \
                               .replace("/root/.local/share/opencode", str(tmp_path / "share"))
    s = tmp_path / "apply-settings.sh"
    s.write_text(script)

    def run(**env):
        full = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "DARKMOON_MCP_TRANSPORT": "stdio", **env}
        p = subprocess.run(["bash", str(s)], env=full, capture_output=True, text=True, timeout=60)
        assert p.returncode == 0, p.stdout + p.stderr
        raw = (tmp_path / "cfg" / "opencode.json").read_text()
        return json.loads(raw)   # raises if the file is not valid JSON

    yield run
    shutil.rmtree(tmp_path / "cfg", ignore_errors=True)


@pytest.mark.parametrize("url", [
    'https://h.example.test/v1", "headers": {"x": "y"}, "z": "',   # key injection attempt
    "https://h.example.test/v1\\",                                   # trailing backslash
    'https://h.example.test/v1\n"x": 1',                             # line break
    "https://h.example.test/v1?a=1&b=\"2\"",
])
def test_custom_url_is_escaped(run_settings, url):
    cfg = run_settings(**{**LOCAL, "OPENCODE_LOCAL_BASE_URL": url})
    opts = cfg["provider"]["local"]["options"]
    assert set(opts) == {"baseURL", "apiKey"}          # nothing added next to baseURL
    assert opts["baseURL"] == url


def test_provider_name_and_model_are_escaped(run_settings):
    name, model = 'My "LLM" \\ local\tbox', 'm"x\\y'
    cfg = run_settings(**{**LOCAL, "OPENCODE_LOCAL_PROVIDER_NAME": name, "OPENCODE_LOCAL_MODEL": model})
    prov = cfg["provider"]["local"]
    assert prov["name"] == name
    assert list(prov["models"]) == [model] and prov["models"][model]["name"] == model
    assert cfg["model"] == f"local/{model}"
    assert cfg["agent"]["pentest"]["model"] == f"local/{model}"


def test_control_characters_are_dropped(run_settings):
    cfg = run_settings(**{**LOCAL, "OPENCODE_LOCAL_PROVIDER_NAME": "a\x01b\x1bc\x7fd"})
    assert cfg["provider"]["local"]["name"] == "abcd"


def test_anthropic_model_is_escaped(run_settings):
    m = 'c"}, "x": {"'
    cfg = run_settings(ANTHROPIC_BASE_URL="https://llm.example.test", ANTHROPIC_API_KEY="k", ANTHROPIC_MODEL=m)
    assert list(cfg["provider"]["anthropic"]["models"]) == [m]
    assert cfg["model"] == f"anthropic/{m}" and cfg["small_model"] == f"anthropic/{m}"


def test_plain_values_unchanged(run_settings):
    cfg = run_settings(**{**LOCAL, "OPENCODE_LOCAL_BASE_URL": "http://10.0.0.5:11434/v1",
                          "OPENCODE_LOCAL_MODEL": "llama3.1:70b", "OPENCODE_LOCAL_PROVIDER_NAME": "Ollama LAN"})
    prov = cfg["provider"]["local"]
    assert prov["options"]["baseURL"] == "http://10.0.0.5:11434/v1"
    assert prov["name"] == "Ollama LAN" and cfg["model"] == "local/llama3.1:70b"
