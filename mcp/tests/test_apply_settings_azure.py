"""Native Azure mode of apply-settings.sh: opencode's built-in "azure" provider (@ai-sdk/azure).

A user report (Azure AI Foundry): a Foundry deployment declared as the local / custom-URL provider went through the
generic OpenAI-compatible adapter, which sends max_tokens; OpenAI reasoning deployments reject it (« Unsupported
parameter: 'max_tokens' ... Use 'max_completion_tokens' »). opencode's native azure provider uses the Responses API
(validated end to end on a real Foundry resource with GPT, Kimi and Grok deployments, same opencode build as this
image). These tests run the real script with its /root paths redirected to a temporary directory.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "conf" / "apply-settings.sh"
KEY = "k-secret-value-never-written"


SVC_BASE = "https://my-kimi-resource.services.ai.azure.com/openai/v1"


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
        cfg = json.loads(raw)
        if "azure" in cfg.get("provider", {}):
            assert KEY not in raw                 # Azure mode: the key is referenced through {env:...}, never written
        return cfg, p.stdout + p.stderr

    yield run
    shutil.rmtree(tmp_path / "cfg", ignore_errors=True)


def local(url, model="gpt-5-mini", **extra):
    return {"OPENCODE_LOCAL_MODE": "true", "OPENCODE_LOCAL_PROVIDER_ID": "local",
            "OPENCODE_LOCAL_PROVIDER_NAME": "Local model", "OPENCODE_LOCAL_BASE_URL": url,
            "OPENCODE_LOCAL_MODEL": model, "OPENCODE_LOCAL_API_KEY": KEY, **extra}


def assert_azure(cfg, resource, model, key_env, base_url=None):
    assert set(cfg["provider"]) == {"azure"}
    prov = cfg["provider"]["azure"]
    assert "npm" not in prov                      # opencode's built-in provider, nothing to resolve
    target = {"baseURL": base_url} if base_url else {"resourceName": resource}
    assert prov["options"] == {**target, "apiKey": "{env:%s}" % key_env}
    assert list(prov["models"]) == [model]
    assert cfg["model"] == cfg["small_model"] == f"azure/{model}"
    for name, agent in cfg["agent"].items():
        if "model" in agent:
            assert agent["model"] == f"azure/{model}", name


def test_explicit_azure_mode(run_settings):
    cfg, out = run_settings(AZURE_RESOURCE_NAME="my-foundry", AZURE_API_KEY=KEY, AZURE_MODEL="gpt-5-mini")
    assert_azure(cfg, "my-foundry", "gpt-5-mini", "AZURE_API_KEY")
    assert "options" not in cfg["provider"]["azure"]["models"]["gpt-5-mini"]   # Responses API by default
    assert "native" in out


def test_completion_urls_option(run_settings):
    cfg, out = run_settings(AZURE_RESOURCE_NAME="my-foundry", AZURE_API_KEY=KEY, AZURE_MODEL="Kimi-K3.1-Pro",
                            AZURE_USE_COMPLETION_URLS="true")
    assert cfg["provider"]["azure"]["models"]["Kimi-K3.1-Pro"]["options"] == {"useCompletionUrls": True}
    assert "chat/completions" in out


@pytest.mark.parametrize("url,base", [
    ("https://my-foundry.openai.azure.com/openai/v1", None),
    ("https://my-foundry.services.ai.azure.com/openai/v1", "https://my-foundry.services.ai.azure.com/openai/v1"),
    ("https://MY-FOUNDRY.cognitiveservices.azure.com/openai/v1/", "https://my-foundry.cognitiveservices.azure.com/openai/v1"),
    ("https://my-foundry.services.ai.azure.com/api/projects/p1", "https://my-foundry.services.ai.azure.com/openai/v1")])
def test_local_azure_url_becomes_native_azure(run_settings, url, base):
    """An existing .opencode.env (custom URL on Azure) works after an update, with no edit, and its host is kept: a
    .services.ai / .cognitiveservices URL is not turned into <resource>.openai.azure.com."""
    cfg, out = run_settings(**local(url))
    assert_azure(cfg, "my-foundry", "gpt-5-mini", "OPENCODE_LOCAL_API_KEY", base_url=base)
    assert "Azure resource endpoint" in out


def test_explicit_key_wins_in_the_local_switch(run_settings):
    cfg, _ = run_settings(**local("https://my-foundry.openai.azure.com/openai/v1"), AZURE_API_KEY=KEY)
    assert cfg["provider"]["azure"]["options"]["apiKey"] == "{env:AZURE_API_KEY}"


def test_opt_out_keeps_the_generic_adapter(run_settings):
    cfg, _ = run_settings(**local("https://my-foundry.openai.azure.com/openai/v1"), OPENCODE_LOCAL_AZURE_NATIVE="false")
    assert cfg["provider"]["local"]["npm"] == "@ai-sdk/openai-compatible"
    assert cfg["model"] == "local/gpt-5-mini"


@pytest.mark.parametrize("url", ["https://my-foundry.openai.azure.com.attacker.example/v1",
                                 "https://openai.azure.com/v1", "http://127.0.0.1:11434/v1",
                                 "https://llm.example.com/v1", "https://x.azure-api.net/openai/v1"])
def test_other_urls_stay_local(run_settings, url):
    cfg, _ = run_settings(**local(url))
    assert "local" in cfg["provider"]
    assert cfg["model"] == "local/gpt-5-mini"


def test_explicit_azure_wins_over_local(run_settings):
    cfg, _ = run_settings(**local("http://10.0.0.5:8080/v1", model="qwen"),
                          AZURE_RESOURCE_NAME="my-foundry", AZURE_API_KEY=KEY, AZURE_MODEL="gpt-5-mini")
    assert_azure(cfg, "my-foundry", "gpt-5-mini", "AZURE_API_KEY")


@pytest.mark.parametrize("env", [{"AZURE_RESOURCE_NAME": 'my"x', "AZURE_MODEL": "gpt-5-mini"},
                                 {"AZURE_RESOURCE_NAME": "my-foundry", "AZURE_MODEL": 'm","x":"y'},
                                 {"AZURE_RESOURCE_NAME": "my foundry", "AZURE_MODEL": "gpt-5-mini"}])
def test_unsafe_names_are_refused(run_settings, env):
    cfg, out = run_settings(AZURE_API_KEY=KEY, **env)
    assert "azure" not in cfg.get("provider", {})
    assert "must be plain names" in out


def test_azure_model_with_dots_is_accepted(run_settings):
    cfg, _ = run_settings(AZURE_RESOURCE_NAME="my-foundry", AZURE_API_KEY=KEY, AZURE_MODEL="DeepSeek-V4.1-Flash")
    assert cfg["model"] == "azure/DeepSeek-V4.1-Flash"


# ---- AZURE_BASE_URL: the endpoint host actually called ------------------------------------------------------------
SVC = "https://my-kimi-resource.services.ai.azure.com/openai/v1"


def azure(**extra):
    return {"AZURE_RESOURCE_NAME": "my-kimi-resource", "AZURE_API_KEY": KEY, "AZURE_MODEL": "Kimi-K2-Thinking", **extra}


@pytest.mark.parametrize("value,base", [
    ("https://my-kimi-resource.services.ai.azure.com/openai/v1", SVC),
    ("https://my-kimi-resource.services.ai.azure.com/openai/v1/", SVC),
    ("https://my-kimi-resource.services.ai.azure.com/openai", SVC),
    ("https://my-kimi-resource.services.ai.azure.com", SVC),
    ("  HTTPS://MY-KIMI-RESOURCE.Services.AI.Azure.com:443/  ", SVC),
    ("https://my-kimi-resource.services.ai.azure.com/api/projects/my-project", SVC),
    ("https://my-kimi-resource.cognitiveservices.azure.com/openai/v1",
     "https://my-kimi-resource.cognitiveservices.azure.com/openai/v1")])
def test_base_url_replaces_the_resource_name(run_settings, value, base):
    cfg, out = run_settings(**azure(AZURE_BASE_URL=value))
    assert_azure(cfg, "my-kimi-resource", "Kimi-K2-Thinking", "AZURE_API_KEY", base_url=base)
    assert "openai.azure.com" not in json.dumps(cfg["provider"])
    assert base in out


def test_base_url_with_chat_completions(run_settings):
    cfg, _ = run_settings(**azure(AZURE_BASE_URL=SVC, AZURE_USE_COMPLETION_URLS="true"))
    assert cfg["provider"]["azure"]["options"]["baseURL"] == SVC
    assert cfg["provider"]["azure"]["models"]["Kimi-K2-Thinking"]["options"] == {"useCompletionUrls": True}


def test_base_url_alone_is_enough(run_settings):
    """A .opencode.env with the endpoint and no resource name (written by hand) still works."""
    env = azure(AZURE_BASE_URL=SVC); del env["AZURE_RESOURCE_NAME"]
    cfg, _ = run_settings(**env)
    assert_azure(cfg, "my-kimi-resource", "Kimi-K2-Thinking", "AZURE_API_KEY", base_url=SVC)


def test_base_url_on_the_openai_host_is_the_resource_name(run_settings):
    """<resource>.openai.azure.com is what the resource name already gives: same provider block as without it."""
    cfg, _ = run_settings(**azure(AZURE_BASE_URL="https://my-kimi-resource.openai.azure.com/openai/v1"))
    assert_azure(cfg, "my-kimi-resource", "Kimi-K2-Thinking", "AZURE_API_KEY")


def test_base_url_wins_over_a_local_azure_url(run_settings):
    cfg, _ = run_settings(**local("https://my-foundry.openai.azure.com/openai/v1"),
                          AZURE_BASE_URL="https://my-foundry.services.ai.azure.com/")
    assert_azure(cfg, "my-foundry", "gpt-5-mini", "OPENCODE_LOCAL_API_KEY",
                 base_url="https://my-foundry.services.ai.azure.com/openai/v1")


@pytest.mark.parametrize("value", [
    "http://my-kimi-resource.services.ai.azure.com/openai/v1",                 # not https
    "https://my-kimi-resource.services.ai.azure.com.attacker.example/openai",  # look-alike host
    "https://attacker.example/openai/v1", "https://169.254.169.254/openai/v1", "https://localhost/openai/v1",
    "https://a.b.services.ai.azure.com/openai/v1", "https://services.ai.azure.com/openai/v1",
    "https://user@my-kimi-resource.services.ai.azure.com/openai/v1",           # user info
    "https://my-kimi-resource.services.ai.azure.com:8443/openai/v1",           # port
    "https://my-kimi-resource.services.ai.azure.com/openai/v1\nAZURE_MODEL=x",  # control character
    "https://r\u00e9serv\u00e9.services.ai.azure.com"])                          # non-ASCII
def test_refused_base_url_falls_back_to_the_resource_name(run_settings, value):
    cfg, out = run_settings(**azure(AZURE_BASE_URL=value))
    assert_azure(cfg, "my-kimi-resource", "Kimi-K2-Thinking", "AZURE_API_KEY")   # exactly as without the variable
    assert "AZURE_BASE_URL is not an accepted Azure endpoint" in out


@pytest.mark.parametrize("value,base", [
    ("https://my-kimi-resource.services.ai.azure.com/openai/deployments/Kimi-K2-Thinking/chat/completions?api-version=2024-10-21", SVC_BASE),
    ("https://my-kimi-resource.services.ai.azure.com/models/chat/completions?api-version=2024-05-01-preview", SVC_BASE),
    ("https://my-kimi-resource.services.ai.azure.com/openai/v1/responses", SVC_BASE),
    ("my-kimi-resource.services.ai.azure.com", SVC_BASE),
    ("MY-KIMI-RESOURCE.SERVICES.AI.AZURE.COM:443/", SVC_BASE),
    ('https://my-kimi-resource.services.ai.azure.com/openai","apiKey":"x', SVC_BASE),   # path ignored: no JSON injection
    ("my-kimi-resource", None)])                                                       # name alone: the default host
def test_tolerant_base_url_keeps_the_host_only(run_settings, value, base):
    """Any address the portal shows (Target URI, host alone, capitals, :443) keeps its host only."""
    cfg, out = run_settings(**azure(AZURE_BASE_URL=value))
    assert_azure(cfg, "my-kimi-resource", "Kimi-K2-Thinking", "AZURE_API_KEY", base_url=base)
    assert "not an accepted Azure endpoint" not in out


@pytest.mark.parametrize("env", [azure(), azure(AZURE_USE_COMPLETION_URLS="true"),
                                 local("https://my-foundry.openai.azure.com/openai/v1")])
def test_without_base_url_nothing_changes(run_settings, env):
    """No AZURE_BASE_URL (or an empty one): byte-identical opencode.json, resourceName as before."""
    cfg_a, _ = run_settings(**env)
    cfg_b, _ = run_settings(**env, AZURE_BASE_URL="")
    assert cfg_a == cfg_b
    assert "baseURL" not in cfg_a["provider"]["azure"]["options"]


@pytest.mark.parametrize("url", ["https://attacker.openai.azure.com@my-foundry.services.ai.azure.com/openai/v1",
                                 "https://evil.example?x=.openai.azure.com", "https://evil.example#.services.ai.azure.com"])
def test_local_url_user_name_or_query_is_not_azure(run_settings, url):
    """The host a client contacts decides: a user name, a query or a fragment never names the Azure resource."""
    cfg, out = run_settings(**local(url))
    assert "azure" not in cfg.get("provider", {})
    assert "Azure resource endpoint" not in out
