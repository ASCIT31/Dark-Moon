"""Azure AI Foundry / Azure OpenAI in install.sh (same option as Darkmoon Pro).

The installer offered three modes; an operator with a Kimi deployment in Azure AI Foundry typed « Azure AI Foundry » as a
cloud provider name and the installation wrote a provider that cannot work. apply-settings.sh already has a
native Azure mode (AZURE_RESOURCE_NAME / AZURE_MODEL / AZURE_API_KEY, test_apply_settings_azure.py): the installer now
writes it, from the endpoint exactly as the Azure portal shows it.

- the helper block of install.sh, sourced alone;
- the interactive menu replayed in a real terminal (the prompts read /dev/tty), with the operator's exact answers;
- the chain: .opencode.env written by the installer -> apply-settings.sh -> opencode.json on the native azure provider.
"""
import json
import os
import pty
import re
import select
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
INSTALL = (REPO / "install.sh").read_text(encoding="utf-8")
APPLY = REPO / "conf" / "apply-settings.sh"
PROJECT_ENDPOINT = "https://my-kimi-resource.services.ai.azure.com/api/projects/my-kimi-resource"
KEY = "k-secret-value-never-written"
SVC = "https://my-kimi-resource.services.ai.azure.com/openai/v1"


def _between(text, start, end):
    a = text.index(start)
    return text[a:text.index(end, a) + len(end)]


HELPERS = _between(INSTALL, "# >>> azure-provider-helpers", "# <<< azure-provider-helpers")


def helper(call, tmp_path):
    s = tmp_path / "h.sh"
    s.write_text("set -euo pipefail\n" + HELPERS + "\n" + call + "\n")
    return subprocess.run(["bash", str(s)], capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("value", [PROJECT_ENDPOINT, "https://my-kimi-resource.openai.azure.com/openai/v1/",
                                   "https://MY-KIMI-RESOURCE.cognitiveservices.azure.com/",
                                   "https://my-kimi-resource.services.ai.azure.com:443/models",
                                   " my-kimi-resource "])
def test_resource_from_what_the_portal_shows(value, tmp_path):
    r = helper(f"_dm_azure_resource '{value}'", tmp_path)
    assert r.returncode == 0 and r.stdout == "my-kimi-resource"


@pytest.mark.parametrize("value", ["https://x.openai.azure.com.attacker.example/v1", "https://openai.azure.com/v1",
                                   "https://a.b.openai.azure.com/", "https://llm.example.com/v1", "Azure AI Foundry",
                                   "http://127.0.0.1:11434/v1", ""])
def test_other_values_are_not_azure_resources(value, tmp_path):
    r = helper(f"_dm_azure_resource '{value}'", tmp_path)
    assert r.returncode == 0 and r.stdout == ""


@pytest.mark.parametrize("name,expected", [("Azure AI Foundry", 0), ("azure", 0), ("Foundry", 0), ("azure-openai", 0),
                                           ("anthropic", 1), ("openrouter", 1)])
def test_azure_names(name, expected, tmp_path):
    assert helper(f"_dm_is_azure_name '{name}'", tmp_path).returncode == expected


@pytest.mark.parametrize("name,expected", [("anthropic", 0), ("openai", 0), ("openrouter", 0), ("github-copilot", 0),
                                           ("amazon-bedrock", 0), ("x.ai_2", 0), ("Mistral AI", 1), ("", 1),
                                           ("open/router", 1), ("anthropic;id", 1)])
def test_provider_ids(name, expected, tmp_path):
    assert helper(f"_dm_valid_provider_id '{name}'", tmp_path).returncode == expected


def test_written_env(tmp_path):
    f = tmp_path / "oc.env"
    r = helper(f"_dm_write_azure_env '{f}' '{PROJECT_ENDPOINT}' kimi '{KEY}' false", tmp_path)
    assert r.returncode == 0, r.stderr
    env = dict(l.split("=", 1) for l in f.read_text().splitlines() if l and not l.startswith("#"))
    assert env == {"AZURE_RESOURCE_NAME": "my-kimi-resource", "AZURE_MODEL": "kimi", "AZURE_API_KEY": KEY,
                   "AZURE_BASE_URL": SVC}     # the host given (project endpoint) is the host called
    r = helper(f"_dm_write_azure_env '{f}' my-res Kimi-K2-Thinking '{KEY}' true", tmp_path)
    assert "AZURE_USE_COMPLETION_URLS=true" in f.read_text()


@pytest.mark.parametrize("endpoint,dep,key,msg", [
    ("https://llm.example.com/v1", "kimi", KEY, "not accepted"),
    ("http://my-kimi-resource.services.ai.azure.com", "kimi", KEY, "not accepted"),
    ("https://user@my-kimi-resource.services.ai.azure.com", "kimi", KEY, "not accepted"),
    ("https://my-kimi-resource.services.ai.azure.com:8443", "kimi", KEY, "not accepted"),
    (PROJECT_ENDPOINT, "my deployment", KEY, "Invalid deployment name"),
    (PROJECT_ENDPOINT, 'd","x":"y', KEY, "Invalid deployment name"),
    (PROJECT_ENDPOINT, "kimi", 'a"b', "API key"),
    (PROJECT_ENDPOINT, "kimi", "", "API key"),
])
def test_refused_values_write_nothing(endpoint, dep, key, msg, tmp_path):
    f = tmp_path / "oc.env"
    r = helper(f"_dm_write_azure_env '{f}' '{endpoint}' '{dep}' '{key}' false", tmp_path)
    assert r.returncode == 1 and msg in r.stderr
    assert not f.exists()


# --- the menu, in a real terminal ------------------------------------------------------------------------------------
FORM = _between(INSTALL, 'echo -e "  ${CYAN}[1]${RESET}', "fi # end PROVIDER_TYPE")
MENU = ""


def run_form(tmp_path, answers):
    """Run the provider menu of install.sh in a pseudo-terminal, typing each answer when a prompt is waiting."""
    script = tmp_path / "form.sh"
    script.write_text("set -euo pipefail\nRED= GREEN= YELLOW= CYAN= BLUE= BOLD= MAGENTA= RESET=\n"
                      f"SCRIPT_DIR='{tmp_path}'\nOPENCODE_ENV_FILE=.opencode.env\n"
                      + HELPERS + "\n" + MENU + "\n" + FORM + "\n")
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("bash", ["bash", str(script)])
    out, pending, deadline = b"", list(answers), time.time() + 60
    while time.time() < deadline:
        r, _, _ = select.select([fd], [], [], 0.5)
        if r:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            # a prompt ends with ": " and waits for a line
            if pending and re.search(rb": \s*$", out.rstrip(b"\r\n") + b" ") and out.endswith(b": "):
                os.write(fd, (pending.pop(0) + "\n").encode())
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), out.decode(errors="replace"), pending


def read_env(tmp_path):
    f = tmp_path / ".opencode.env"
    return dict(l.split("=", 1) for l in f.read_text().splitlines() if l and not l.startswith("#"))


def test_azure_name_typed_as_cloud_provider_continues_with_azure(tmp_path):
    """The operator's exact answers: choice 1, « Azure AI Foundry », the project endpoint, « kimi », the key."""
    code, out, left = run_form(tmp_path, ["1", "Azure AI Foundry", PROJECT_ENDPOINT, "kimi", KEY])
    assert code == 0, out
    assert left == []
    assert "its own option" in out and "Invalid provider" not in out
    assert KEY not in out                                     # the key prompt does not echo
    assert read_env(tmp_path) == {"AZURE_RESOURCE_NAME": "my-kimi-resource", "AZURE_MODEL": "kimi",
                                  "AZURE_API_KEY": KEY, "AZURE_BASE_URL": SVC}


def test_choice_4_asks_again_for_an_unknown_endpoint(tmp_path):
    code, out, left = run_form(tmp_path, ["4", "https://llm.example.com/v1", "my-res", "bad name", "gpt-5", KEY])
    assert code == 0, out
    assert left == []
    assert "Not accepted: paste any address the portal shows" in out and "Letters, digits" in out
    assert read_env(tmp_path)["AZURE_RESOURCE_NAME"] == "my-res"


def test_cloud_providers_are_unchanged(tmp_path):
    code, out, left = run_form(tmp_path, ["1", "anthropic", "claude-opus-4-6", KEY])
    assert code == 0, out
    assert read_env(tmp_path) == {"OPENROUTER_PROVIDER": "anthropic", "OPENCODE_MODEL": "claude-opus-4-6",
                                  "OPENROUTER_API_KEY": KEY}


def test_a_display_name_is_asked_again(tmp_path):
    # « Mistral AI » would give the model « Mistral AI/... », unknown to opencode: refused at once, asked again
    code, out, left = run_form(tmp_path, ["1", "Mistral AI", "mistral", "mistral-large-latest", KEY])
    assert code == 0, out
    assert "Invalid provider name 'Mistral AI'" in out
    assert read_env(tmp_path) == {"OPENROUTER_PROVIDER": "mistral", "OPENCODE_MODEL": "mistral-large-latest",
                                  "OPENROUTER_API_KEY": KEY}


# --- the chain: the file the installer writes, read by apply-settings.sh -------------------------------------------
def test_installer_env_gives_the_native_azure_provider(tmp_path):
    code, out, _ = run_form(tmp_path, ["1", "Azure AI Foundry", PROJECT_ENDPOINT, "kimi", KEY])
    assert code == 0, out
    script = APPLY.read_text().replace("/root/.config/opencode", str(tmp_path / "cfg")) \
                              .replace("/root/.local/share/opencode", str(tmp_path / "share"))
    s = tmp_path / "apply-settings.sh"
    s.write_text(script)
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "DARKMOON_MCP_TRANSPORT": "stdio", **read_env(tmp_path)}
    p = subprocess.run(["bash", str(s)], env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    raw = (tmp_path / "cfg" / "opencode.json").read_text()
    assert KEY not in raw
    cfg = json.loads(raw)
    assert cfg["provider"] == {"azure": {"options": {"baseURL": SVC,
                                                     "apiKey": "{env:AZURE_API_KEY}"},
                                         "models": {"kimi": {"name": "kimi"}}}}
    assert cfg["model"] == "azure/kimi"
    shutil.rmtree(tmp_path / "cfg", ignore_errors=True)


def test_existing_azure_config_is_kept_on_reinstall():
    """A complete Azure .opencode.env skips the form on re-install, like the other modes."""
    block = _between(INSTALL, "SKIP_PROVIDER_FORM=false", 'if [ "${SKIP_PROVIDER_FORM}" = true ]; then')
    assert 'AZURE_RESOURCE_NAME:-}" ] && [ -n "${AZURE_MODEL:-}" ] && [ -n "${AZURE_API_KEY:-}"' in block


# Every address the Azure / Foundry portals show, typed as it is: the installer keeps its host only.
COG = "https://my-kimi-resource.cognitiveservices.azure.com/openai/v1"
PORTAL_FORMS = [
    (PROJECT_ENDPOINT, SVC),
    ("https://my-kimi-resource.services.ai.azure.com/api/projects/x", SVC),
    ("https://my-kimi-resource.services.ai.azure.com/openai/deployments/Kimi-K2-Thinking/chat/completions?api-version=2024-10-21", SVC),
    ("https://my-kimi-resource.services.ai.azure.com/models/chat/completions?api-version=2024-05-01-preview", SVC),
    ("https://my-kimi-resource.services.ai.azure.com/openai/v1/responses", SVC),
    ("https://MY-KIMI-RESOURCE.services.ai.azure.com", SVC),
    ("https://my-kimi-resource.services.ai.azure.com:443/models", SVC),
    ("my-kimi-resource.services.ai.azure.com", SVC),
    ("MY-KIMI-RESOURCE.SERVICES.AI.AZURE.COM/", SVC),
    ("https://my-kimi-resource.cognitiveservices.azure.com/", COG),
    ("my-kimi-resource.cognitiveservices.azure.com:443/openai/v1/chat/completions", COG),
    ("https://my-kimi-resource.openai.azure.com/openai/v1/", None),   # the resource name already gives this host
    ("my-kimi-resource.openai.azure.com", None),
    ("my-kimi-resource", None)]


@pytest.mark.parametrize("endpoint,base", PORTAL_FORMS)
def test_choice_4_keeps_the_host_typed(endpoint, base, tmp_path):
    """Interactive option [4]: a services.ai / cognitiveservices endpoint is the host called; a name / openai host as
    before."""
    code, out, left = run_form(tmp_path, ["4", endpoint, "Kimi-K2-Thinking", KEY])
    assert code == 0 and left == [], out
    env = read_env(tmp_path)
    assert env.get("AZURE_BASE_URL") == base
    assert (base or "https://my-kimi-resource.openai.azure.com/openai/v1") in out


SUMMARY = _between(INSTALL, "# Azure AI Foundry / Azure OpenAI: the endpoint actually called", "\nfi\n")


@pytest.mark.parametrize("lines,called", [
    ("AZURE_RESOURCE_NAME=my-kimi-resource\nAZURE_MODEL=k\nAZURE_BASE_URL=" + SVC, SVC),
    ("AZURE_RESOURCE_NAME=my-kimi-resource\nAZURE_MODEL=k", "https://my-kimi-resource.openai.azure.com/openai/v1"),
    ("OPENROUTER_PROVIDER=anthropic\nOPENCODE_MODEL=m", None)])
def test_end_of_install_shows_the_host_called_and_the_firewall_rule(lines, called, tmp_path):
    (tmp_path / ".opencode.env").write_text(lines + "\n")
    s = tmp_path / "s.sh"
    s.write_text("set -euo pipefail\nGREEN= YELLOW= RESET=\n" + f"SCRIPT_DIR='{tmp_path}'\nOPENCODE_ENV_FILE=.opencode.env\n"
                 + HELPERS + "\n" + SUMMARY)
    p = subprocess.run(["bash", str(s)], capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    if called:
        host = called.split("/")[2]
        assert f"Azure endpoint called: {called}" in p.stdout and f"allow {host}:443" in p.stdout
    else:
        assert p.stdout == ""




@pytest.mark.parametrize("endpoint,base", PORTAL_FORMS)
def test_the_host_given_is_kept(endpoint, base, tmp_path):
    f = tmp_path / ".opencode.env"
    r = helper(f"_dm_write_azure_env '{f}' '{endpoint}' Kimi-K2-Thinking '{KEY}' true", tmp_path)
    assert r.returncode == 0, r.stderr
    env = dict(l.split("=", 1) for l in f.read_text().splitlines() if l and not l.startswith("#"))
    assert env.get("AZURE_BASE_URL") == base
    assert env["AZURE_RESOURCE_NAME"] == "my-kimi-resource" and env["AZURE_USE_COMPLETION_URLS"] == "true"
    assert (base or "https://my-kimi-resource.openai.azure.com/openai/v1") in r.stdout
