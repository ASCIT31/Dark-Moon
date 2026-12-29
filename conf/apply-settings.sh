#!/usr/bin/env bash
set -euo pipefail

OPENCODE_CONFIG_DIR="/root/.config/opencode"
OPENCODE_CONFIG_FILE="$OPENCODE_CONFIG_DIR/opencode.json"

OPENCODE_AUTH_DIR="/root/.local/share/opencode"
OPENCODE_AUTH_FILE="$OPENCODE_AUTH_DIR/auth.json"

fail() { echo "❌ $*" >&2; exit 1; }
log()  { echo "[INIT] $*" >&2; }

#######################################
# Environment (injected by runtime via .opencode.env)
#######################################

# Cloud provider vars
OPENROUTER_PROVIDER="${OPENROUTER_PROVIDER:-}"
OPENROUTER_API_KEY="${OPENROUTER_API_KEY:-}"
OPENCODE_MODEL="${OPENCODE_MODEL:-}"

# Local provider vars
OPENCODE_LOCAL_MODE="${OPENCODE_LOCAL_MODE:-false}"
OPENCODE_LOCAL_PROVIDER_ID="${OPENCODE_LOCAL_PROVIDER_ID:-}"
OPENCODE_LOCAL_PROVIDER_NAME="${OPENCODE_LOCAL_PROVIDER_NAME:-Local model}"
OPENCODE_LOCAL_BASE_URL="${OPENCODE_LOCAL_BASE_URL:-}"
OPENCODE_LOCAL_MODEL="${OPENCODE_LOCAL_MODEL:-}"
OPENCODE_LOCAL_API_KEY="${OPENCODE_LOCAL_API_KEY:-}"
# AI SDK adapter of the local / custom provider. Default: the generic OpenAI-compatible adapter (chat/completions with
# max_tokens), right for Ollama, llama.cpp, vLLM, LiteLLM... OpenAI reasoning models reject max_tokens and need the
# OpenAI adapter (Responses API, max_output_tokens). Azure endpoints get the native Azure mode below without this
# setting; OPENCODE_LOCAL_NPM=@ai-sdk/openai remains for OpenAI's own API or an OpenAI-native proxy serving reasoning
# models through the custom-URL provider. Only adapters bundled in the opencode binary are accepted (nothing is fetched).
OPENCODE_LOCAL_NPM="${OPENCODE_LOCAL_NPM:-}"
# A local / custom URL on Azure (*.openai.azure.com, *.services.ai.azure.com, *.cognitiveservices.azure.com) is turned
# into the native Azure mode; OPENCODE_LOCAL_AZURE_NATIVE=false keeps it on the generic adapter.
OPENCODE_LOCAL_AZURE_NATIVE="${OPENCODE_LOCAL_AZURE_NATIVE:-true}"

# Azure AI Foundry / Azure OpenAI, native mode: opencode's built-in "azure" provider (@ai-sdk/azure, Responses API).
# AZURE_RESOURCE_NAME and AZURE_API_KEY are opencode's own variables; AZURE_MODEL is the deployment name.
# AZURE_USE_COMPLETION_URLS=true sends chat/completions instead, for a deployment that does not serve the Responses API.
AZURE_RESOURCE_NAME="${AZURE_RESOURCE_NAME:-}"
AZURE_API_KEY="${AZURE_API_KEY:-}"
AZURE_MODEL="${AZURE_MODEL:-}"
AZURE_USE_COMPLETION_URLS="${AZURE_USE_COMPLETION_URLS:-false}"
# AZURE_BASE_URL (optional): the endpoint host to call instead of <resource>.openai.azure.com, for example
# https://<resource>.services.ai.azure.com/openai/v1 when only that host is open (darkmoon azure endpoint <url>).
AZURE_BASE_URL="${AZURE_BASE_URL:-}"
AZURE_KEY_ENV="AZURE_API_KEY"

# >>> azure-base-url (same block in conf/apply-settings.sh, install.sh and darkmoon.sh; mcp/tests/test_azure_base_url_rule.py checks it)
# Host of the Azure AI Foundry / Azure OpenAI endpoint. From a resource name alone, @ai-sdk/azure only calls
# <resource>.openai.azure.com; a Foundry resource serves the same v1 API (Responses, chat/completions, api-key header)
# on <resource>.services.ai.azure.com and <resource>.cognitiveservices.azure.com, and a firewall may allow only one of
# them. AZURE_BASE_URL keeps that host. Tolerant: any address the Azure / Foundry portal shows is accepted (project
# endpoint, full Target URI with its path and ?api-version, trailing slash, :443, capitals, bare host without https://)
# and only its host is kept; a bare resource name gives today's default host, <resource>.openai.azure.com. Always
# printed as https://<resource>.<suffix>/openai/v1. Refused (prints nothing) only what could send the key elsewhere or
# in clear: a host that is not <resource>.(openai|services.ai|cognitiveservices).azure.com (look-alikes included),
# http:// or another scheme, a user name in the URL, a port other than 443, a non-ASCII or control character.
# LC_ALL=C: [a-z] means ASCII whatever the host locale.
_dm_azure_base_url(){  # <endpoint URL, host or resource name>
  local LC_ALL=C v="${1:-}" h r s bare=0
  v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
  [ -n "$v" ] || return 0
  case "$v" in *[![:graph:]]*|*\\*) return 0 ;; esac
  case "$v" in [Hh][Tt][Tt][Pp][Ss]://*) v="${v#*://}" ;; *://*) return 0 ;; *) bare=1 ;; esac
  h="${v%%[/?#]*}"
  [ "$h" = "$v" ] || bare=0
  case "$h" in ""|*@*) return 0 ;; esac
  h="${h,,}"; h="${h%:443}"; h="${h%.}"
  case "$h" in *:*) return 0 ;; esac
  # a resource name typed alone (no https://, no path): today's default host
  case "$h" in *.*) ;; *) [ "$bare" = 1 ] && h="${h}.openai.azure.com" ;; esac
  r="${h%%.*}"; s="${h#"$r".}"
  case "$s" in openai.azure.com|services.ai.azure.com|cognitiveservices.azure.com) ;; *) return 0 ;; esac
  [[ "$r" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 0
  printf 'https://%s.%s/openai/v1' "$r" "$s"
}
# The same from a local / custom URL (OPENCODE_LOCAL_BASE_URL): http:// or https://, a real host (never a bare name,
# so http://localhost:11434 stays a local server).
_dm_azure_host_base_url(){  # <url>
  local LC_ALL=C v="${1:-}"
  v="${v#"${v%%[![:space:]]*}"}"
  case "$v" in [Hh][Tt][Tt][Pp][Ss]://*|[Hh][Tt][Tt][Pp]://*) v="${v#*://}" ;; *) return 0 ;; esac
  v="${v%%[/?#]*}"
  case "$v" in *.*) _dm_azure_base_url "https://${v}" ;; esac
  return 0
}
# Endpoint the Azure provider calls with this .opencode.env, by the same rules as conf/apply-settings.sh (same name
# checks, same host test for a local / custom URL): AZURE_BASE_URL when accepted, else <resource>.openai.azure.com, and
# for a local / custom URL on Azure its own host when accepted, else <resource>.openai.azure.com. Nothing when no Azure
# provider is configured. Needs _dm_env_get (install.sh, darkmoon.sh); not called by apply-settings.sh.
_dm_azure_effective_url(){  # <.opencode.env>
  local LC_ALL=C f="$1" b res model lu h r n='^[A-Za-z0-9][A-Za-z0-9._:-]*$'
  b="$(_dm_azure_base_url "$(_dm_env_get "$f" AZURE_BASE_URL)")"
  res="$(_dm_env_get "$f" AZURE_RESOURCE_NAME)"; model="$(_dm_env_get "$f" AZURE_MODEL)"
  if [ -n "$model" ] && { [ -n "$b" ] || [ -n "$res" ]; }; then
    [[ "$model" =~ $n ]] || return 0
    if [ -n "$b" ]; then printf '%s' "$b"
    elif [[ "$res" =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]]; then printf 'https://%s.openai.azure.com/openai/v1' "$res"; fi
  elif [ "$(_dm_env_get "$f" OPENCODE_LOCAL_MODE)" = true ] && [ "$(_dm_env_get "$f" OPENCODE_LOCAL_AZURE_NATIVE)" != false ] && \
       [[ "$(_dm_env_get "$f" OPENCODE_LOCAL_MODEL)" =~ $n ]]; then
    lu="$(_dm_env_get "$f" OPENCODE_LOCAL_BASE_URL)"
    h="${lu#*://}"; h="${h%%[/?#]*}"; case "$h" in *@*) return 0 ;; esac
    h="${h%%:*}"; h="${h,,}"; r="${h%%.*}"
    case "$h" in *.openai.azure.com|*.services.ai.azure.com|*.cognitiveservices.azure.com) ;; *) return 0 ;; esac
    [[ "$r" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 0
    lu="$(_dm_azure_host_base_url "$lu")"
    printf '%s' "${b:-${lu:-https://${r}.openai.azure.com/openai/v1}}"
  fi
  return 0
}
# <<< azure-base-url

# On-prem Anthropic-compatible vars (opencode reads ANTHROPIC_BASE_URL / ANTHROPIC_API_KEY from env)
ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-}"
ANTHROPIC_MODEL="${ANTHROPIC_MODEL:-}"

#######################################
# Decide model strategy
# Priority: local > anthropic > cloud > fallback
#######################################
USE_AZURE=false
USE_LOCAL=false
USE_ANTHROPIC=false
USE_OPENROUTER=false

# Native Azure mode, explicit (AZURE_*) or from a local / custom URL that is an Azure resource endpoint. The generic
# OpenAI-compatible adapter fails there: it sends max_tokens, which OpenAI reasoning deployments reject.
_azure_resource_of(){  # <url> -> resource name when the host is an Azure resource endpoint, else nothing
  # the host a client contacts: cut at / ? #, a user name (user@host) refused, ASCII only (LC_ALL=C)
  local LC_ALL=C h="${1#*://}" r; h="${h%%[/?#]*}"
  case "$h" in *@*) return 0 ;; esac
  h="${h%%:*}"; h="${h,,}"
  case "$h" in
    *.openai.azure.com|*.services.ai.azure.com|*.cognitiveservices.azure.com)
      r="${h%%.*}"; [[ "$r" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] && printf '%s' "$r" ;;
  esac
  return 0
}
# AZURE_BASE_URL, when set, names the endpoint actually called (canonical https://<resource>.<suffix>/openai/v1). A value
# that is not an accepted Azure endpoint is ignored with a warning: the resource name is used, as without the variable.
AZURE_ENDPOINT=""
if [ -n "${AZURE_BASE_URL}" ]; then
  AZURE_ENDPOINT="$(_dm_azure_base_url "${AZURE_BASE_URL}")"
  [ -n "${AZURE_ENDPOINT}" ] || log "WARNING: AZURE_BASE_URL is not an accepted Azure endpoint (host <resource>.services.ai.azure.com, .openai.azure.com or .cognitiveservices.azure.com, https, no user name, port 443 only) -- ignored"
fi
if { [ -n "${AZURE_RESOURCE_NAME}" ] || [ -n "${AZURE_ENDPOINT}" ]; } && [ -n "${AZURE_MODEL}" ]; then
  if [ -n "${AZURE_ENDPOINT}" ]; then _r="${AZURE_ENDPOINT#https://}"; AZURE_RESOURCE_NAME="${_r%%.*}"; fi
  # both are written into opencode.json: plain names only (no quote, backslash or space can reach the JSON)
  if [[ "${AZURE_RESOURCE_NAME}" =~ ^[A-Za-z0-9][A-Za-z0-9-]*$ ]] && [[ "${AZURE_MODEL}" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*$ ]]; then
    USE_AZURE=true
  else
    log "WARNING: AZURE_RESOURCE_NAME / AZURE_MODEL must be plain names (letters, digits, - . _ :) -- Azure mode not applied"
  fi
elif [ "${OPENCODE_LOCAL_MODE}" = "true" ] && [ "${OPENCODE_LOCAL_AZURE_NATIVE}" != "false" ] && \
     [[ "${OPENCODE_LOCAL_MODEL:-}" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*$ ]] && [ -n "$(_azure_resource_of "${OPENCODE_LOCAL_BASE_URL:-}")" ]; then
  USE_AZURE=true
  AZURE_RESOURCE_NAME="$(_azure_resource_of "${OPENCODE_LOCAL_BASE_URL}")"
  # the host of the local URL is kept (.services.ai / .cognitiveservices are not turned into .openai.azure.com)
  [ -n "${AZURE_ENDPOINT}" ] || AZURE_ENDPOINT="$(_dm_azure_host_base_url "${OPENCODE_LOCAL_BASE_URL}")"
  if [ -n "${AZURE_ENDPOINT}" ]; then _r="${AZURE_ENDPOINT#https://}"; AZURE_RESOURCE_NAME="${_r%%.*}"; fi
  AZURE_MODEL="${OPENCODE_LOCAL_MODEL}"
  [ -n "${AZURE_API_KEY}" ] || AZURE_KEY_ENV="OPENCODE_LOCAL_API_KEY"
  log "Local provider URL is an Azure resource endpoint: using the native Azure provider (OPENCODE_LOCAL_AZURE_NATIVE=false to keep the generic adapter)"
fi
# <resource>.openai.azure.com is what the resource name gives: the provider keeps resourceName there, exactly as before.
case "${AZURE_ENDPOINT}" in *.openai.azure.com/*) AZURE_ENDPOINT="" ;; esac

if [ "$USE_AZURE" = true ]; then
  :
elif [ "${OPENCODE_LOCAL_MODE}" = "true" ] && \
   [ -n "${OPENCODE_LOCAL_PROVIDER_ID:-}" ] && \
   [ -n "${OPENCODE_LOCAL_BASE_URL:-}" ] && \
   [ -n "${OPENCODE_LOCAL_MODEL:-}" ]; then
  USE_LOCAL=true
elif [ -n "${ANTHROPIC_BASE_URL:-}" ] && [ -n "${ANTHROPIC_MODEL:-}" ]; then
  USE_ANTHROPIC=true
elif [ -n "${OPENROUTER_PROVIDER:-}" ] && \
     [ -n "${OPENROUTER_API_KEY:-}" ] && \
     [ -n "${OPENCODE_MODEL:-}" ]; then
  USE_OPENROUTER=true
fi

if [ "$USE_AZURE" = true ]; then
  FINAL_MODEL="azure/${AZURE_MODEL}"
  log "Using Azure provider (native): ${AZURE_ENDPOINT:-https://${AZURE_RESOURCE_NAME}.openai.azure.com/openai/v1} → model: ${FINAL_MODEL}"
  [ "${AZURE_USE_COMPLETION_URLS}" = "true" ] && log "Azure: chat/completions API (AZURE_USE_COMPLETION_URLS=true)"
elif [ "$USE_LOCAL" = true ]; then
  # Local provider: model string is just the model name (no provider/ prefix)
  FINAL_MODEL="${OPENCODE_LOCAL_PROVIDER_ID}/${OPENCODE_LOCAL_MODEL}"
  log "Using local provider: ${OPENCODE_LOCAL_PROVIDER_NAME} → model: ${FINAL_MODEL}"
  log "Base URL: ${OPENCODE_LOCAL_BASE_URL}"
  case "${OPENCODE_LOCAL_NPM}" in
    ""|@ai-sdk/openai-compatible) OPENCODE_LOCAL_NPM="@ai-sdk/openai-compatible" ;;
    @ai-sdk/openai) log "Local provider adapter: ${OPENCODE_LOCAL_NPM}" ;;
    *) log "WARNING: OPENCODE_LOCAL_NPM='${OPENCODE_LOCAL_NPM}' is not supported (use @ai-sdk/openai-compatible or @ai-sdk/openai; for Azure, use the native Azure mode: AZURE_RESOURCE_NAME + AZURE_API_KEY + AZURE_MODEL) -- falling back to @ai-sdk/openai-compatible"
       OPENCODE_LOCAL_NPM="@ai-sdk/openai-compatible" ;;
  esac
  # Cache-health guard: an openai-compatible local provider pointed at an Anthropic
  # endpoint silently disables prompt caching (the cache_control marker is sent in
  # OpenAI form, which Anthropic's OpenAI-compat endpoint ignores -> up to 50-90%
  # higher input cost). Warn and point at the native-provider fix.
  case "${OPENCODE_LOCAL_BASE_URL}" in
    *anthropic*)
      log "WARNING: local provider targets an Anthropic endpoint via the OpenAI-compatible SDK -- Anthropic prompt caching is DISABLED. For caching, use the native anthropic provider: set OPENCODE_LOCAL_MODE=false + ANTHROPIC_BASE_URL + ANTHROPIC_MODEL." ;;
  esac
elif [ "$USE_ANTHROPIC" = true ]; then
  # On-prem Anthropic-compatible: opencode routes via ANTHROPIC_BASE_URL + ANTHROPIC_API_KEY (env)
  FINAL_MODEL="anthropic/${ANTHROPIC_MODEL}"
  log "Using on-prem Anthropic-compatible endpoint → model: ${FINAL_MODEL}"
  log "Base URL: ${ANTHROPIC_BASE_URL}"
elif [ "$USE_OPENROUTER" = true ]; then
  FINAL_MODEL="$OPENROUTER_PROVIDER/$OPENCODE_MODEL"
  log "Using cloud provider: $FINAL_MODEL"
else
  FINAL_MODEL="opencode/big-pickle"
  log "No provider configured → fallback to $FINAL_MODEL"
fi

#######################################
# Create directories
#######################################
mkdir -p "$OPENCODE_CONFIG_DIR" "$OPENCODE_AUTH_DIR"

#######################################
# Write opencode.json (ALWAYS)
#######################################

# JSON string escaping for values written into opencode.json (provider id / name, base URL, model ids): a quote, a
# backslash or a control character in .opencode.env must not break the file or add keys. Plain values are unchanged,
# so opencode.json stays byte-identical for every normal configuration.
_json_esc(){  # <value> -> the value as the inside of a JSON string
  local s="${1-}"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"; s="${s//$'\n'/\\n}"; s="${s//$'\r'/\\r}"
  printf '%s' "$s" | LC_ALL=C tr -d '\000-\037\177'
}
J_FINAL_MODEL="$(_json_esc "${FINAL_MODEL}")"
J_LOCAL_ID="$(_json_esc "${OPENCODE_LOCAL_PROVIDER_ID:-}")"
J_LOCAL_NAME="$(_json_esc "${OPENCODE_LOCAL_PROVIDER_NAME:-}")"
J_LOCAL_URL="$(_json_esc "${OPENCODE_LOCAL_BASE_URL:-}")"
J_LOCAL_MODEL="$(_json_esc "${OPENCODE_LOCAL_MODEL:-}")"
J_ANTHROPIC_MODEL="$(_json_esc "${ANTHROPIC_MODEL:-}")"

# Build optional provider block.
# - azure mode  : configures opencode's built-in "azure" provider (no npm to resolve).
# - local mode  : declares a full OpenAI-compatible provider.
# - anthropic   : registers the custom model id under the built-in "anthropic"
#                 provider, otherwise opencode validates the configured model
#                 against its hard-coded catalogue and rejects it with
#                 ProviderModelNotFoundError.
PROVIDER_BLOCK=""
if [ "$USE_AZURE" = true ]; then
  # The key is referenced, never written: opencode resolves {env:…} at load time from its own environment
  # (.opencode.env), so opencode.json never holds it.
  # baseURL replaces resourceName when another host than <resource>.openai.azure.com is wanted: @ai-sdk/azure then
  # calls <baseURL>/responses (or /chat/completions) with the api-key header and no api-version (v1 API).
  if [ -n "${AZURE_ENDPOINT}" ]; then AZURE_TARGET_OPTION="\"baseURL\": \"${AZURE_ENDPOINT}\""
  else AZURE_TARGET_OPTION="\"resourceName\": \"${AZURE_RESOURCE_NAME}\""; fi
  AZURE_MODEL_OPTIONS=""
  [ "${AZURE_USE_COMPLETION_URLS}" = "true" ] && AZURE_MODEL_OPTIONS=$(printf ',\n          "options": { "useCompletionUrls": true }')
  PROVIDER_BLOCK=$(cat <<PROVEOF
,

  "provider": {
    "azure": {
      "options": {
        ${AZURE_TARGET_OPTION},
        "apiKey": "{env:${AZURE_KEY_ENV}}"
      },
      "models": {
        "${AZURE_MODEL}": {
          "name": "${AZURE_MODEL}"${AZURE_MODEL_OPTIONS}
        }
      }
    }
  }
PROVEOF
)
elif [ "$USE_LOCAL" = true ]; then
  # Optional API key for authenticated OpenAI-compatible endpoints (Bearer auth).
  # JSON-escaped via python3 so keys containing quotes/backslashes can't break the config.
  LOCAL_API_KEY_OPTION=""
  if [ -n "${OPENCODE_LOCAL_API_KEY:-}" ]; then
    LOCAL_API_KEY_OPTION=$(OPENCODE_LOCAL_API_KEY="$OPENCODE_LOCAL_API_KEY" python3 -c 'import json,os; print(",\n        \"apiKey\": " + json.dumps(os.environ["OPENCODE_LOCAL_API_KEY"]))')
  fi
  PROVIDER_BLOCK=$(cat <<PROVEOF
,

  "provider": {
    "${J_LOCAL_ID}": {
      "npm": "${OPENCODE_LOCAL_NPM}",
      "name": "${J_LOCAL_NAME}",
      "options": {
        "baseURL": "${J_LOCAL_URL}"${LOCAL_API_KEY_OPTION}
      },
      "models": {
        "${J_LOCAL_MODEL}": {
          "name": "${J_LOCAL_MODEL}"
        }
      }
    }
  }
PROVEOF
)
elif [ "$USE_ANTHROPIC" = true ]; then
  PROVIDER_BLOCK=$(cat <<PROVEOF
,

  "provider": {
    "anthropic": {
      "models": {
        "${J_ANTHROPIC_MODEL}": {
          "name": "${J_ANTHROPIC_MODEL}"
        }
      }
    }
  }
PROVEOF
)
fi

# Darkmoon MCP wiring (issue #40, section 3). By default the MCP runs as a
# PERSISTENT streamable-http server started at boot (entrypoint), so opencode
# connects to it as a remote MCP and the privacy plugin can reach its vault
# before the first prompt. DARKMOON_MCP_TRANSPORT=stdio keeps the old per-session
# local spawn.
if [ "${DARKMOON_MCP_TRANSPORT:-http}" = "stdio" ]; then
  MCP_DARKMOON='"darkmoon": { "type": "local", "command": ["/usr/local/bin/darkmoon-mcp"], "timeout": 36000000, "enabled": true }'
else
  _DM_MCP_URL="http://${DARKMOON_MCP_HOST:-127.0.0.1}:${DARKMOON_MCP_PORT:-8181}${DARKMOON_MCP_PATH:-/mcp}"
  MCP_DARKMOON="\"darkmoon\": { \"type\": \"remote\", \"url\": \"${_DM_MCP_URL}\", \"enabled\": true }"
fi

# Native opencode tools (port of Pro RT-14, lot X5: the model never gets a shell in the opencode container). Every
# command goes through the MCP execute_command (allow-list, execution_guard, privacy gateway, run in the toolbox).
# The former allow-all policy served every agent, orchestrator included, opencode's built-in bash/write/webfetch...,
# which run HERE, in the opencode container (python3, the MCP server files, the docker CLI and socket, the rehydrated
# reports): outside the allow-list, the guard, the privacy gateway and the ledger. The Community qualification campaign C3 shows 8 native
# bash calls by pentest (findings store and the report read back) and 1 native write by headless-browser (a script
# written to the wrong container). "deny" on a whole tool removes it from the tool list the model receives (opencode
# Permission.disabled). Kept, exactly as Pro: the MCP tools (darkmoon_*), task (native dispatch), todowrite/todoread
# (session state, no I/O) and read, limited to opencode's own truncated tool outputs. "edit" also covers write,
# apply_patch and multiedit. Default « deny »: a native tool added to the fork later stays off until it is allowed here
# on purpose. « * » also covers opencode's own checks: external_directory (every read outside the cwd) and doom_loop
# (3 identical calls in a row), so both are restated. read rules: opencode checks the path RELATIVE to the project
# worktree (« / » when the cwd is not a git repo), so both forms are allowed; « .. » stays denied. The report needs no
# native tool: the server writes it to /root/.local/share/opencode/reports (./reports on the host) at finalize.
# Enforced by tools/agent-build/validate.py --opencode-permissions (mcp/tests/test_opencode_native_tools.py).
# Per-agent permissions — the 13 specialists have the permissions of the historical fleet (reference: firmware, which
# has no block and inherits the global rules above: every darkmoon_* tool — execute_command, run_workflow, check_tool,
# list_allowed_tools, dashboard_* … — task, todo, read of tool outputs; no native tool). Audit F1 (03/12/2026): the
# device's ordinary IT surfaces (web UI, SSH / Telnet banner, SNMP read, TLS, REST, HTTP update) are tested like
# firmware does, through execute_command (privacy gateway, execution_guard). OT process ports (502, 102, 44818/2222,
# 20000, 2404, 47808, 3671, 4840, 34962-4, 13400, 29536, 30490, 15118, 7400-7401, 1911/4911) are refused BY CODE for
# every agent in execute_command and run_workflow (execution_guard_otport).
# task: an agent may start a sub-agent, which runs with THAT sub-agent's permissions (opencode
# agent/subagent-permissions.ts), never more than the historical fleet already has. Enforced by
# tools/agent-build/validate.py --opencode-permissions (parity with firmware, closed list of typed additions).
# default_agent (D-PROD-2): OpenCode's native key (agent/agent.ts defaultInfo + list(), v1.19.6) makes the Darkmoon
# orchestrator the agent of `opencode run` without --agent, of the TUI at start and of a resumed run, instead of
# opencode's generic « build ». Written here (lowest priority), not in the managed /etc/opencode config: an explicit
# --agent, the TUI agent switch and a user "default_agent" in opencode.jsonc (merged after this file) still win.
cat > "$OPENCODE_CONFIG_FILE" <<EOF
{
  "\$schema": "https://opencode.ai/config.json"${PROVIDER_BLOCK},

  "model": "$J_FINAL_MODEL",
  "small_model": "$J_FINAL_MODEL",
  "default_agent": "pentest",

  "mcp": {
    ${MCP_DARKMOON}
  },

  "plugin": ["file:///opt/darkmoon/plugins/darkmoon-privacy.ts", "file:///opt/darkmoon/plugins/darkmoon-growth-cta.ts", "file:///opt/darkmoon/plugins/darkmoon-run-context.ts"],

  "permission": {
    "*": "deny",
    "external_directory": {
      "*": "deny",
      "/root/.local/share/opencode/tool-output/*": "allow"
    },
    "doom_loop": "allow",
    "darkmoon_*": "allow",
    "task": "allow",
    "todowrite": "allow",
    "todoread": "allow",
    "invalid": "allow",
    "bash": "deny",
    "edit": "deny",
    "glob": "deny",
    "grep": "deny",
    "list": "deny",
    "lsp": "deny",
    "webfetch": "deny",
    "websearch": "deny",
    "codesearch": "deny",
    "skill": "deny",
    "question": "deny",
    "read": {
      "*": "deny",
      "/root/.local/share/opencode/tool-output/*": "allow",
      "root/.local/share/opencode/tool-output/*": "allow",
      "*..*": "deny"
    }
  },

  "agent": {
    "pentest": {
      "model": "$J_FINAL_MODEL",
      "mode": "primary"
    },

    "aws": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "azure": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "entra-id": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "gcp": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "github": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "gitlab": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "jenkins": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "terraform": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "ansible": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "docker": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "container-registry": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "hashicorp-vault": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "sql-databases": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "messaging-cache": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },
    "firmware": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "sso-idp": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "gitops": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "observability": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "storage": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "edge-proxy": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "vpn-remote-access": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "firewall-network": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "email-infrastructure": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "backup": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "pki-adcs": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "nosql-databases": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "container-platform": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "hypervisor": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "business-platforms": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "mobile": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "mdm": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "active-directory": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "aspnet": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "python-flask": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "graphql": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "llm": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "golang": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "headless-browser": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "kubernetes": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "nest": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "php": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "ruby-on-rails": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "springboot": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "nodejs": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "wordpress": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "prestashop": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "moodle": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "magento": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "joomla": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    },

    "drupal": {
      "model": "$J_FINAL_MODEL",
      "mode": "subagent"
    }
  }
}
EOF

echo "✅ OpenCode config written to $OPENCODE_CONFIG_FILE"
log "NOTICE: native OpenCode tools (bash, edit/write, webfetch, glob/grep...) are disabled for every agent; commands go through darkmoon_* MCP tools. A custom agent needing them must declare 'permission: { bash: allow }' in its frontmatter (root shell in the opencode container, outside the guards)."
[ -f "$OPENCODE_CONFIG_DIR/opencode.jsonc" ] && log "WARNING: $OPENCODE_CONFIG_DIR/opencode.jsonc is loaded after opencode.json and overrides it (it can re-open the native shell for every agent). Remove it unless this is intended."

# Compatibility with a customised orchestrator from before the native dispatch. The orchestrator now takes its
# sub-agents from the task tool's own list (opencode lists every "subagent" with its description) and never reads agent
# files. An older pentest.md, customised by the user (darkmoon-settings/agents overrides the shipped agent,
# conf/agents-overlay.py) or still in place under an old docker-compose.yml, reads each agent's "prompt_file" from the
# "agent" map of opencode.json. That key is then restored there (only that one, only in this case) so it keeps
# dispatching exactly as before the update; the start log says what to merge. Strict OpenAI-compatible endpoints
# (Azure AI Foundry) reject the key, as they did before.
DARKMOON_AGENTS_DIR="${DARKMOON_AGENTS_DIR:-/root/.opencode/agents}"
if [ -f "$DARKMOON_AGENTS_DIR/pentest.md" ] && grep -q "entry in opencode.json" "$DARKMOON_AGENTS_DIR/pentest.md"; then
  python3 - "$OPENCODE_CONFIG_FILE" "$DARKMOON_AGENTS_DIR" <<'COMPATEOF'
import json, os, re, sys
cfg_path, agents_dir = sys.argv[1], sys.argv[2]
files = {}
for f in sorted(os.listdir(agents_dir)):
    if not f.endswith(".md"):
        continue
    text = open(os.path.join(agents_dir, f), encoding="utf-8", errors="replace").read().replace("\r\n", "\n")
    name = f[:-3]
    if text.startswith("---") and text[3:4] != "-":        # opencode's name for the file: front-matter name, else file
        m = re.search(r"^name:\s*(\S+)\s*$", text[3:].split("\n---", 1)[0], re.M)
        name = m.group(1) if m else name
    files[name] = os.path.join(agents_dir, f)
cfg = json.load(open(cfg_path))
for name, block in cfg.get("agent", {}).items():
    if name in files:
        block["prompt_file"] = files[name]
with open(cfg_path, "w") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
COMPATEOF
  log "WARNING: the pentest.md in use predates the native agent dispatch (customised in darkmoon-settings/agents, or an old docker-compose.yml): \"prompt_file\" kept in opencode.json, but the native file read is closed for every agent: this compatibility mode no longer works. Merge the shipped /opt/darkmoon/default-agents/pentest.md into yours (sub-agents now come from the task tool's own list, no agent file is read); strict endpoints (Azure AI Foundry) reject the key until then"
fi

# TUI config (opencode >= 1.19): the Darkmoon Terminal Explorer, a read-only TUI plugin that browses the local
# projects, campaigns, findings, reports and attack paths (/explore; no model call). Community reads the local
# store through darkmoon_explore.py; evidence is masked before display, or withheld if it cannot be masked.
cat > "$OPENCODE_CONFIG_DIR/tui.json" <<'TUIEOF'
{
  "$schema": "https://opencode.ai/tui.json",
  "plugin": [["file:///opt/darkmoon/plugins/darkmoon-explorer/index.tsx",
              {"source": "files", "data": "/root/.local/share/opencode", "reports": "/root/.local/share/opencode/reports"}]]
}
TUIEOF

#######################################
# Write auth.json ONLY for cloud providers
#######################################
if [ "$USE_OPENROUTER" = true ]; then
  cat > "$OPENCODE_AUTH_FILE" <<EOF
{
  "$OPENROUTER_PROVIDER": {
    "type": "api",
    "key": "$OPENROUTER_API_KEY"
  }
}
EOF
  echo "✅ OpenCode auth written to $OPENCODE_AUTH_FILE"
elif [ "$USE_AZURE" = true ]; then
  rm -f "$OPENCODE_AUTH_FILE"
  log "Azure provider — key read from the environment, no auth.json needed"
elif [ "$USE_LOCAL" = true ]; then
  rm -f "$OPENCODE_AUTH_FILE"
  log "Local provider — no auth.json needed"
else
  rm -f "$OPENCODE_AUTH_FILE"
  log "No auth.json written (fallback model does not require API key)"
fi

#######################################
# Optional warmup (SAFE, NON BLOCKING)
#######################################

#######################################
# Optional opencode TUI bootstrap (TEST — NO KILL)
#######################################

log "Optional opencode TUI bootstrap (test mode, no kill)"

if command -v /usr/local/bin/opencode >/dev/null 2>&1; then
  (
    # Lancer opencode dans un vrai pseudo-TTY
    script -q -c "/usr/local/bin/opencode --model \"$FINAL_MODEL\"" /dev/null &
    OPENCODE_PID=$!

    log "opencode TUI started in background (pid=$OPENCODE_PID)"
    log "NOT killing it — test mode"
  ) &
fi

log "Warmup finished (script continues)"
