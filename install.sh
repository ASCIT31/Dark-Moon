#!/usr/bin/env bash
set -euo pipefail

BIND_PATHS=(
  "./data"
  "./darkmoon-settings"
  "./workflows"
)

OPENCODE_ENV_FILE=".opencode.env"

# >>> azure-provider-helpers (same block as Darkmoon Pro; sourced by mcp/tests/test_install_azure_provider.py)
# Azure AI Foundry / Azure OpenAI resource name from what the portal shows: the resource name itself, or any of its
# endpoints (https://<name>.services.ai.azure.com/api/projects/<project>, https://<name>.openai.azure.com/...,
# https://<name>.cognitiveservices.azure.com/...). Same hosts as conf/apply-settings.sh; nothing when it is none of them.
_dm_trim() { local v="${1:-}"; v="${v#"${v%%[![:space:]]*}"}"; printf '%s' "${v%"${v##*[![:space:]]}"}"; }

_dm_azure_resource() {  # <endpoint, host or resource name> -> resource name (same tolerant rule as AZURE_BASE_URL)
  local b
  b="$(_dm_azure_base_url "${1:-}")"; b="${b#https://}"
  printf '%s' "${b%%.*}"
}

# A cloud provider name that means Azure (« Azure AI Foundry », « azure openai », « foundry ») has its own mode.
_dm_is_azure_name() { printf '%s' "${1:-}" | grep -qiE 'azure|foundry'; }

# A cloud provider is named by its opencode id (anthropic, openai, openrouter, mistral...): the engine builds the model
# as <provider>/<model>, so a display name such as « Mistral AI » would only fail at the first campaign.
_dm_valid_provider_id() { [[ "${1:-}" =~ ^[A-Za-z0-9._-]+$ ]]; }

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
# .opencode.env value without surrounding blanks, quotes or CR (last line wins); used by _dm_azure_effective_url
_dm_env_get(){  # <file> <key>
  local v
  v="$(grep -E "^[[:space:]]*$2[[:space:]]*=" "$1" 2>/dev/null | tail -n1 | cut -d= -f2- | tr -d '\r' || true)"
  v="${v#"${v%%[![:space:]]*}"}"; v="${v%"${v##*[![:space:]]}"}"
  case "$v" in \"*\") v="${v#\"}"; v="${v%\"}" ;; \'*\') v="${v#\'}"; v="${v%\'}" ;; esac
  printf '%s' "$v"
}

# Write the Azure provider block of .opencode.env (variables read by conf/apply-settings.sh). Returns 1 with a message.
# An endpoint on .services.ai.azure.com / .cognitiveservices.azure.com (project endpoint included) also gives
# AZURE_BASE_URL, so that host is the one called; .openai.azure.com or a bare resource name gives the resource name only.
_dm_write_azure_env() {  # <file> <endpoint or resource> <deployment> <api key> <chat: true|false>
  local file="$1" res base dep="$(_dm_trim "${3:-}")" key="${4:-}" chat="${5:-false}"
  res="$(_dm_azure_resource "${2:-}")"
  base="$(_dm_azure_base_url "${2:-}")"
  case "$base" in *.openai.azure.com/*) base="" ;; esac
  if [ -z "$res" ]; then
    echo "Azure endpoint not accepted ('${2//[^[:print:]]/?}'): paste any address the Azure portal shows, e.g. https://my-resource.services.ai.azure.com/api/projects/my-project, the host my-resource.services.ai.azure.com, or the resource name. Refused: http://, a host other than <resource>.services.ai.azure.com / .openai.azure.com / .cognitiveservices.azure.com, a user name in the URL, a port other than 443." >&2
    return 1
  fi
  if ! [[ "$dep" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*$ ]]; then
    echo "Invalid deployment name '${3:-}': the name of the deployment in the Azure portal (letters, digits, - . _ :)." >&2
    return 1
  fi
  case "$key" in ""|*'"'*|*\\*|*$'\n'*|*$'\r'*) echo "The Azure API key is empty or contains a quote, a backslash or a line break." >&2; return 1 ;; esac
  {
    echo "# Darkmoon — Azure AI Foundry / Azure OpenAI (native azure provider)"
    echo "# Generated by install.sh on $(date '+%Y-%m-%d %H:%M:%S')"
    printf 'AZURE_RESOURCE_NAME=%s\nAZURE_MODEL=%s\nAZURE_API_KEY=%s\n' "$res" "$dep" "$key"
    if [ -n "$base" ]; then echo "AZURE_BASE_URL=${base}"; fi
    if [ "$chat" = true ]; then echo "AZURE_USE_COMPLETION_URLS=true"; fi
  } > "$file"
  echo "Azure resource ${res} - deployment ${dep} - endpoint ${base:-https://${res}.openai.azure.com/openai/v1}"
}
# <<< azure-provider-helpers

# Colors
CYAN="\033[1;36m"
BLUE="\033[1;34m"
GREEN="\033[1;32m"
YELLOW="\033[1;33m"
RED="\033[1;31m"
MAGENTA="\033[1;35m"
BOLD="\033[1m"
RESET="\033[0m"

# ─────────────────────────────────────────────────────────────────
# Parse args
# ─────────────────────────────────────────────────────────────────
FORCE_RESET=false
ASSUME_YES=false
case "${DARKMOON_ASSUME_YES:-}" in 1|true|TRUE|yes|YES|y|Y) ASSUME_YES=true ;; esac
for ARG in "$@"; do
  case "${ARG}" in
    --help|-h)
      echo "Usage: ./install.sh [OPTIONS]"
      echo ""
      echo "Options:"
      echo "  --init    Force LLM provider reconfiguration (ignores existing .opencode.env)"
      echo "  --yes     Re-install over an existing install without asking (a backup is still made)"
      echo "            Same as DARKMOON_ASSUME_YES=1. Required when there is no terminal (CI, cron)."
      echo "  --help    Show this help"
      echo ""
      echo "Examples:"
      echo "  ./install.sh           # rebuild, skip provider form if already configured"
      echo "  ./install.sh --init    # rebuild and reconfigure LLM provider"
      exit 0 ;;
    --reset|--init) FORCE_RESET=true ;;
    --yes|-y) ASSUME_YES=true ;;
  esac
done

SCRIPT_DIR="$(pwd)"

echo -e "${CYAN}"
cat << "EOF"

  ____             _                                
 |  _ \  __ _ _ __| | ___ __ ___   ___   ___  _ __  
 | | | |/ _` | '__| |/ / '_ ` _ \ / _ \ / _ \| '_ \ 
 | |_| | (_| | |  |   <| | | | | | (_) | (_) | | | |
 |____/ \__,_|_|  |_|\_\_| |_| |_|\___/ \___/|_| |_|

EOF
echo -e "${RESET}"

echo -e "${BLUE}🔎 Checking prerequisites...${RESET}"

if ! command -v docker >/dev/null 2>&1; then
  echo -e "${RED}❌ Docker is not installed.${RESET}"
  echo -e "${YELLOW}Please install Docker before running this script.${RESET}"
  echo ""
  echo "Install guide: https://docs.docker.com/engine/install/"
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo -e "${RED}❌ Docker daemon is not running.${RESET}"
  echo -e "${YELLOW}Please start Docker and retry.${RESET}"
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo -e "${RED}❌ Docker Compose (v2) is not available.${RESET}"
  echo -e "${YELLOW}Install Docker Compose plugin:${RESET}"
  echo "https://docs.docker.com/compose/install/"
  exit 1
fi

echo -e "${GREEN}✔ Docker and Docker Compose detected${RESET}"

# ─────────────────────────────────────────────────────────────────
# Existing install: confirm before purging user data
# ─────────────────────────────────────────────────────────────────
# The rebuild below deletes the bind-mounted folders (./darkmoon-settings holds
# the opencode config, its local state and every agent, custom ones included).
# On an existing install, say exactly what goes and ask first; on "yes" the
# folders are moved to a timestamped backup instead of being lost.
EXISTING_PATHS=()
BACKUP_STAMP=""
for path in "${BIND_PATHS[@]}"; do
  if [ -d "$path" ] && [ -n "$(ls -A "$path" 2>/dev/null)" ]; then
    EXISTING_PATHS+=("$path")
  fi
done

if [ "${#EXISTING_PATHS[@]}" -gt 0 ]; then
  echo ""
  echo -e "${BOLD}${RED}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  echo -e "  ⚠  EXISTING DARKMOON INSTALL DETECTED"
  echo -e "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo -e "${YELLOW}Re-running the installer stops the stack, rebuilds it and DELETES:${RESET}"
  for path in "${EXISTING_PATHS[@]}"; do
    count="$(find "$path" -type f 2>/dev/null | wc -l | tr -d ' ')"
    echo -e "  ${RED}- ${SCRIPT_DIR}/${path#./}${RESET}  (${count} files)"
  done

  # Agents that are not the shipped ones (new or edited) are the user's own work.
  CUSTOM_AGENTS=()
  if [ -d "./darkmoon-settings/agents" ]; then
    for agent in ./darkmoon-settings/agents/*; do
      [ -f "$agent" ] || continue
      shipped="./conf/agents/$(basename "$agent")"
      if [ ! -f "$shipped" ]; then
        CUSTOM_AGENTS+=("$(basename "$agent") (custom)")
      elif ! cmp -s "$agent" "$shipped"; then
        CUSTOM_AGENTS+=("$(basename "$agent") (modified)")
      fi
    done
  fi
  if [ "${#CUSTOM_AGENTS[@]}" -gt 0 ]; then
    echo -e "${YELLOW}Including ${#CUSTOM_AGENTS[@]} agent file(s) that are not the shipped defaults:${RESET}"
    for agent in "${CUSTOM_AGENTS[@]}"; do
      echo -e "  ${RED}- darkmoon-settings/agents/${agent}${RESET}"
    done
  fi
  echo -e "${YELLOW}(.opencode.env is kept unless you pass --init.)${RESET}"
  echo ""

  BACKUP_HINT="To keep a copy first:  cp -a darkmoon-settings darkmoon-settings.backup-\$(date +%Y%m%d-%H%M%S)"
  if [ "${ASSUME_YES}" = true ]; then
    echo -e "${YELLOW}--yes / DARKMOON_ASSUME_YES=1 set: continuing (a backup is made first).${RESET}"
  elif ! (exec 3</dev/tty) 2>/dev/null; then
    echo -e "${RED}❌ No terminal to confirm on: nothing was deleted, install aborted.${RESET}"
    echo -e "${YELLOW}${BACKUP_HINT}${RESET}"
    echo -e "${YELLOW}To re-install unattended (backup made automatically): ./install.sh --yes  or  DARKMOON_ASSUME_YES=1 ./install.sh${RESET}"
    exit 1
  else
    read -r -p "$(echo -e "${YELLOW}Continue? [y/N]: ${RESET}")" CONFIRM </dev/tty || CONFIRM=""
    case "${CONFIRM}" in
      y|Y|yes|YES|Yes) ;;
      *)
        echo -e "${GREEN}Aborted: nothing was deleted.${RESET}"
        echo -e "${YELLOW}${BACKUP_HINT}${RESET}"
        exit 1 ;;
    esac
  fi

  # Taken at the purge step below, once the stack is stopped.
  BACKUP_STAMP="$(date +%Y%m%d-%H%M%S)"
  for path in "${EXISTING_PATHS[@]}"; do
    echo -e "${GREEN}  Backup: ${SCRIPT_DIR}/${path#./}.backup-${BACKUP_STAMP}${RESET}"
  done
fi

# ─────────────────────────────────────────────────────────────────
# Save .opencode.env BEFORE purge (unless --init)
# ─────────────────────────────────────────────────────────────────
SAVED_OPENCODE_ENV=""
if [ "${FORCE_RESET}" = false ] && [ -f "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" ]; then
  SAVED_OPENCODE_ENV="$(cat "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}")"
fi

# ─────────────────────────────────────────────────────────────────
# Detect if provider already configured
# ─────────────────────────────────────────────────────────────────
SKIP_PROVIDER_FORM=false
if [ -n "${SAVED_OPENCODE_ENV}" ]; then
  set +u
  eval "$(echo "${SAVED_OPENCODE_ENV}" | sed 's/:[[:space:]]\+/=/g' | sed 's/\r//' | grep -E '^[A-Z_]+=.+')" 2>/dev/null || true
  set -u

  if [ -n "${OPENROUTER_PROVIDER:-}" ] && \
     [ -n "${OPENROUTER_API_KEY:-}" ] && \
     [ -n "${OPENCODE_MODEL:-}" ]; then
    SKIP_PROVIDER_FORM=true
  elif [ "${OPENCODE_LOCAL_MODE:-}" = "true" ] && \
       [ -n "${OPENCODE_LOCAL_PROVIDER_ID:-}" ] && \
       [ -n "${OPENCODE_LOCAL_BASE_URL:-}" ] && \
       [ -n "${OPENCODE_LOCAL_MODEL:-}" ]; then
    SKIP_PROVIDER_FORM=true
  elif [ -n "${ANTHROPIC_BASE_URL:-}" ] && [ -n "${ANTHROPIC_MODEL:-}" ]; then
    SKIP_PROVIDER_FORM=true
  elif [ -n "${AZURE_RESOURCE_NAME:-}" ] && [ -n "${AZURE_MODEL:-}" ] && [ -n "${AZURE_API_KEY:-}" ]; then
    SKIP_PROVIDER_FORM=true
  fi
fi

# ─────────────────────────────────────────────────────────────────
# LLM Provider configuration
# ─────────────────────────────────────────────────────────────────
if [ "${SKIP_PROVIDER_FORM}" = true ]; then
  echo -e "${GREEN}✔ LLM provider already configured — skipping${RESET}"
  printf '%s\n' "${SAVED_OPENCODE_ENV}" > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}"
else
  echo ""
  echo -e "${BOLD}${MAGENTA}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  echo -e "  🤖  LLM PROVIDER CONFIGURATION"
  echo -e "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
  echo ""
  echo -e "  ${CYAN}[1]${RESET} ${BOLD}Cloud provider${RESET}  (Anthropic, OpenRouter, OpenAI, etc.)"
  echo -e "  ${CYAN}[2]${RESET} ${BOLD}Local model${RESET}     (Ollama, llama.cpp / llama-server)"
  echo -e "  ${CYAN}[3]${RESET} ${BOLD}On-prem Anthropic-compatible${RESET}  (custom ANTHROPIC_BASE_URL)"
  echo -e "  ${CYAN}[4]${RESET} ${BOLD}Azure AI Foundry / Azure OpenAI${RESET}  (Kimi, GPT, DeepSeek, Grok... deployed in your Azure resource)"
  echo ""

  while true; do
    read -r -p "$(echo -e "${YELLOW}Your choice [1/2/3/4]: ${RESET}")" PROVIDER_TYPE
    case "${PROVIDER_TYPE}" in
      1|cloud|Cloud) PROVIDER_TYPE="cloud"; break ;;
      2|local|Local) PROVIDER_TYPE="local"; break ;;
      3|anthropic|Anthropic) PROVIDER_TYPE="anthropic"; break ;;
      4|azure|Azure) PROVIDER_TYPE="azure"; break ;;
      *) echo -e "${RED}  Please enter 1, 2, 3 or 4.${RESET}" ;;
    esac
  done

  # ── Cloud ────────────────────────────────────────────────────────
  if [ "${PROVIDER_TYPE}" = "cloud" ]; then
    echo ""
    echo -e "${CYAN}Available cloud providers (examples):${RESET}"
    echo -e "  ${YELLOW}anthropic${RESET}   → claude-opus-4-6, claude-sonnet-4-5"
    echo -e "  ${YELLOW}openai${RESET}      → gpt-4o, o3"
    echo -e "  ${YELLOW}openrouter${RESET}  → any model via openrouter.ai"
    echo ""

    read -r -p "$(echo -e "${YELLOW}Provider name (e.g. anthropic): ${RESET}")" CLOUD_PROVIDER
    while ! _dm_is_azure_name "${CLOUD_PROVIDER}" && ! _dm_valid_provider_id "${CLOUD_PROVIDER}"; do
      if [ -z "${CLOUD_PROVIDER}" ]; then
        echo -e "${RED}  Provider name cannot be empty.${RESET}"
      else
        echo -e "${RED}  Invalid provider name '${CLOUD_PROVIDER}': use the provider id (anthropic, openai, openrouter...).${RESET}"
      fi
      read -r -p "$(echo -e "${YELLOW}Provider name: ${RESET}")" CLOUD_PROVIDER
    done
    if _dm_is_azure_name "${CLOUD_PROVIDER}"; then
      echo -e "${YELLOW}  Azure AI Foundry / Azure OpenAI has its own option: continuing with it.${RESET}"
      PROVIDER_TYPE="azure"
    fi
  fi

  if [ "${PROVIDER_TYPE}" = "cloud" ]; then
    read -r -p "$(echo -e "${YELLOW}Model name    (e.g. claude-opus-4-6): ${RESET}")" CLOUD_MODEL
    while [ -z "${CLOUD_MODEL}" ]; do
      echo -e "${RED}  Model name cannot be empty.${RESET}"
      read -r -p "$(echo -e "${YELLOW}Model name: ${RESET}")" CLOUD_MODEL
    done

    read -r -s -p "$(echo -e "${YELLOW}API key: ${RESET}")" CLOUD_API_KEY
    echo ""
    while [ -z "${CLOUD_API_KEY}" ]; do
      echo -e "${RED}  API key cannot be empty.${RESET}"
      read -r -s -p "$(echo -e "${YELLOW}API key: ${RESET}")" CLOUD_API_KEY
      echo ""
    done

    cat > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" <<EOF
# Darkmoon — LLM cloud provider config
# Generated by install.sh on $(date '+%Y-%m-%d %H:%M:%S')
OPENROUTER_PROVIDER=${CLOUD_PROVIDER}
OPENCODE_MODEL=${CLOUD_MODEL}
OPENROUTER_API_KEY=${CLOUD_API_KEY}
EOF

  # ── Azure AI Foundry / Azure OpenAI ───────────────────────────────
  elif [ "${PROVIDER_TYPE}" = "azure" ]; then
    echo ""
    echo -e "${CYAN}Azure portal > your resource > Overview: copy the endpoint (any of them, the project endpoint works too).${RESET}"
    while true; do
      read -r -p "$(echo -e "${YELLOW}Endpoint or resource name: ${RESET}")" AZ_ENDPOINT
      [ -n "$(_dm_azure_resource "${AZ_ENDPOINT}")" ] && break
      echo -e "${RED}  Not accepted: paste any address the portal shows (e.g. https://my-resource.services.ai.azure.com/api/projects/my-project),${RESET}"
    echo -e "${RED}  the host (my-resource.services.ai.azure.com) or the resource name. Refused: http://, a non-Azure host, a user name, a port other than 443.${RESET}"
    done
    echo -e "${CYAN}The deployment name is in the portal under Models + endpoints / Deployments (it can differ from the model name).${RESET}"
    while true; do
      read -r -p "$(echo -e "${YELLOW}Deployment name (e.g. Kimi-K2-Thinking, gpt-5): ${RESET}")" AZ_DEPLOYMENT
      [[ "${AZ_DEPLOYMENT}" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*$ ]] && break
      echo -e "${RED}  Letters, digits, - . _ : only.${RESET}"
    done
    AZ_KEY=""
    while [ -z "${AZ_KEY}" ]; do
      read -r -s -p "$(echo -e "${YELLOW}API key (Keys and Endpoint, KEY 1): ${RESET}")" AZ_KEY
      echo ""
    done
    if ! _dm_write_azure_env "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" "${AZ_ENDPOINT}" "${AZ_DEPLOYMENT}" "${AZ_KEY}" false; then
      exit 1
    fi

  # ── On-prem Anthropic-compatible ──────────────────────────────────
  elif [ "${PROVIDER_TYPE}" = "anthropic" ]; then
    echo ""
    echo -e "${CYAN}On-prem / custom Anthropic-compatible endpoint${RESET}"
    echo -e "${CYAN}(opencode talks to it via ANTHROPIC_BASE_URL + ANTHROPIC_API_KEY)${RESET}"
    echo ""

    read -r -p "$(echo -e "${YELLOW}Base URL (e.g. https://llm.corp.tld/my-model/v1): ${RESET}")" ANTHROPIC_BASE_URL
    while [ -z "${ANTHROPIC_BASE_URL}" ]; do
      echo -e "${RED}  Base URL cannot be empty.${RESET}"
      read -r -p "$(echo -e "${YELLOW}Base URL: ${RESET}")" ANTHROPIC_BASE_URL
    done

    read -r -p "$(echo -e "${YELLOW}Model name (e.g. claude-opus-4-6): ${RESET}")" ANTHROPIC_MODEL
    while [ -z "${ANTHROPIC_MODEL}" ]; do
      echo -e "${RED}  Model name cannot be empty.${RESET}"
      read -r -p "$(echo -e "${YELLOW}Model name: ${RESET}")" ANTHROPIC_MODEL
    done

    # API key is OPTIONAL — leave empty if the endpoint needs none.
    read -r -s -p "$(echo -e "${YELLOW}API key (optional — leave empty if none): ${RESET}")" ANTHROPIC_API_KEY
    echo ""

    cat > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" <<EOF
# Darkmoon — on-prem Anthropic-compatible LLM config
# Generated by install.sh on $(date '+%Y-%m-%d %H:%M:%S')
ANTHROPIC_BASE_URL=${ANTHROPIC_BASE_URL}
ANTHROPIC_MODEL=${ANTHROPIC_MODEL}
EOF
    # opencode's Anthropic provider needs a key string to register the model.
    # Use the provided key, or a harmless placeholder for keyless on-prem endpoints
    # (the endpoint ignores it; a key-checking endpoint gets the real key the user typed).
    printf 'ANTHROPIC_API_KEY=%s\n' "${ANTHROPIC_API_KEY:-darkmoon-local}" >> "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}"

  # ── Local ─────────────────────────────────────────────────────────
  else
    echo ""
    echo -e "${CYAN}Local provider options:${RESET}"
    echo -e "  ${YELLOW}[1]${RESET} Ollama       (default: http://localhost:11434/v1)"
    echo -e "  ${YELLOW}[2]${RESET} llama.cpp    (llama-server, default: http://localhost:8080/v1)"
    echo -e "  ${YELLOW}[3]${RESET} Custom URL   (any OpenAI-compatible endpoint)"
    echo ""

    while true; do
      read -r -p "$(echo -e "${YELLOW}Local engine [1/2/3]: ${RESET}")" LOCAL_ENGINE
      case "${LOCAL_ENGINE}" in
        1|ollama|Ollama)
          LOCAL_PROVIDER_ID="ollama"
          LOCAL_PROVIDER_NAME="Ollama (local)"
          DEFAULT_BASE_URL="http://localhost:11434/v1"
          break ;;
        2|llama*|llamacpp)
          LOCAL_PROVIDER_ID="llama.cpp"
          LOCAL_PROVIDER_NAME="llama-server (local)"
          DEFAULT_BASE_URL="http://localhost:8080/v1"
          break ;;
        3|custom|Custom)
          LOCAL_PROVIDER_ID="local"
          LOCAL_PROVIDER_NAME="Local model"
          DEFAULT_BASE_URL=""
          break ;;
        *) echo -e "${RED}  Please enter 1, 2 or 3.${RESET}" ;;
      esac
    done

    read -r -p "$(echo -e "${YELLOW}Base URL [${DEFAULT_BASE_URL}]: ${RESET}")" LOCAL_BASE_URL
    LOCAL_BASE_URL="${LOCAL_BASE_URL:-${DEFAULT_BASE_URL}}"
    while [ -z "${LOCAL_BASE_URL}" ]; do
      echo -e "${RED}  Base URL cannot be empty.${RESET}"
      read -r -p "$(echo -e "${YELLOW}Base URL: ${RESET}")" LOCAL_BASE_URL
    done

    read -r -p "$(echo -e "${YELLOW}Model name (e.g. qwen2.5-coder:7b): ${RESET}")" LOCAL_MODEL
    while [ -z "${LOCAL_MODEL}" ]; do
      echo -e "${RED}  Model name cannot be empty.${RESET}"
      read -r -p "$(echo -e "${YELLOW}Model name: ${RESET}")" LOCAL_MODEL
    done

    # Optional API key for authenticated OpenAI-compatible endpoints (e.g. proxies).
    # Leave empty for engines that need no auth (Ollama, local llama.cpp, ...).
    read -r -s -p "$(echo -e "${YELLOW}API key (optional — leave empty if your endpoint needs none): ${RESET}")" LOCAL_API_KEY
    echo ""

    cat > "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}" <<EOF
# Darkmoon — LLM local provider config
# Generated by install.sh on $(date '+%Y-%m-%d %H:%M:%S')
OPENCODE_LOCAL_MODE=true
OPENCODE_LOCAL_PROVIDER_ID=${LOCAL_PROVIDER_ID}
OPENCODE_LOCAL_PROVIDER_NAME=${LOCAL_PROVIDER_NAME}
OPENCODE_LOCAL_BASE_URL=${LOCAL_BASE_URL}
OPENCODE_LOCAL_MODEL=${LOCAL_MODEL}
EOF
    if [ -n "${LOCAL_API_KEY:-}" ]; then
      printf 'OPENCODE_LOCAL_API_KEY=%s\n' "${LOCAL_API_KEY}" >> "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}"
    fi

  fi # end PROVIDER_TYPE
fi # end SKIP_PROVIDER_FORM

chmod 600 "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}"
echo -e "${GREEN}✔ ${OPENCODE_ENV_FILE} written${RESET}"

# ─────────────────────────────────────────────────────────────────
# Stop stack + purge + rebuild
# ─────────────────────────────────────────────────────────────────
echo -e "${BLUE}🛑 Stopping stack (containers + networks + volumes + images)...${RESET}"
docker compose down --remove-orphans --volumes --rmi all

echo -e "${BLUE}🧹 Purging bind mounts...${RESET}"
for path in "${BIND_PATHS[@]}"; do
  if [ -d "$path" ] && [ -n "$(ls -A "$path" 2>/dev/null)" ] && [ -n "${BACKUP_STAMP:-}" ]; then
    # Confirmed above: keep the user's data as a timestamped backup, never a plain delete.
    backup="${path}.backup-${BACKUP_STAMP}"
    if ! mv "$path" "$backup"; then
      echo -e "${RED}❌ Could not back up ${path} to ${backup}: it was NOT deleted, install aborted.${RESET}"
      exit 1
    fi
    echo -e "${GREEN}  ✔ ${path} backed up to ${SCRIPT_DIR}/${backup#./}${RESET}"
  elif [ -d "$path" ]; then
    echo -e "${YELLOW}  - removing ${path}${RESET}"
    rm -rf "$path"
  else
    echo -e "${YELLOW}  - ${path} (absent)${RESET}"
  fi
done

echo -e "${BLUE}🧽 Purging docker build cache...${RESET}"
docker builder prune -f

COMPOSE_FILE="docker-compose.yml"
ARCH="$(uname -m)"
if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
    echo -e "${YELLOW}ARM64 architecture detected. Using docker-compose-dev.yml to build images locally...${RESET}"
    COMPOSE_FILE="docker-compose-dev.yml"
fi

# GPU passthrough is opt-in at install time. hashcat is the one tool it changes
# (offline cracking: hours on CPU threads, seconds on a GPU); network brute-forcers
# are bound by the target, not by local compute, so they gain nothing. `gpus: all`
# is kept in an overlay because it makes the container refuse to start on a host
# without a GPU runtime, which would break every CPU-only install.
COMPOSE_ARGS="-f $COMPOSE_FILE"
if docker info --format '{{json .Runtimes}}' 2>/dev/null | grep -q nvidia \
   || docker run --rm --gpus all ubuntu:22.04 true >/dev/null 2>&1; then
    echo -e "${GREEN}GPU runtime detected. Enabling GPU passthrough for the toolbox.${RESET}"
    COMPOSE_ARGS="$COMPOSE_ARGS -f docker-compose.gpu.yml"
else
    echo -e "${YELLOW}No GPU runtime detected. The toolbox will run hashcat on CPU.${RESET}"
    echo -e "${YELLOW}To enable it later, install the NVIDIA container toolkit and re-run:${RESET}"
    echo -e "${YELLOW}  docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d${RESET}"
fi

# The kubeconfig is opt-in: every command the agents run in the toolbox could read it.
if [ "${DARKMOON_KUBECONFIG:-0}" = "1" ] && [ -d "$HOME/.kube" ]; then
    echo -e "${YELLOW}DARKMOON_KUBECONFIG=1: mounting ~/.kube read-only into the toolbox.${RESET}"
    COMPOSE_ARGS="$COMPOSE_ARGS -f docker-compose.kube.yml"
else
    echo -e "${YELLOW}Kubeconfig not mounted. To test your clusters, re-run with DARKMOON_KUBECONFIG=1 or:${RESET}"
    echo -e "${YELLOW}  docker compose -f docker-compose.yml -f docker-compose.kube.yml up -d${RESET}"
fi

echo -e "${BLUE}🔨 Rebuilding images (no cache)...${RESET}"
docker compose $COMPOSE_ARGS build --no-cache

echo -e "${BLUE}🚀 Recreating containers...${RESET}"
docker compose $COMPOSE_ARGS up -d --force-recreate

echo -e "${GREEN}✅ Darkmoon stack rebuilt CLEAN${RESET}"
# Azure AI Foundry / Azure OpenAI: the endpoint actually called, and the host the outbound firewall must allow
_dm_az_url="$(_dm_azure_effective_url "${SCRIPT_DIR}/${OPENCODE_ENV_FILE}")"
if [ -n "${_dm_az_url}" ]; then
  _dm_az_host="${_dm_az_url#https://}"; _dm_az_host="${_dm_az_host%%/*}"
  echo -e "${GREEN}   Azure endpoint called: ${_dm_az_url}${RESET}"
  echo -e "${YELLOW}   Outbound firewall: allow ${_dm_az_host}:443 (HTTPS). Another host: ./darkmoon.sh azure endpoint <url>${RESET}"
fi
if [ -n "${BACKUP_STAMP}" ] && [ -d "./darkmoon-settings.backup-${BACKUP_STAMP}" ]; then
  echo -e "${YELLOW}Your previous settings (custom agents included) are in ${SCRIPT_DIR}/darkmoon-settings.backup-${BACKUP_STAMP}${RESET}"
  echo -e "${YELLOW}Copy back what you need, e.g.: cp darkmoon-settings.backup-${BACKUP_STAMP}/agents/my-agent.md darkmoon-settings/agents/${RESET}"
fi
