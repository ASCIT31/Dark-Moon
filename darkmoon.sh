#!/usr/bin/env bash
set -euo pipefail

SERVICE="opencode"
APP_BIN="opencode"

# ------------------------------------------------------------
# Détection docker compose (plugin vs legacy)
# ------------------------------------------------------------
# Prefer the Compose v2 plugin (`docker compose`): the modern docker-compose.yml
# uses Compose-Spec features (e.g. the top-level `name:` key) that the legacy
# Python `docker-compose` v1 rejects ("'name' does not match any of the regexes").
# Only fall back to the legacy binary when the v2 plugin is genuinely unavailable.
_dm_detect_compose(){
  if docker compose version >/dev/null 2>&1; then
    DC=(docker compose)
  elif command -v docker-compose >/dev/null 2>&1; then
    DC=(docker-compose)
  else
    echo "❌ Neither 'docker compose' (v2 plugin) nor 'docker-compose' (legacy) is available." >&2
    echo "   Install the Docker Compose v2 plugin: https://docs.docker.com/compose/install/" >&2
    exit 1
  fi
}
# `azure` reads and writes .opencode.env only; it looks for Docker Compose when it recreates the container
[[ "${1:-}" == "azure" ]] || _dm_detect_compose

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
_dm_env_write(){  # <file> <key> [value]: replaces the key's lines by key=value (appended when absent); no value = removed
  local f="$1" k="$2" set=0 tmp
  [ $# -ge 3 ] && set=1
  [ -f "$f" ] || { [ $set -eq 1 ] || return 0; : > "$f" || return 1; }
  tmp="$(mktemp "${f}.XXXXXX")" || return 1
  if ! K="$k" V="${3:-}" S="$set" awk 'BEGIN{k=ENVIRON["K"]; line=k "=" ENVIRON["V"]; s=ENVIRON["S"]; done=0}
      { t=$0; sub(/^[ \t]+/, "", t) }
      index(t, k "=") == 1 || index(t, k " =") == 1 { if (s == 1 && !done) { print line; done=1 }; next }
      { print }
      END { if (s == 1 && !done) print line }' "$f" > "$tmp"; then rm -f "$tmp"; return 1; fi
  # written in place: the file keeps its owner and mode (chmod 600 is applied by the caller for secrets)
  cat "$tmp" > "$f" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
}

# ------------------------------------------------------------
# darkmoon.sh azure [status] | azure endpoint <url>|--reset [--no-restart]
# The Azure host the agent calls (AZURE_BASE_URL in ./.opencode.env), same rules and messages as Darkmoon Pro.
# ------------------------------------------------------------
dm_azure_usage(){ cat <<EOF2
usage: ./darkmoon.sh azure [status]
       ./darkmoon.sh azure endpoint <url> [--no-restart]
       ./darkmoon.sh azure endpoint <resource> services.ai|cognitiveservices|openai [--no-restart]
       ./darkmoon.sh azure endpoint --reset [--no-restart]

  <url>    any address the Azure / Foundry portal shows: project endpoint, Target URI, host alone
           (https://<resource>.services.ai.azure.com/api/projects/<project>, <resource>.services.ai.azure.com...);
           only its host is kept (.services.ai.azure.com, .openai.azure.com or .cognitiveservices.azure.com)
  <resource> services.ai   the resource name and the host suffix to call (the name alone: .openai.azure.com)
  --reset  remove AZURE_BASE_URL: back to the host the resource name gives (https://<resource>.openai.azure.com),
           or to the host of the local / custom URL when the provider comes from one
  Written to AZURE_BASE_URL in .opencode.env, then the opencode container is recreated.
EOF2
}
dm_azure(){
  local sub="${1:-status}" f="$(pwd)/.opencode.env" eff cur new arg="" restart=1 a
  [ $# -gt 0 ] && shift
  case "$sub" in
    status)
      [ $# -eq 0 ] || { dm_azure_usage >&2; return 2; }
      [ -f "$f" ] || { echo "✗ .opencode.env missing in $(pwd): run ./install.sh first" >&2; return 1; }
      eff="$(_dm_azure_effective_url "$f")"
      if [ -z "$eff" ]; then echo "• no Azure AI Foundry / Azure OpenAI provider in .opencode.env"; return 0; fi
      a="$(_dm_env_get "$f" AZURE_MODEL)"; [ -n "$a" ] || a="$(_dm_env_get "$f" OPENCODE_LOCAL_MODEL)"
      echo "Azure AI Foundry / Azure OpenAI"
      echo "  • deployment: ${a}"
      if [ "$(_dm_env_get "$f" AZURE_USE_COMPLETION_URLS)" = true ]; then echo "  • API: chat/completions"; else echo "  • API: responses"; fi
      echo "  • endpoint called: ${eff}"
      cur="$(_dm_env_get "$f" AZURE_BASE_URL)"
      if [ -n "$cur" ] && [ -z "$(_dm_azure_base_url "$cur")" ]; then
        echo "  ⚠ AZURE_BASE_URL in .opencode.env is not an accepted Azure endpoint: ignored (fix it: ./darkmoon.sh azure endpoint <url>)"
      fi
      return 0 ;;
    endpoint)
      local sfx="" npos=0
      for a in "$@"; do
        case "$a" in
          --no-restart) restart=0 ;;
          *) npos=$((npos + 1)); case $npos in 1) arg="$a" ;; 2) sfx="$a" ;; *) dm_azure_usage >&2; return 2 ;; esac ;;
        esac
      done
      [ -n "$arg" ] || { dm_azure_usage >&2; return 2; }
      if [ $npos -ge 2 ]; then
        # <resource> <suffix>: services.ai, cognitiveservices or openai (.azure.com and a leading dot tolerated)
        sfx="$(printf '%s' "$sfx" | LC_ALL=C tr 'A-Z' 'a-z')"; sfx="${sfx#.}"; sfx="${sfx%.azure.com}"
        case "$sfx" in services.ai|cognitiveservices|openai) ;; *) dm_azure_usage >&2; return 2 ;; esac
        case "$arg" in --reset|*[./:@]*) dm_azure_usage >&2; return 2 ;; esac
        arg="${arg}.${sfx}.azure.com"
      fi
      if [ "$arg" = --reset ]; then new=""
      else
        new="$(_dm_azure_base_url "$arg")"
        if [ -z "$new" ]; then
          echo "✗ not an accepted Azure endpoint: '${arg//[^[:print:]]/?}'" >&2
          echo "  paste any address the Azure portal shows, e.g. ./darkmoon.sh azure endpoint https://my-resource.services.ai.azure.com/api/projects/my-project" >&2
          echo "  (or my-resource.services.ai.azure.com, or: ./darkmoon.sh azure endpoint my-resource services.ai)" >&2
          echo "  refused: http://, a host other than <resource>.services.ai.azure.com / .openai.azure.com / .cognitiveservices.azure.com, a user name in the URL, a port other than 443" >&2
          return 2
        fi
      fi
      [ -f "$f" ] || { echo "✗ .opencode.env missing in $(pwd): run ./install.sh first" >&2; return 1; }
      [ -n "$(_dm_azure_effective_url "$f")" ] || { echo "✗ no Azure AI Foundry / Azure OpenAI provider in .opencode.env (configure it first: ./install.sh, option 4)" >&2; return 1; }
      cur="$(_dm_env_get "$f" AZURE_BASE_URL)"
      [ -z "$(_dm_azure_base_url "$cur")" ] || cur="$(_dm_azure_base_url "$cur")"
      if [ "$cur" = "$new" ]; then echo "✔ nothing to change: the agent calls $(_dm_azure_effective_url "$f")"; return 0; fi
      # another resource than the configured one receives the API key of .opencode.env: say it
      a="$(_dm_env_get "$f" AZURE_RESOURCE_NAME)"; [ -n "$a" ] || { a="$(_dm_azure_effective_url "$f")"; a="${a#https://}"; a="${a%%.*}"; }
      eff="${new#https://}"; eff="${eff%%.*}"
      if [ -n "$new" ] && [ -n "$a" ] && [ "$eff" != "$(printf '%s' "$a" | LC_ALL=C tr 'A-Z' 'a-z')" ]; then
        echo "⚠ the Azure resource changes: ${a} -> ${eff} (the API key of .opencode.env is sent to that resource: check it is yours)" >&2
      fi
      if [ -n "$new" ]; then _dm_env_write "$f" AZURE_BASE_URL "$new" || { echo "✗ could not write $f" >&2; return 1; }
      else _dm_env_write "$f" AZURE_BASE_URL || { echo "✗ could not write $f" >&2; return 1; }; fi
      chmod 600 "$f" 2>/dev/null || true
      case "$new" in *.openai.azure.com/*) [ -n "$sfx" ] || case "$arg" in *.*) ;; *)
        echo "→ a resource name alone gives <resource>.openai.azure.com; another host: ./darkmoon.sh azure endpoint ${arg} services.ai" ;; esac ;; esac
      echo "✔ AZURE_BASE_URL ${new:-removed}: the agent calls $(_dm_azure_effective_url "$f")"
      if [ $restart -eq 1 ]; then
        # .opencode.env is an env_file of the opencode service: recreating it applies the new value
        _dm_detect_compose
        "${DC[@]}" up -d --no-deps --force-recreate "$SERVICE" || { echo "✗ the opencode container could not be recreated" >&2; return 1; }
        echo "✔ opencode recreated"
      else echo "→ applied when the opencode container is next recreated (docker compose up -d --force-recreate opencode)"; fi ;;
    -h|--help|help) dm_azure_usage ;;
    *) dm_azure_usage >&2; return 2 ;;
  esac
}
if [[ "${1:-}" == "azure" ]]; then shift; dm_azure "$@"; exit $?; fi

# ------------------------------------------------------------
# TTY detection (pipe-safe)
# ------------------------------------------------------------
if [[ -t 0 ]]; then
  TTY_FLAGS=(-it)
else
  TTY_FLAGS=(-T)
fi

# ------------------------------------------------------------
# --log mode
# ------------------------------------------------------------
if [[ "${1:-}" == "--log" ]]; then
  if [[ $# -lt 2 ]]; then
    echo "Usage: $0 --log <session_id>"
    exit 1
  fi

  SESSION_ID="$2"

  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "$SERVICE" \
    bash -lc 'exec "$1" "$2"' bash "darkmoon-cli" "$SESSION_ID"
fi

# ------------------------------------------------------------
# Preflight: fail fast with a clear message if the configured
# on-prem LLM endpoint is unreachable from INSIDE the container.
# Without this, `opencode run` hangs silently — no output, no
# error, no logs — when ANTHROPIC_BASE_URL / OPENCODE_LOCAL_BASE_URL
# cannot be reached (see issue #28).
# ------------------------------------------------------------
preflight_provider_check() {
  local res
  res="$("${DC[@]}" exec -T "$SERVICE" bash -c '
    url="${ANTHROPIC_BASE_URL:-}"; mode="Anthropic (install.sh option 3)"
    if [ -z "$url" ]; then url="${OPENCODE_LOCAL_BASE_URL:-}"; mode="Local (install.sh option 2)"; fi
    [ -z "$url" ] && exit 0                         # cloud provider or none -> nothing to probe
    proto="${url%%://*}"; rest="${url#*://}"; hostport="${rest%%/*}"
    host="${hostport%%:*}"; port="${hostport##*:}"
    [ "$host" = "$port" ] && port=""                # no explicit port in URL
    [ -z "$port" ] && { [ "$proto" = https ] && port=443 || port=80; }
    # Pure-bash TCP connect (no curl in the image); detects the silent-hang case.
    if timeout 5 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null; then exit 0; fi
    printf "UNREACHABLE|%s|%s" "$mode" "$url"
    exit 3
  ' 2>/dev/null)" || true

  case "${res:-}" in
    UNREACHABLE\|*)
      local rest="${res#UNREACHABLE|}"
      local url="${rest#*|}"
      local mode="${rest%%|*}"
      {
        echo ""
        echo "❌ LLM endpoint not reachable from inside the Darkmoon container:"
        echo "      ${url}"
        echo "      (provider: ${mode})"
        echo ""
        echo "   The agent cannot run and would otherwise produce no output. Check:"
        echo "   • Network: the URL must be reachable FROM THE CONTAINER, not just your host."
        echo "     'localhost' / '127.0.0.1' point to the container itself — use the host LAN IP"
        echo "     or 'host.docker.internal', and confirm the server is actually running."
        echo "   • Protocol: option [3] expects an Anthropic Messages API endpoint (/v1/messages)."
        echo "     If your endpoint is OpenAI-compatible (e.g. blackbox, LiteLLM, Ollama), re-run"
        echo "     install.sh and choose [2] Local instead."
        echo ""
      } >&2
      exit 3
      ;;
  esac
}
preflight_provider_check

# ------------------------------------------------------------
# MCP readiness gate: a campaign (TUI, one-shot run, session resume) starts only when the
# persistent Darkmoon MCP answers the protocol and lists its campaign tools. A port that
# listens or a privacy socket left behind is not enough: opencode would then run the model
# with ZERO Darkmoon tools, spending tokens on a campaign that looks successful. The probe
# (mcp/src/mcp_readiness.py, in the image) takes < 1 s when the MCP is ready and waits at
# most DARKMOON_MCP_READY_TIMEOUT seconds (default 30) while it boots. It never stops the
# container. Exit codes: 0 ready, 3 not ready; anything else = an image without the probe.
# ------------------------------------------------------------
mcp_ready_gate() {
  local out rc=0 envs=()
  [ -n "${DARKMOON_MCP_READY_TIMEOUT:-}" ] && envs=(-e "DARKMOON_MCP_READY_TIMEOUT=${DARKMOON_MCP_READY_TIMEOUT}")
  out="$("${DC[@]}" exec -T ${envs[@]+"${envs[@]}"} "$SERVICE" bash -c \
    'cd /opt/darkmoon/mcp/server && exec .venv/bin/python -c "import sys; from src.mcp_readiness import main; sys.exit(main())"' \
    2>/dev/null)" || rc=$?
  case "$rc" in
    0) return 0 ;;
    3)
      {
        echo ""
        echo "❌ The Darkmoon MCP is not ready, so the campaign was NOT started (no model call)."
        echo "   ${out:-MCP NOT READY}"
        echo ""
        echo "   Without it the agent would run with no Darkmoon tool at all. Check:"
        echo "   • MCP boot log:  docker exec $SERVICE cat /tmp/darkmoon-mcp-boot.log"
        echo "   • Restart:       docker restart $SERVICE   (then launch again)"
        echo "   • Still booting? wait a few seconds, or raise DARKMOON_MCP_READY_TIMEOUT."
        echo ""
      } >&2
      exit 3
      ;;
    *)
      echo "⚠ MCP readiness probe unavailable in this image (rc=${rc}); launching without it." >&2
      return 0
      ;;
  esac
}
case "${1:-}" in
  -h|--help|-v|--version) ;;   # no campaign
  *) mcp_ready_gate ;;
esac

# ------------------------------------------------------------
# Privacy gate: the launch prompt is tokenised BEFORE the model by the OpenCode plugin darkmoon-privacy.ts, which the
# image declares in OpenCode's managed configuration (/etc/opencode/opencode.json: no user or project configuration can
# remove it). Two things still make OpenCode run without it, whatever the configuration says: « --pure » /
# OPENCODE_PURE (no external plugin at all), and a missing or unreadable plugin file (OpenCode ignores a plugin it
# cannot load and goes on). When prompt privacy is required, such a launch is refused HERE, before any model call.
# OPENCODE_PURE counts as set for exactly the values OpenCode 1.19.6 holds true: « 1 » or « true » in any case (Flag
# truthy, TUI plugins) and « yes », « on », « y » as written (Effect Config.boolean, server plugins: the privacy plugin).
# An image older than the managed declaration is NOT refused (rollback keeps working as before). Privacy switched off on
# purpose in the container environment (DARKMOON_PRIVACY=off, DARKMOON_PROMPT_TOKENIZE=0) is served as before.
# Exit codes of the check: 0 proceed, 3 refuse (reason on stdout); anything else = the check could not run: refuse.
# ------------------------------------------------------------
privacy_plugin_gate() {
  local why rc=0 pure=0 a
  for a in "$@"; do case "$a" in --pure|--pure=true|--pure=1) pure=1;; esac; done
  why="$("${DC[@]}" exec -T -e "DM_LAUNCH_PURE=${pure}" "$SERVICE" bash -c '
    off() { case "$(printf %s "$1" | tr "[:upper:]" "[:lower:]")" in 0|false|no|off) return 0;; esac; return 1; }
    off "${DARKMOON_PRIVACY:-1}" && exit 0
    off "${DARKMOON_PROMPT_TOKENIZE:-1}" && exit 0
    plugin=/opt/darkmoon/plugins/darkmoon-privacy.ts
    [ "${DM_LAUNCH_PURE:-0}" = 1 ] && { echo "the --pure option makes OpenCode run without any plugin"; exit 3; }
    case "${OPENCODE_PURE:-}" in
      1|[Tt][Rr][Uu][Ee]|yes|on|y) echo "OPENCODE_PURE is set in the container: OpenCode would run without any plugin"; exit 3;; esac
    [ -r "$plugin" ] || { echo "the privacy plugin file is missing or unreadable in this container ($plugin)"; exit 3; }
    exit 0
  ' 2>/dev/null)" || rc=$?
  [ "$rc" = 0 ] && return 0
  {
    echo ""
    echo "❌ Prompt privacy cannot be guaranteed for this launch, so it was NOT started (no model call)."
    if [ "$rc" = 3 ]; then echo "   Reason: ${why:-unknown}."; else echo "   Reason: the privacy check could not run in the container (rc=${rc})."; fi
    echo ""
    echo "   The launch prompt (TARGET, CREDS, SCOPE, TOKEN) would reach the model untokenised. Either:"
    echo "   • launch without --pure / remove OPENCODE_PURE from the container environment (or restore the plugin file); or"
    echo "   • switch prompt privacy off ON PURPOSE in the container environment (docker-compose.yml / .env):"
    echo "     DARKMOON_PROMPT_TOKENIZE=0 (and DARKMOON_PRIVACY=off to switch the whole gateway off), then recreate it."
    echo ""
  } >&2
  exit 3
}
case "${1:-}" in
  -h|--help|-v|--version) ;;   # no campaign
  *) privacy_plugin_gate "$@" ;;
esac

# ------------------------------------------------------------
# Default behaviour
# ------------------------------------------------------------
if [[ $# -eq 0 ]]; then
  # Mode interactif → TUI
  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "$SERVICE" \
    bash -lc 'exec "$1"' bash "$APP_BIN"
elif [[ "${1:0:1}" == "-" ]]; then
  # Le 1er argument est un flag (court ou long : -s, -c, -m,
  # --help, --version, --session, …). On passe la main directement
  # à `opencode` SANS la sous-commande `run`. C'est indispensable
  # pour -s/--session (continuer une session) et -c/--continue :
  # `opencode run` exigerait en plus un message positionnel et
  # échouerait avec "You must provide a message or a command".
  # Pour relancer une session en mode one-shot, mettre le message
  # en 1er : ./darkmoon.sh "mon prompt" -s <session_id>
  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "$SERVICE" \
    bash -lc 'app="$1"; shift; exec "$app" "$@"' bash "$APP_BIN" "$@"
else
  # Arguments positionnels = prompt one-shot. opencode exige la
  # sous-commande `run`, sinon il interprète la chaîne comme un cwd
  # et échoue avec "Failed to change directory to /<prompt>".
  #
  # Guard (ASCIT31/Dark-Moon-Front-API#39): a head-less one-shot run cannot use
  # opencode's free tier (opencode/big-pickle), the no-provider fallback written
  # by apply-settings.sh. opencode refuses it with "OpenCode's free tier can only
  # be used from within OpenCode", which reads as a cryptic failure. Detect that
  # model up front and say what to configure instead.
  _dm_model="$("${DC[@]}" exec -T "$SERVICE" python3 -c 'import json,os
p="/root/.config/opencode/opencode.json"
if not os.path.exists(p): p=os.path.expanduser("~/.config/opencode/opencode.json")
try:
    print(json.load(open(p)).get("model",""))
except Exception:
    print("")' 2>/dev/null | tr -d "[:space:]")"
  case "$_dm_model" in
    opencode/*)
      {
        echo ""
        echo "❌ No LLM provider is configured, so Darkmoon fell back to opencode's free"
        echo "   tier (model: ${_dm_model}). That tier CANNOT run head-less: opencode refuses"
        echo "   it with \"OpenCode's free tier can only be used from within OpenCode\"."
        echo ""
        echo "   Configure a real model, then re-run your campaign:"
        echo "   • Interactive:   ./install.sh --init"
        echo "   • By hand:       set the provider in .opencode.env (docs/full.md, II.3.b), then"
        echo "                    docker compose up -d --force-recreate opencode"
        echo ""
      } >&2
      exit 3
      ;;
  esac
  # A campaign is driven by the Darkmoon orchestrator (conf/agents/pentest.md): without --agent, `opencode run`
  # uses opencode's generic « build » agent, which has the Darkmoon tools but none of the orchestrator's method,
  # dispatch and safety rules. An explicit --agent given by the user still wins.
  AGENT_ARGS=(--agent pentest)
  for a in "$@"; do case "$a" in --agent|--agent=*) AGENT_ARGS=();; esac; done
  exec "${DC[@]}" exec "${TTY_FLAGS[@]}" "$SERVICE" \
    bash -lc 'app="$1"; shift; exec "$app" run "$@"' bash "$APP_BIN" "${AGENT_ARGS[@]}" "$@"
fi