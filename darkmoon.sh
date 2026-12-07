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
if docker compose version >/dev/null 2>&1; then
  DC=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  DC=(docker-compose)
else
  echo "❌ Neither 'docker compose' (v2 plugin) nor 'docker-compose' (legacy) is available." >&2
  echo "   Install the Docker Compose v2 plugin: https://docs.docker.com/compose/install/" >&2
  exit 1
fi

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