/**
 * Darkmoon run context plugin — which OpenCode run a Darkmoon MCP call belongs to.
 *
 * The Darkmoon MCP is ONE long-lived server shared by every OpenCode process of the container (several
 * `opencode run`, the TUI and its sessions, their sub-agents). A tool call reaching it carries nothing that says
 * which run sent it, so the campaign of a call used to be guessed (latest root session of the newest store file):
 * two concurrent campaigns merged into one.
 *
 * This plugin adds the id of the OpenCode session that runs the tool (the orchestrator's session, or a sub-agent's
 * child session) to the arguments of every `darkmoon_*` MCP call, under `__darkmoon_session`, from the public
 * `tool.execute.before` hook (fired for MCP tools with the session id; no opencode core patching). It always
 * overwrites the value, so the model cannot choose it. The MCP removes the argument before the tool validates its
 * arguments, walks the exact parent chain in OpenCode's store to the root session and derives the campaign's run
 * key from it (mcp/api/run_context.py). Same literal as SESSION_ARG there (checked by a test).
 */
const SESSION_ARG = "__darkmoon_session"
const MCP_PREFIX = "darkmoon_" // opencode names an MCP tool <server>_<tool>; the Darkmoon server is « darkmoon »

export const DarkmoonRunContextPlugin = async () => {
  return {
    "tool.execute.before": async (
      input: { tool?: string; sessionID?: string },
      output: { args?: Record<string, unknown> },
    ) => {
      if (!input || typeof input.tool !== "string" || !input.tool.startsWith(MCP_PREFIX)) return
      if (typeof input.sessionID !== "string" || !input.sessionID) return
      if (!output || typeof output.args !== "object" || output.args === null || Array.isArray(output.args)) return
      output.args[SESSION_ARG] = input.sessionID
    },
  }
}

export default DarkmoonRunContextPlugin
