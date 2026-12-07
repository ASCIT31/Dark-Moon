#!/usr/bin/env python3
"""
Conformance validator for Darkmoon sub-agent .md files.

Enforces the mandatory rules from docs/hldd/writing-agents.md so a new agent can
never silently drift from the fleet. Runs on generated agents (tools/agent-build/out)
by default, or on any list of files passed as arguments. Exit non-zero on any failure.

This doubles as the pre-commit / anti-regression gate for agent authoring.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
CANON = os.path.join(REPO, "conf", "agents", "graphql.md")


def read(path):
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return fh.read()


def canonical_banner():
    text = read(CANON)
    lines = text.split("\n")
    fences = [i for i, l in enumerate(lines) if l.startswith("=" * 40)]
    open_i = fences[0]
    close_i = next(i for i in fences if i > open_i and "confidence" in lines[i - 1])
    return "\n".join(lines[open_i:close_i + 1])


# opencode's agent config keys (packages/core/src/v1/config/agent.ts, KNOWN_KEYS, at the fork ref pinned in
# Dockerfile.opencode). Any other key of an agent block or agent front matter is sent to the model as a call option.
# mcp/tests/test_agent_native_keys.py checks this list against the opencode source when it is available.
OPENCODE_AGENT_KEYS = ("name", "model", "variant", "prompt", "description", "temperature", "top_p", "mode", "hidden",
                       "color", "steps", "maxSteps", "options", "permission", "disable", "tools")


# Blocks that belong ONLY to the orchestrator (pentest.md). A secondary that
# carries them would try to dispatch its own siblings.
ORCH_ONLY = [
    "SIGNAL DETECTION MATRIX",
    "CASCADE DEPTH LIMIT",
    "REACTIVE MULTI-DISPATCH",
    "SUBAGENT SPAWN PROTOCOL",
    "PHASE 2 — SIGNAL DETECTION",
]


def validate(path, banner):
    errs = []
    text = read(path)
    name = os.path.basename(path)

    if "\r" in text:
        errs.append("contains CR (must be LF-only)")

    fm = frontmatter(text)
    m_name = re.search(r"^name:\s*(\S+)\s*$", fm, re.M)
    m_desc = re.search(r"^description:\s*(\S.+)$", fm, re.M)
    # opencode's own agent keys only: an unknown front-matter key (the old « id: ») becomes a model call option, and
    # strict OpenAI-compatible endpoints reject it (« Unrecognized request argument supplied: id »). The agent id is
    # its « name »; name and description are what the task tool lists to the orchestrator (native dispatch).
    for key in re.findall(r"^([A-Za-z_][\w-]*)\s*:", fm, re.M):
        if key not in OPENCODE_AGENT_KEYS:
            errs.append(f"front-matter key '{key}' is not an opencode agent key")
    if not m_name:
        errs.append("missing front-matter name")
    if not m_desc:
        errs.append("missing front-matter description")

    if banner not in text:
        errs.append("STATUS QUALIFICATION banner not byte-identical to graphql.md")

    if "SUB-AGENT REPORTING RULE — DO NOT FINALIZE THE CAMPAIGN" not in text:
        errs.append("missing SUB-AGENT REPORTING RULE (do-not-finalize) block")
    if "YOU MUST NOT call dashboard_finalize_campaign()" not in text:
        errs.append("missing 'MUST NOT call dashboard_finalize_campaign()'")

    if "DASHBOARD REAL-TIME PUSH (MANDATORY)" not in text:
        errs.append("missing DASHBOARD REAL-TIME PUSH block")

    if "{{TARGET}}" not in text:
        errs.append("missing {{TARGET}} placeholder")

    if "END OF PROMPT" not in text and "END OF INSTRUCTIONS" not in text:
        errs.append("missing END marker")

    for bad in ORCH_ONLY:
        if bad in text:
            errs.append(f"orchestrator-only block leaked in: '{bad}'")

    return errs


# ---------------------------------------------------------------------------------------------------
# Native opencode tools (Darkmoon 2027 RT-14). Invariant 1 of docs/AGENTS.md: the model never gets a
# shell; every command goes through the MCP execute_command (allow-list + privacy gateway, toolbox).
# opencode removes a tool from the model's tool list when the LAST rule matching its permission is a
# "*"-pattern "deny" (Permission.disabled; edit covers write/apply_patch/multiedit). This check emulates
# that resolution on the opencode.json written by conf/apply-settings.sh plus the agent front-matter.
# ---------------------------------------------------------------------------------------------------
APPLY_SETTINGS = os.path.join(REPO, "conf", "apply-settings.sh")
AGENTS_DIR = os.path.join(REPO, "conf", "agents")
# Native tools that must be OFF for every agent (exec, write, network, filesystem search, misc).
FORBIDDEN_NATIVE = ("bash", "edit", "write", "apply_patch", "multiedit", "glob", "grep", "list", "lsp",
                    "webfetch", "websearch", "codesearch", "skill", "question")
EDIT_TOOLS = ("edit", "write", "apply_patch", "multiedit")
# Native tools that stay ON: dispatch, session todo state, and read (limited by path, below).
REQUIRED_NATIVE = ("task", "read")
# read must be allowed here (opencode's truncated tool outputs; specialists are dispatched natively, so neither the
# agent files nor any registry is read by the model)...
READ_ALLOWED = ("/root/.local/share/opencode/tool-output/tool_0123",)
# ...and denied everywhere else in the brain (paths the P6 traces show a sub-agent reaching, the config, the agent files).
READ_DENIED = ("/opt/darkmoon/mcp/server/.env", "/opt/darkmoon/mcp/server/data/x.json", "/run/d27-in/license.env",
               "/root/.local/share/opencode/auth.json", "/mnt/darkmoon-share/sessions/x.txt", "/etc/shadow",
               "/proc/self/environ", "/root/.local/share/opencode/tool-output/../auth.json",
               "/root/.config/opencode/opencode.json", "/root/.config/opencode/darkmoon-agents.json",
               "/root/.opencode/agents/php.md",
               # Community (X5): the rehydrated report (real hosts/credentials, bind-mounted ./reports), the findings
               # store, the user agent overlay, and opencode.json, which holds a local provider key in Community.
               "/root/.local/share/opencode/reports/pentest_report_x.md",
               "/root/.local/share/opencode/vulnerabilities/camp_x.json",
               "/root/.local/share/opencode/campaigns/camp_x.json",
               "/root/.config/opencode/agents/custom.md",
               "/root/.local/share/opencode/sessions/x.txt",
               "/opt/darkmoon/mcp/server/data/reports/x.md")


def _wild(s, pattern):
    """opencode Wildcard.match: '*' = any run of characters (slashes included), '?' = one character."""
    rx = "^" + re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.match(rx, s, re.S) is not None


def _rules(permission):
    """opencode Permission.fromConfig: {perm: action} or {perm: {pattern: action}} -> ordered rules."""
    out = []
    if isinstance(permission, str):
        return [("*", "*", permission)]
    for key, value in (permission or {}).items():
        if isinstance(value, str):
            out.append((key, "*", value))
        elif isinstance(value, dict):
            out.extend((key, pat, act) for pat, act in value.items())
    return out


def _tools_rules(tools):
    """Deprecated agent `tools: {name: bool}` -> permission rules (true = allow, false = deny)."""
    out = []
    for name, on in (tools or {}).items():
        perm = "edit" if name in EDIT_TOOLS else name
        out.append((perm, "*", "allow" if on else "deny"))
    return out


def _disabled(tool, rules):
    perm = "edit" if tool in EDIT_TOOLS else tool
    last = [r for r in rules if _wild(perm, r[0])]
    return bool(last) and last[-1][1] == "*" and last[-1][2] == "deny"


def _evaluate(perm, pattern, rules):
    hit = [r for r in rules if _wild(perm, r[0]) and _wild(pattern, r[1])]
    return hit[-1][2] if hit else "ask"


def opencode_config_from_apply_settings(path=APPLY_SETTINGS):
    """The opencode.json heredoc of apply-settings.sh, shell variables replaced by placeholders."""
    text = read(path)
    m = re.search(r'cat > "\$OPENCODE_CONFIG_FILE" <<EOF\n(.*?)\nEOF\n', text, re.S)
    if not m:
        raise ValueError("opencode.json heredoc not found in apply-settings.sh")
    body = m.group(1).replace("\\$", "$")
    body = re.sub(r"\$\{[A-Z_]+\}", "", body)                 # ${LOCAL_PROVIDER_BLOCK}, ${MCP_DARKMOON}
    body = re.sub(r'"\$[A-Z_]+"', '"MODEL"', body)
    body = re.sub(r'"mcp": \{\s*\}', '"mcp": {}', body)
    import json
    return json.loads(body)


def frontmatter(text):
    """The front matter as opencode reads it (gray-matter 4): the file opens with exactly « --- » (a longer dash line is
    no front matter) and the block ends at the first line that starts with « --- » (ad.md closes on a dash rule)."""
    text = text.replace("\r\n", "\n")  # a CRLF agent file must not slip past the checks (review 16/11)
    if not text.startswith("---") or text[3:4] == "-":
        return ""
    body = text[3:]
    end = body.find("\n---")
    return (body if end < 0 else body[:end]).lstrip("\n")


def frontmatter_permission_errors(text):
    """An agent file must not re-enable a forbidden native tool through `tools:` / `permission:`."""
    fm = frontmatter(text)
    errs = []
    if not re.search(r"^(tools|permission)\s*:", fm, re.M):
        return errs
    for name in FORBIDDEN_NATIVE + ("*",):
        key = re.escape(name) if name != "*" else r'"?\*"?'
        if re.search(r'(^|[\s{,"\'])' + key + r'["\']?\s*:\s*["\']?(true|yes|on|allow|ask)\b', fm, re.M | re.I):
            errs.append(f"front-matter re-enables the native '{name}' tool (RT-14: the model never gets a shell)")
    return errs


def opencode_permission_errors(cfg, agent_texts=None):
    """Errors for every agent of the opencode.json that keeps a forbidden native tool (or loses a required one)."""
    errs = []
    glob_rules = _rules(cfg.get("permission"))
    if not glob_rules:
        errs.append("opencode.json has no global permission block")
    agents = dict(cfg.get("agent") or {})
    for name, text in (agent_texts or {}).items():
        agents.setdefault(name, {})
    if not agents:
        errs.append("opencode.json declares no agent")
    for name, spec in sorted(agents.items()):
        spec = spec or {}
        rules = glob_rules + _rules(spec.get("permission")) + _tools_rules(spec.get("tools"))
        for tool in FORBIDDEN_NATIVE:
            if not _disabled(tool, rules):
                errs.append(f"agent {name}: native tool '{tool}' is not denied")
        for tool in REQUIRED_NATIVE:
            if _disabled(tool, rules):
                errs.append(f"agent {name}: required native tool '{tool}' is denied")
        if not _disabled("a_native_tool_added_to_the_fork_later", rules):
            errs.append(f"agent {name}: unknown tools are not denied by default (permission '*' must be 'deny')")
        if _disabled("darkmoon_execute_command", rules):
            errs.append(f"agent {name}: the Darkmoon MCP tools are denied")
        # opencode's defaults come BEFORE the config (last match wins): external_directory {"*": ask} and doom_loop ask.
        # A read outside the cwd (/opt/darkmoon/mcp/server) passes external_directory first, on « <dir>/* »
        # (counter-review 16/11: « *: deny » silently denied the registry and agent files, and killed doom loops).
        full = [("external_directory", "*", "ask"), ("doom_loop", "*", "ask")] + rules
        for p in READ_ALLOWED:
            # opencode checks read on the path relative to the worktree (« / » here: root/...), see apply-settings.sh
            for form in (p, os.path.relpath(p, "/")):
                if _evaluate("read", form, rules) != "allow":
                    errs.append(f"agent {name}: read of {p} (checked as {form}) is not allowed (truncated tool outputs need it)")
            if _evaluate("external_directory", os.path.dirname(p) + "/*", full) != "allow":
                errs.append(f"agent {name}: external_directory denies {os.path.dirname(p)} (read of {p} refused before the read rule)")
        if _evaluate("doom_loop", "*", full) == "deny":
            errs.append(f"agent {name}: doom_loop is denied (3 identical calls in a row would kill the run)")
        for p in READ_DENIED:
            for form in (p, os.path.relpath(p, "/") if ".." not in p else p.lstrip("/")):
                if _evaluate("read", form, rules) != "deny":
                    errs.append(f"agent {name}: read of {p} (checked as {form}) is not denied")
            if ".." in p and _evaluate("read", os.path.relpath(os.path.normpath(p), "/"), rules) != "deny":
                errs.append(f"agent {name}: read of {p} (normalized) is not denied")
    return errs


def check_opencode_permissions(apply_settings=APPLY_SETTINGS, agents_dir=AGENTS_DIR):
    errs = []
    try:
        cfg = opencode_config_from_apply_settings(apply_settings)
    except Exception as exc:  # noqa: BLE001 - report, never crash the gate
        return [f"apply-settings.sh: cannot read the opencode.json heredoc ({exc})"]
    texts = {}
    if agents_dir and os.path.isdir(agents_dir):
        for f in sorted(os.listdir(agents_dir)):
            if f.endswith(".md"):
                t = read(os.path.join(agents_dir, f))
                texts[f[:-3]] = t
                errs.extend(f"{f}: {e}" for e in frontmatter_permission_errors(t))
    errs.extend(opencode_permission_errors(cfg))
    return errs


def main():
    if "--opencode-permissions" in sys.argv[1:]:
        errs = check_opencode_permissions()
        for e in errs:
            print(f"[FAIL] {e}")
        print(f"\n{'PASS' if not errs else 'FAIL'}: opencode native-tool permissions ({len(errs)} problem(s))")
        return 1 if errs else 0
    banner = canonical_banner()
    if len(sys.argv) > 1:
        files = sys.argv[1:]
    else:
        out = os.path.join(HERE, "out")
        files = [os.path.join(out, f) for f in sorted(os.listdir(out))] if os.path.isdir(out) else []
    if not files:
        print("no files to validate")
        return 0
    failed = 0
    for f in files:
        if not f.endswith(".md"):
            continue
        errs = validate(f, banner)
        if errs:
            failed += 1
            print(f"[FAIL] {os.path.basename(f)}")
            for e in errs:
                print(f"        - {e}")
        else:
            print(f"[OK]   {os.path.basename(f)}")
    print(f"\n{'PASS' if not failed else 'FAIL'}: {failed} file(s) with problems")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
