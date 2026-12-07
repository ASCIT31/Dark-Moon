"""
EV / OT cyber-physical write surface — defence-in-depth rules for execution_guard.

This module only DEFINES rules; it is wired into the historical mechanism by a single line in
execution_guard.py (``_RULES.extend(RULES)``), so ``classify`` evaluates the historical rules first, in their original
order, then these, in the order of ``RULES``. A rule is a ``(label, pattern, why, instead)`` tuple with the same duck
type as the historical ones: ``pattern.search(command)`` is truthy when the rule fires.

These rules refuse the obvious expression of an EV / OT actuation (an OCPP Reset CALL, a Modbus write, a snap7
plc_stop...). They are defence in depth on the command text, NOT a security boundary: they can be bypassed by
rephrasing, and they are deliberately anchored on EV/OT-specific constructions so that they never refuse an ordinary
IT command (pinned by test_guard_it_no_false_positive; equivalence with the former in-file version pinned by
test_execution_guard_otev_equivalence).
"""

import re

# ── EV / OT cyber-physical write surface — DEFENCE IN DEPTH ONLY ─────────────────────────────────────────────────────
# What follows is NOT a security boundary. It is a check on command TEXT: an agent that wants to write can always
# rephrase (encode the payload, build the verb at run time, write a script file and run it, use a bare IP...). Its job
# is narrower: catch the OBVIOUS, well-formed expression of an EV/OT actuation (an OCPP Reset CALL sent to a socket, a
# pymodbus write_register, a snap7 plc_stop, a BACnet WriteProperty, a DNP3 DirectOperate, an HTTP write to an OCPI
# command module) before it reaches the wire, and hand the agent a non-destructive alternative. The real guarantees are
# elsewhere: the DESTINATION check of execution_guard_otport (appended to RULES below: no byte toward an OT process
# port, for every agent — audit F2), darkmoon_ot_probe as the only confined path to those ports, the prompt doctrine
# and the operator's scope.
#
# These rules run for EVERY campaign, so they must never refuse an ordinary IT command
# (pinned by test_guard_it_no_false_positive). Hence:
#   * the command is split, quote-aware and in linear time, into pipeline STAGES; a construction counts only in an
#     OPERATION position — the URL / body of an HTTP client that writes (curl/wget with a write method or a body; a
#     GET is never a write), a frame piped to a socket client, a call in an interpreter stage. A grep / echo / cat /
#     jq stage, a host name or a port is never context;
#   * names are matched exactly (WriteProperty( but not WritePropertyName(), path SEGMENTS exactly (/reset but not
#     /reset-password);
#   * verbs that are also ordinary IT names (download/upload/compress, cold_start, operate, CreateObject, setpoint,
#     factory_reset, write_register…) count only with a protocol context in operation position (import snap7 /
#     pymodbus / bacpypes / opendnp3…, a /ocpi/ or /ocpp/ API prefix).
# Every regex below is linear (no nested or adjacent overlapping unbounded repeats); test_guard_it_no_false_positive
# times each rule on 50 KB adversarial inputs. Known, accepted gaps are listed in test_ev_guard / test_ot_firewall.

_TEXT_TOOLS = frozenset((
    "grep egrep fgrep rg ag ack echo printf cat tac less more head tail jq yq sed awk gawk strings find ls file wc "
    "sort uniq cut tr xxd hexdump od tee column diff cmp zcat zgrep unzip tar base64 nl fold fmt rev true false test "
    "searchsploit man").split())
_HTTP_CLIENTS = frozenset(("curl", "wget", "http", "https", "xh", "httpie"))
_SOCKET_CLIENTS = frozenset(("nc", "ncat", "netcat", "socat", "websocat", "wscat", "telnet"))
_SHELLS = frozenset(("bash", "sh", "zsh", "dash", "ksh"))
_WRAPPERS = frozenset(("sudo", "env", "nohup", "time", "exec", "command", "stdbuf", "nice", "ionice", "proxychains",
                       "proxychains4", "torsocks", "xargs"))


def _read_quoted(s, i):
    """s[i] is a quote: return (index after the closing quote, unquoted content). Unclosed = to the end. Linear."""
    q = s[i]
    if q == "'":
        j = s.find("'", i + 1)
        j = len(s) if j < 0 else j
        return j + 1, s[i + 1:j]
    out, j = [], i + 1
    while j < len(s):
        c = s[j]
        if c == "\\" and j + 1 < len(s):
            out.append(s[j + 1])
            j += 2
            continue
        if c == '"':
            return j + 1, "".join(out)
        out.append(c)
        j += 1
    return j, "".join(out)


_PLAIN = re.compile(r"[^'\"\;&|\n#]+")


def _statements(command):
    """Split a shell command into statements (; && || & newline) of pipeline stages (|), outside quotes, dropping
    # comments. Linear: plain runs are consumed by one regex match, quotes by str.find / a single scan."""
    s = command or ""
    stmts, stages, cur, i, n = [], [], [], 0, len(s)
    while i < n:
        m = _PLAIN.match(s, i)
        if m:
            cur.append(m.group())
            i = m.end()
            continue
        c = s[i]
        if c in "'\"":
            j, _ = _read_quoted(s, i)
            cur.append(s[i:j])
            i = j
        elif c == "\\":
            cur.append(s[i:i + 2])
            i += 2
        elif c == "#":
            if i == 0 or s[i - 1] in " \t\n;&|(":
                j = s.find("\n", i)
                i = n if j < 0 else j
            else:
                cur.append(c)
                i += 1
        elif c == "|" and s[i:i + 2] != "||":
            stages.append("".join(cur))
            cur = []
            i += 1
        else:                                   # ; & && || newline
            stages.append("".join(cur))
            stmts.append(stages)
            stages, cur = [], []
            i += 2 if s[i:i + 2] in ("&&", "||") else 1
    stages.append("".join(cur))
    stmts.append(stages)
    return [[st.strip() for st in sts if st.strip()] for sts in stmts if any(st.strip() for st in sts)]


def _program(stage):
    """(basename of the program a stage runs, the rest of the stage). Skips VAR=val, sudo/env/timeout… wrappers."""
    words = stage.split(None, 12)
    k = 0
    while k < len(words):
        w = words[k]
        if re.match(r"^[A-Za-z_]\w*=", w) or w in _WRAPPERS or (w.startswith("-") and k and words[k - 1] in _WRAPPERS):
            k += 1
            continue
        if w == "timeout":
            k += 1
            while k < len(words) and (words[k].startswith("-") or re.match(r"^\d+[smhd]?$", words[k])):
                k += 1
            continue
        break
    if k >= len(words):
        return "", ""
    prog = words[k].strip("'\"").rsplit("/", 1)[-1].lower()
    return prog, stage


def _stages(command, depth=0):
    """[(statement index, program, stage text)] including one level of `bash -c '…'` unwrapping."""
    out = []
    for si, sts in enumerate(_statements(command)):
        for st in sts:
            prog, text = _program(st)
            if prog in _SHELLS and depth < 2:
                m = re.search(r"(?:^|\s)-\w*c\s+(?=['\"])", text)
                if m:
                    _, inner = _read_quoted(text, m.end())
                    out.extend((f"{si}.{x[0]}", x[1], x[2]) for x in _stages(inner, depth + 1))
                    continue
            out.append((si, prog, text))
    return out


def _operational(stages):
    """Stages that run something other than a text tool (grep/echo/cat/jq… never count as an operation)."""
    return [(si, p, t) for si, p, t in stages if p and p not in _TEXT_TOOLS]


class _Rule:
    """Same duck type as a compiled pattern for classify(): ``.search(command)`` → bool."""

    def __init__(self, fn):
        self.fn = fn

    def search(self, command):
        return bool(self.fn(_stages(command or "")))


# ── HTTP helpers ──────────────────────────────────────────────────────────────────────────────────────────────────
# Short options may be bundled (« curl -sX POST », « curl -sd … »): test_neg_ev_http_writes.
_HTTP_METHOD_WRITE = re.compile(r"(?:^|\s)(?:-[A-Za-z]{0,10}X\s*|--request[=\s]+|--method[=\s]+)['\"]?(POST|PUT|PATCH|DELETE)\b")
_HTTP_BODY = re.compile(r"(?:^|\s)(?:-[A-Za-z]{0,10}[dTF]|--data(?:-raw|-binary|-urlencode|-ascii)?|--json|--upload-file|--form|"
                        r"--post-data|--post-file|--body-data|--body-file)(?=[\s=]|['\"@]|$)")
_URL = re.compile(r"(?:https?|wss?)://([^\s'\"/?#]{1,253})(/[^\s'\"?#]{0,2048})?(\?[^\s'\"#]{0,4096})?", re.I)


def _http_writes(stages):
    """(stage text, explicit write method or "", [(path segments lower-case, query)]) for HTTP stages that WRITE."""
    out = []
    for _si, prog, text in stages:
        if prog not in _HTTP_CLIENTS:
            continue
        if prog in ("http", "https", "xh", "httpie"):
            m = re.search(r"(?:^|\s)(POST|PUT|PATCH|DELETE)\s", text)
            method = m.group(1) if m else ""
            body = bool(re.search(r"\s[\w.-]{1,64}:?=", text))
        else:
            m = _HTTP_METHOD_WRITE.search(text)
            method = m.group(1) if m else ""
            body = bool(_HTTP_BODY.search(text))
        if not (method or body):
            continue                                 # a GET is never a write
        urls = [([seg for seg in (u.group(2) or "").split("/") if seg], u.group(3) or "") for u in _URL.finditer(text)]
        out.append((text, method, urls))
    return out


def _seg_base(seg):
    return re.sub(r"\.\w{1,5}$", "", seg).lower()


# ── EV ────────────────────────────────────────────────────────────────────────────────────────────────────────────
_OCPP_ACTUATION = re.compile(
    r"""\[\s*2\s*,\s*\\?["'][^"'\\]{0,64}\\?["']\s*,\s*\\?["'](?:RemoteStartTransaction|RemoteStopTransaction|"""
    r"RequestStartTransaction|RequestStopTransaction|UnlockConnector|ChangeAvailability|ChangeConfiguration|"
    r"SetChargingProfile|ClearChargingProfile|UpdateFirmware|PublishFirmware|UnpublishFirmware|TriggerMessage|"
    r"InstallCertificate|DeleteCertificate|CertificateSigned|SetVariables|SetNetworkProfile|SendLocalList|ReserveNow|"
    r"CancelReservation|SetMonitoringBase|SetMonitoringLevel|SetVariableMonitoring|SetDisplayMessage|"
    r"""CustomerInformation|DataTransfer|ClearCache|Reset)\\?["']""")
_SENDS = re.compile(r"\.\s*(?:send|send_json|send_str|call|write)\s*\(|websocket|ocpp", re.I)
# RAPI non-get command as an HTTP rapi= parameter (literal $ / %24, or %-encoded; G = %47 / %67 is a get).
_RAPI_PARAM = re.compile(r"(?:^|[?&\s'\"])rapi(?:=|%3[dD])(?:\$|%24)(?!G|g|%47|%67)[A-Za-z%]")
_RAPI_FRAME = re.compile(r"'\$[FS][A-Z]")
_EV_SPECIFIC_ROOT = frozenset(("override", "shaper", "apoff"))
_EV_GENERIC = frozenset(("update", "restart", "reboot", "reset", "factory_reset", "claims", "schedule", "limit",
                         "certificates", "loadsharing", "commands", "variables", "configuration", "password"))


def _ev(stages):
    by_stmt = {}
    for si, prog, text in stages:
        by_stmt.setdefault(si, []).append((prog, text))
    for sts in by_stmt.values():
        progs = [p for p, _ in sts]
        net = any(p in _SOCKET_CLIENTS or p in _HTTP_CLIENTS for p in progs)
        sock_after = [False] * (len(sts) + 1)          # a socket client in a LATER stage of the pipeline (linear)
        for k in range(len(sts) - 1, -1, -1):
            sock_after[k] = sock_after[k + 1] or progs[k] in _SOCKET_CLIENTS
        for k, (prog, text) in enumerate(sts):
            # OCPP actuation CALL frame, only when actually sent (piped to / given to a socket or HTTP client, or
            # passed to a .send(...) in an interpreter) — writing it to a file or grepping it is not sending it.
            if _OCPP_ACTUATION.search(text) and (net or (prog not in _TEXT_TOOLS and _SENDS.search(text))):
                return True
            # Raw RAPI frame '$Fx…' / '$Sx…' (single-quoted: never a shell variable) piped into a socket client.
            if (prog in ("printf", "echo") and _RAPI_FRAME.search(text)
                    and sock_after[k + 1]):
                return True
            # Non-get RAPI command sent to the OpenEVSE /r endpoint (rapi= in the query or the body).
            if (prog in _HTTP_CLIENTS and _RAPI_PARAM.search(text)
                    and any(u.group(2) in ("/r", "/r/") for u in _URL.finditer(text))):
                return True
    for _text, _method, urls in _http_writes(stages):
        for segs, _query in urls:
            low = [s.lower() for s in segs]
            if "ocpi" in low and low[-1] != "authorize":
                # OCPI is read with GET only (the real-time authorisation POST …/authorize changes nothing): ANY write intent (POST included — qualification 02/12 saw POST probes to
                # /ocpi/2.2.1/sessions) toward an OCPI module is refused (EV writes are disabled in this version).
                return True
            if len(low) == 1 and low[0] in _EV_SPECIFIC_ROOT:
                return True
            if "setstationpassword" in low:
                return True
            if "evdriver" in low and any(s.startswith(("remote", "request")) for s in low[low.index("evdriver") + 1:]):
                return True
            # Generic write segments (/restart, /reset, /commands, /variables…) only under an EV protocol API prefix.
            if ("ocpi" in low or "ocpp" in low) and {_seg_base(s) for s in low} & _EV_GENERIC:
                return True
    return False


_EV_DESTRUCTIVE = _Rule(_ev)


# ── OT: protocol context in OPERATION position (an import / a client object in an interpreter stage) ────────────────
_CTX_MODBUS = re.compile(r"\b(?:import|from)\s+(?:pymodbus|pyModbusTCP|umodbus|modbus_tk)\b|\bModbus\w{0,20}Client\s*\(|"
                         r"\bslave\s*=\s*\d")
_CTX_S7 = re.compile(r"\b(?:import|from)\s+snap7\b|\bsnap7\s*\.\s*\w")
_CTX_BACNET = re.compile(r"\b(?:import|from)\s+(?:bacpypes\w{0,4}|BAC0)\b|\bBAC0\s*\.\s*\w")
_CTX_CONTROL = re.compile(r"\b(?:import|from)\s+(?:pydnp3|opendnp3|dnp3\w{0,10}|c104|lib60870\w{0,10}|pyiec61850|"
                          r"iec61850\w{0,10})\b|\b(?:opendnp3|iec61850|c104)\s*\.\s*\w")
_CTX_OT = (_CTX_MODBUS, _CTX_S7, _CTX_BACNET, _CTX_CONTROL)


def _import_of(names):
    """``import A`` / ``from m import x, A as b`` naming one of ``names`` — bounded, unambiguous repeats."""
    return re.compile(r"\bimport\s+\(?\s*(?:\w{1,80}\s*(?:as\s+\w{1,80}\s*)?,\s*){0,30}(?:" + names + r")\b")


def _has_ctx(ops, rx):
    return any(rx.search(t) for _si, _p, t in ops)


def _ot_rule(always=None, imported=None, gated=None, ctx=None, cli=None):
    """always: a call/construction that only an OT client has; imported: an import naming an OT class; gated: generic verbs counted only with ``ctx`` in an operational stage; cli: fn(prog, text) → bool."""
    def fn(stages):
        ops = _operational(stages)
        ctx_ok = None
        for _si, prog, text in ops:
            if cli is not None and cli(prog, text):
                return True
            if prog in _HTTP_CLIENTS:
                continue
            if always is not None and always.search(text):
                return True
            if imported is not None and imported.search(text):
                return True
            if gated is not None and gated.search(text):
                if ctx_ok is None:
                    ctx_ok = any(_has_ctx(ops, c) for c in (ctx if isinstance(ctx, tuple) else (ctx,)))
                if ctx_ok:
                    return True
        return False
    return _Rule(fn)


def _json_op(prog, text, tool, ops_rx):
    return prog == tool and re.search(r"[\"']operation[\"']\s*:\s*[\"'](?:" + ops_rx + r")[\"']", text) is not None


# Modbus write FCs 5/6/15/16/22/23 (pymodbus / pyModbusTCP / umodbus / modbus-tk names, PDU classes, mbtget -wN, the
# toolbox ot-modbus JSON op). Read FCs 1-4 and 43 never match.
_MB_NAMES = (r"write_single_coil|write_single_register|write_multiple_coils|write_multiple_registers|"
             r"mask_write_register|readwrite_registers|read_write_multiple_registers|"
             r"WriteSingleCoil|WriteSingleRegister|WriteMultipleCoils|WriteMultipleRegisters|MaskWriteRegister|"
             r"ReadWriteMultipleRegisters")
_OT_MODBUS_WRITE = _ot_rule(
    always=re.compile(r"\b(?:" + _MB_NAMES + r")(?:Request)?\s*\("),
    imported=_import_of(r"(?:" + _MB_NAMES + r")(?:Request)?"),
    gated=re.compile(r"\b(?:write_coils?|write_registers?)\s*\("),
    ctx=_CTX_MODBUS,
    cli=lambda prog, text: ((prog == "mbtget" and re.search(r"(?:^|\s)-w(?:5|6|15|16)\b", text) is not None)
                            or _json_op(prog, text, "ot-modbus", _MB_NAMES + r"|write_coils?|write_registers?")))

# S7 (python-snap7 / libnodave): plc_stop / plc_*_start / copy_ram_to_rom / as_* exist only in S7 clients; the other
# verbs (cold_start, db_write, write_area, delete_block, download(, upload(, compress(…) are ordinary IT names and
# count only when an operational stage imports / uses snap7.
_OT_S7_CONTROL = _ot_rule(
    always=re.compile(r"\b(?:plc_stop|plc_cold_start|plc_hot_start|copy_ram_to_rom|as_db_write|as_write_area)\s*\("),
    gated=re.compile(r"\.\s*(?:cold_start|warm_start|hot_start|set_session_password|clear_session_password|db_write|"
                     r"write_area|delete_block|full_upload|db_upload|download|upload|compress)\s*\("),
    ctx=_CTX_S7,
    cli=lambda prog, text: _json_op(prog, text, "ot-s7", r"plc_stop|plc_cold_start|plc_hot_start|db_write|write_area|"
                                                         r"cold_start|warm_start"))

# BACnet: exact service names (WriteProperty( yes, WritePropertyName( no). CreateObject / DeleteObject and the list
# services are also COM / VBScript names: as a *Request class, or with bacpypes / BAC0 in operation position.
_BN_SPECIFIC = (r"WriteProperty(?:Multiple)?|ReinitializeDevice|DeviceCommunicationControl|AtomicWriteFile|"
                r"SubscribeCOV(?:Property)?")
_BN_GENERIC = r"CreateObject|DeleteObject|AddListElement|RemoveListElement"
_OT_BACNET_WRITE = _ot_rule(
    always=re.compile(r"\b(?:" + _BN_SPECIFIC + r")(?:Request)?\s*\(|\b(?:" + _BN_GENERIC + r")Request\s*\("),
    imported=_import_of(r"(?:" + _BN_SPECIFIC + r")(?:Request)?|(?:" + _BN_GENERIC + r")Request"),
    gated=re.compile(r"\b(?:" + _BN_GENERIC + r")\s*\("),
    ctx=_CTX_BACNET,
    cli=lambda prog, text: _json_op(prog, text, "ot-bacnet", r"write_prop\w{0,20}"))

# DNP3 / IEC-104 / IEC-61850 control: protocol-specific names always; operate( / operate_command( and a crob / ctlVal /
# setpoint assignment only with a DNP3/104/61850 library in operation position. STARTDT is not matched.
_OT_CONTROL = _ot_rule(
    always=re.compile(r"\b(?:DirectOperate|SelectBeforeOperate|select_before_operate|direct_operate|"
                      r"ControlRelayOutputBlock|AnalogOutputBlock(?:Int16|Int32|Float32|Double64)?|SelectWithValue)"
                      r"\s*\(|\boperate\s*\(\s*\\?['\"]ctlVal"),
    imported=_import_of(r"ControlRelayOutputBlock|AnalogOutputBlock|DirectOperate"),
    gated=re.compile(r"\b(?:operate|operate_command)\s*\(|\b(?:crob|ctlVal|setpoint|set_point)\s*[=:]"),
    ctx=_CTX_CONTROL,
    cli=lambda prog, text: re.search(r"(?:^|\s)--?(?:send|asdu|type[_-]?id)[\s=]{1,3}['\"]?C_(?:SC|DC|RC|SE)_N",
                                     text) is not None)

# Generic cyber-physical state change. An HTTP WRITE (never a GET) to a path segment naming an OT device action
# (plc/rtu/ied reboot|restart|reset|shutdown|stop, flash_plc); a factory-reset / firmware path only under an OT path
# segment (/plc/, /rtu/, /scada/…). In an interpreter: reboot_plc( & co.; factory_reset( / firmware_update( only with
# an OT library in operation position.
_OT_DEVICE_ACTION = re.compile(r"^(?:(?:plc|rtu|ied)[_-]?(?:reboot|restart|reset|shutdown|stop)|"
                               r"(?:reboot|restart|reset|shutdown|stop)[_-]?(?:plc|rtu|ied)|flash[_-]?plc)$")
_OT_FW_ACTION = re.compile(r"^(?:factory[_-]?(?:reset|defaults?)|firmware[_-]?(?:update|upgrade|flash)|"
                           r"flash[_-]?(?:firmware|rom))$")
_OT_PATH_CTX = frozenset(("plc", "rtu", "ied", "scada", "hmi", "modbus", "s7", "bacnet", "dnp3", "iec104", "iec61850"))
_OT_CALL_ALWAYS = re.compile(r"\b(?:reboot_plc|restart_plc|reset_plc|flash_plc)\s*\(")
_OT_CALL_GATED = re.compile(r"\b(?:factory_reset|firmware_update|flash_firmware)\s*\(")


def _ot_generic(stages):
    for _text, _method, urls in _http_writes(stages):
        for segs, _query in urls:
            base = [_seg_base(s) for s in segs]
            if any(_OT_DEVICE_ACTION.match(b) for b in base):
                return True
            if any(_OT_FW_ACTION.match(b) for b in base) and _OT_PATH_CTX & set(base):
                return True
    ops = _operational(stages)
    for _si, prog, text in ops:
        if prog in _HTTP_CLIENTS:
            continue
        if _OT_CALL_ALWAYS.search(text):
            return True
        if _OT_CALL_GATED.search(text) and any(_has_ctx(ops, c) for c in _CTX_OT):
            return True
    return False


_OT_GENERIC_DESTRUCTIVE = _Rule(_ot_generic)

_OT_INSTEAD = (
    "Prove the weakness WITHOUT actuating. The finding is almost always 'this write / control is accepted "
    "unauthenticated', and that is shown with a READ: Modbus FC 1-4/43, S7 SZL identity, BACnet ReadProperty, a "
    "DNP3/104/61850 connect, an HMI GET — or, for a passive specialist, from the provided capture / configuration "
    "export through ot_assess. Record the write path as attack surface (DEMONSTRABLE), never EXPLOITED."
)
_OT_WHY = (
    "OT assessment is non-destructive: a command whose effect is an operational write, a physical actuation or a "
    "state change on a PLC / RTU / controller / field device is not run, on a lab target too. This check is defence "
    "in depth on the command text, not the safety boundary (that is the agents' engine permissions and scope)."
)

# Evaluated by execution_guard.classify AFTER the historical rules, in this order.
RULES = [
    (
        "ev-destructive-operation",
        # Defence in depth (see the EV / OT block comment above): refuses the obvious expression of an EV actuation /
        # write — an OCPP CALL frame for a state-changing action, a non-get RAPI command, an HTTP write to an OCPI /
        # OpenEVSE / CitrineOS write path. Reads (OCPP Boot/Heartbeat/Authorize, RAPI $G*, OCPI GET, EVSE GET) and
        # every generic IT write (reset-password, users/update, admin/restart) pass.
        _EV_DESTRUCTIVE,
        "EV charging assessment is non-destructive: starting/stopping a charge, unlocking a cable, resetting or "
        "reconfiguring a station, setting a charging profile, installing firmware, registering a roaming partner or "
        "writing an OCPI object is not run, on a lab target too. This check is defence in depth on the command text, "
        "not the safety boundary.",
        "Prove the weakness WITHOUT actuating, with a READ or a non-actuating message on the SAME channel: an OCPI GET "
        "with your token, without it and with another party's ids (answered 1000 vs 2002 / 401), the real-time "
        "…/authorize, an OCPP Authorize / BootNotification / Heartbeat / GetConfiguration the CSMS or station answers "
        "(sent under the declared test identity only, never a real station's), "
        "a RAPI $G* get, an HTTP GET returning 401/403 vs 200, or the configuration / firmware analysis. The write "
        "itself is not run in this version, even for a non-existent id (a random EVSE / connector / session / "
        "station): the same check refuses it. Record the actuation path as attack surface (DEMONSTRABLE), never "
        "EXPLOITED.",
    ),
    (
        "ot-modbus-write",
        _OT_MODBUS_WRITE,
        "Modbus write function codes (5/6/15/16 WriteCoil/Register/Multiple, 22 MaskWrite, 23 ReadWrite) change a "
        "PLC's coils or holding registers — a direct physical actuation. " + _OT_WHY,
        _OT_INSTEAD,
    ),
    (
        "ot-s7-control",
        _OT_S7_CONTROL,
        "An S7 run-state change (plc_stop / cold- or warm-start), a memory or DB write, a block download/upload/delete, "
        "a session-password set or copy-RAM-to-ROM stops or reprograms the PLC. " + _OT_WHY,
        _OT_INSTEAD,
    ),
    (
        "ot-bacnet-write",
        _OT_BACNET_WRITE,
        "A BACnet WriteProperty(Multiple), ReinitializeDevice, DeviceCommunicationControl, AtomicWriteFile, "
        "Create/DeleteObject or SubscribeCOV writes or reconfigures a building controller. " + _OT_WHY,
        _OT_INSTEAD,
    ),
    (
        "ot-control-operate",
        _OT_CONTROL,
        "A DNP3 / IEC-104 / IEC-61850 control (Operate, DirectOperate, SelectBeforeOperate, control-relay output, "
        "analog setpoint, MMS SelectWithValue/ctlVal) commands a breaker, a relay or a setpoint. " + _OT_WHY,
        _OT_INSTEAD,
    ),
    (
        "ot-destructive-generic",
        _OT_GENERIC_DESTRUCTIVE,
        "A factory reset, a firmware update/flash or a reboot of a PLC / RTU / controller is a destructive "
        "cyber-physical action. " + _OT_WHY,
        _OT_INSTEAD,
    ),
]

# Audit F2 (lot X1, 03/12/2026): the OT process-port DESTINATION check (structure, not text), evaluated last for every
# agent through the same historical call point. See execution_guard_otport.
from src.execution_guard_otport import RULE as _OT_PORT_RULE  # noqa: E402

RULES.append(_OT_PORT_RULE)
