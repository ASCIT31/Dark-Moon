"""CAN / UDS / J1939 / CANopen statistics and rules (shared by candump and pcap SocketCAN / DoIP), candump
logs (python-can or built-in reader) and DBC databases (cantools or built-in parser)."""
import hashlib
import io
import re
from collections import Counter

from .core import _txt, Refused


# ════════════════════════════════════════════════ CAN / UDS (shared) ══════════════════════════════════════════
UDS = {0x10: "DiagnosticSessionControl", 0x11: "ECUReset", 0x14: "ClearDiagnosticInformation",
       0x19: "ReadDTCInformation", 0x22: "ReadDataByIdentifier", 0x23: "ReadMemoryByAddress",
       0x24: "ReadScalingDataByIdentifier", 0x27: "SecurityAccess", 0x28: "CommunicationControl",
       0x29: "Authentication", 0x2A: "ReadDataByPeriodicIdentifier", 0x2C: "DynamicallyDefineDataIdentifier",
       0x2E: "WriteDataByIdentifier", 0x2F: "InputOutputControlByIdentifier", 0x31: "RoutineControl",
       0x34: "RequestDownload", 0x35: "RequestUpload", 0x36: "TransferData", 0x37: "RequestTransferExit",
       0x38: "RequestFileTransfer", 0x3D: "WriteMemoryByAddress", 0x3E: "TesterPresent", 0x85: "ControlDTCSetting",
       0x87: "LinkControl"}
UDS_SENSITIVE = {0x27: "medium", 0x2E: "high", 0x31: "medium", 0x34: "high", 0x36: "high", 0x11: "medium",
                 0x3D: "high", 0x2F: "high", 0x23: "medium", 0x35: "medium", 0x28: "medium", 0x85: "low", 0x14: "low"}
NRC = {0x10: "generalReject", 0x11: "serviceNotSupported", 0x12: "subFunctionNotSupported",
       0x13: "incorrectMessageLength", 0x22: "conditionsNotCorrect", 0x24: "requestSequenceError",
       0x31: "requestOutOfRange", 0x33: "securityAccessDenied", 0x35: "invalidKey", 0x36: "exceededNumberOfAttempts",
       0x37: "requiredTimeDelayNotExpired", 0x78: "responsePending", 0x7E: "subFunctionNotSupportedInActiveSession",
       0x7F: "serviceNotSupportedInActiveSession"}


J1939_PGN = {0x0000: "TSC1", 0xD900: "DM14_memory_access_request", 0xD800: "DM15_memory_access_response",
             0xD700: "DM16_binary_transfer", 0xFED3: "DM11_clear_active_dtcs", 0xFECC: "DM3_clear_previous_dtcs",
             0xFECA: "DM1_active_dtcs", 0xFECB: "DM2_previous_dtcs", 0xEA00: "request", 0xEC00: "TP.CM",
             0xEB00: "TP.DT", 0xEE00: "address_claimed", 0xEF00: "proprietary_A", 0xDA00: "ISO15765_physical",
             0xDB00: "ISO15765_functional", 0xF004: "EEC1", 0xFEF1: "CCVS1", 0xFEEC: "vehicle_id",
             0xFEDA: "software_id", 0xFDC5: "ecu_id"}


def _diag_id(can_id, ext):
    """(is_diagnostic_id, confident). Standard OBD/UDS identifiers are confident; 0x600-0x7FF is a heuristic."""
    if ext:
        return ((can_id >> 16) & 0x1FFF) in (0x18DA, 0x18DB), True
    if can_id == 0x7DF or 0x7E0 <= can_id <= 0x7EF:
        return True, True
    return 0x600 <= can_id <= 0x7FF, False


class CanStats:
    def __init__(self):
        self.frames = 0
        self.ids = Counter()
        self.first, self.last = {}, {}
        self.ifaces = Counter()
        self.error_frames = 0
        self.rtr = 0
        self.fd = 0
        self.uds_req = Counter()
        self.uds_pos = Counter()
        self.uds_neg = Counter()
        self.obd = Counter()
        self.ecus = set()
        self.seeds = {}
        self.sa = Counter()
        self.sessions = Counter()
        self.heuristic_ids = set()
        self.authentication_service = False
        self.j1939, self.j1939_requested, self.j1939_sources = Counter(), Counter(), set()
        self.canopen, self.canopen_written = Counter(), set()

    def frame(self, ts, can_id, ext, data, iface=None, rtr=False, err=False, fd=False):
        self.frames += 1
        if iface:
            self.ifaces[_txt(iface, 16)] += 1
        if err:
            self.error_frames += 1
            return
        if rtr:
            self.rtr += 1
        if fd:
            self.fd += 1
        key = f"0x{can_id:08X}" if ext else f"0x{can_id:03X}"
        if key in self.ids or len(self.ids) < 4096:
            self.ids[key] += 1
            if ts is not None:
                self.first.setdefault(key, ts)
                self.last[key] = ts
        if not rtr:
            self._uds(can_id, ext, data)
            if ext:
                self._j1939(can_id, data)
            else:
                self._canopen(can_id, data)

    def _j1939(self, can_id, d):
        pf = (can_id >> 16) & 0xFF
        pgn = (can_id >> 8) & (0x3FF00 if pf < 240 else 0x3FFFF)
        if pgn in self.j1939 or len(self.j1939) < 512:
            self.j1939[pgn] += 1
        self.j1939_sources.add(can_id & 0xFF) if len(self.j1939_sources) < 256 else None
        if pgn == 0xEA00 and len(d) >= 3:                 # Request PGN: what is asked for
            req = d[0] | d[1] << 8 | (d[2] & 3) << 16
            if req in self.j1939_requested or len(self.j1939_requested) < 128:
                self.j1939_requested[req] += 1

    def _canopen(self, can_id, d):
        if can_id == 0x000 and len(d) == 2:
            cs = {0x01: "start", 0x02: "stop", 0x80: "pre-operational", 0x81: "reset_node",
                  0x82: "reset_communication"}.get(d[0])
            if cs:
                self.canopen[f"nmt:{cs}"] += 1
        elif 0x601 <= can_id <= 0x67F and len(d) == 8:
            ccs = d[0] >> 5
            name = {1: "sdo_download_initiate", 2: "sdo_upload_initiate", 0: "sdo_download_segment",
                    3: "sdo_upload_segment", 4: "sdo_abort", 6: "sdo_block_download"}.get(ccs)
            if name:
                self.canopen[name] += 1
                if ccs in (1, 6) and len(self.canopen_written) < 64:
                    self.canopen_written.add((can_id - 0x600, f"0x{d[1] | d[2] << 8:04X}", d[3]))
        elif 0x701 <= can_id <= 0x77F and len(d) == 1:
            self.canopen["heartbeat"] += 1

    def _uds(self, can_id, ext, d):
        diag, confident = _diag_id(can_id, ext)
        if not diag or len(d) < 2:
            return
        pci = d[0] >> 4
        if pci == 0:
            ln = d[0] & 0x0F
            if ln == 0 and len(d) > 8:                 # CAN FD single frame escape
                ln, p = d[1], d[2:2 + d[1]]
            else:
                p = d[1:1 + ln]
            if not confident and (ln == 0 or ln > 7 or len(p) != ln):
                return
        elif pci == 1:
            ln = ((d[0] & 0x0F) << 8) | d[1]
            p = d[6:] if ln == 0 else d[2:]
        else:
            return
        if not p:
            return
        self.uds_payload(f"0x{can_id:08X}" if ext else f"0x{can_id:03X}", p, confident, obd=not ext,
                         heuristic_id=None if confident else can_id)

    def uds_payload(self, ecu, p, confident=True, obd=False, heuristic_id=None):
        """One UDS PDU (service id first) seen for `ecu` (request target / response source). Shared by CAN
        (ISO-TP single / first frames) and DoIP diagnostic messages."""
        if not p:
            return
        sid = p[0]
        kind = None
        if sid == 0x7F and len(p) >= 3:
            kind = "neg"
        elif sid in UDS:
            kind = "req"
        elif (sid - 0x40) in UDS:
            kind = "pos"
        elif confident and obd and 0x01 <= sid <= 0x0A:
            kind = "obd"
        elif confident and obd and 0x41 <= sid <= 0x4A:
            kind = "obd-resp"
        if kind is None:
            return
        if heuristic_id is not None:
            self.heuristic_ids.add(heuristic_id)
        if kind == "req":
            self.uds_req[sid] += 1
            if len(self.ecus) < 64:
                self.ecus.add(ecu)
            if sid == 0x27 and len(p) >= 2:
                self.sa["requestSeed" if p[1] & 1 else "sendKey"] += 1
            elif sid == 0x10 and len(p) >= 2:
                self.sessions[{1: "default", 2: "programming", 3: "extended"}.get(p[1] & 0x7F, f"0x{p[1] & 0x7F:02X}")] += 1
            elif sid == 0x29:
                self.authentication_service = True
        elif kind == "pos":
            rs = sid - 0x40
            self.uds_pos[rs] += 1
            if rs == 0x27 and len(p) >= 2:
                if p[1] & 1:
                    seed = bytes(p[2:])
                    k = (ecu, p[1])
                    if seed and (k in self.seeds or len(self.seeds) < 256):
                        self.seeds.setdefault(k, []).append(hashlib.sha256(seed).hexdigest()[:16]
                                                            if any(seed) else "zero")
                else:
                    self.sa["keyAccepted"] += 1
        elif kind == "neg":
            self.uds_neg[(p[1], p[2])] += 1
            if p[1] == 0x27:
                self.sa[NRC.get(p[2], f"nrc_0x{p[2]:02X}")] += 1
        elif kind == "obd":
            self.obd[sid] += 1

    def summary(self, top=50):
        ids = []
        for k, n in self.ids.most_common(top):
            e = {"id": k, "frames": n}
            if n > 1 and k in self.first and self.last[k] > self.first[k]:
                e["rate_hz"] = round((n - 1) / (self.last[k] - self.first[k]), 3)
            ids.append(e)
        s = {"frames": self.frames, "unique_ids": len(self.ids), "top_ids": ids, "error_frames": self.error_frames,
             "remote_frames": self.rtr, "can_fd_frames": self.fd}
        if self.ifaces:
            s["interfaces"] = dict(self.ifaces)
        if self.uds_req or self.uds_pos or self.uds_neg or self.obd:
            s["uds"] = {"requests": {UDS[k]: v for k, v in self.uds_req.items()},
                        "positive_responses": {UDS[k]: v for k, v in self.uds_pos.items()},
                        "negative_responses": {f"{UDS.get(a, hex(a))}:{NRC.get(b, hex(b))}": v
                                               for (a, b), v in self.uds_neg.most_common(20)},
                        "obd_modes": {f"0x{k:02X}": v for k, v in self.obd.items()},
                        "request_ids": sorted(self.ecus), "security_access": dict(self.sa),
                        "sessions_requested": dict(self.sessions),
                        "heuristic_ids": [f"0x{i:03X}" for i in sorted(self.heuristic_ids)][:20]}
        if self.j1939:
            s["j1939"] = {"top_pgns": {f"0x{k:05X}" + (f" {J1939_PGN[k]}" if k in J1939_PGN else ""): v
                                       for k, v in self.j1939.most_common(30)},
                          "source_addresses": len(self.j1939_sources),
                          "requested_pgns": {f"0x{k:05X}": v for k, v in self.j1939_requested.most_common(20)},
                          "note": "PGN derived from every 29-bit identifier (J1939 assumed for extended ids)"}
        if self.canopen:
            s["canopen_candidates"] = {"services": dict(self.canopen),
                                       "sdo_writes": [{"node": n, "index": i, "subindex": si}
                                                      for n, i, si in sorted(self.canopen_written)][:30],
                                       "note": "heuristic: CANopen pre-defined connection set COB-IDs"}
        return s

    def observations(self, rep):
        ev_base = {"request_ids": sorted(self.ecus)[:20]}
        for sid, sev in UDS_SENSITIVE.items():
            n = self.uds_req.get(sid, 0)
            if not n:
                continue
            ev = dict(ev_base, requests=n, positive_responses=self.uds_pos.get(sid, 0),
                      negative_responses=sum(v for (a, _), v in self.uds_neg.items() if a == sid))
            if sid == 0x27:
                ev["security_access"] = dict(self.sa)
                if self.sa.get("keyAccepted"):
                    sev = "high"
            rep.observe(f"uds-{UDS[sid].lower()}", sev, f"UDS {UDS[sid]} (0x{sid:02X}) observed on the bus",
                        "Sensitive diagnostic service seen in clear on CAN; whoever reaches the bus can replay or "
                        "drive it. Key / data values are never printed.", ev)
        if self.sessions.get("programming"):
            rep.observe("uds-programming-session", "medium", "UDS programming session requested",
                        "DiagnosticSessionControl 0x02 (reprogramming) observed.", dict(ev_base, count=self.sessions["programming"]))
        for (ecu, lvl), seeds in self.seeds.items():
            if len(seeds) >= 2 and len(set(seeds)) == 1 and seeds[0] != "zero":
                rep.observe("uds-static-seed", "high", "SecurityAccess seed does not change between requests",
                            "The same seed was returned for every requestSeed: the seed/key exchange is replayable.",
                            {"responder_id": ecu, "level": lvl, "seeds_observed": len(seeds)})
            elif "zero" in seeds:
                rep.observe("uds-zero-seed", "info", "SecurityAccess zero seed (level already unlocked)",
                            "A zero seed means the level was unlocked at that moment.", {"responder_id": ecu, "level": lvl})
        mem = {J1939_PGN[k]: v for k, v in self.j1939.items() if k in (0xD900, 0xD800, 0xD700)}
        if mem:
            rep.observe("j1939-memory-access", "high", "J1939 memory access (DM14 / DM15 / DM16) observed",
                        "Memory access requests read or write ECU memory / calibration (seed-key protected at best).",
                        {"pgns": mem})
        clr = {J1939_PGN[k]: v for k, v in self.j1939.items() if k in (0xFED3, 0xFECC)}
        clr.update({"request:" + J1939_PGN[k]: v for k, v in self.j1939_requested.items() if k in (0xFED3, 0xFECC)})
        if clr:
            rep.observe("j1939-clear-dtc", "medium", "J1939 diagnostic trouble codes cleared (DM11 / DM3)",
                        "Clearing DTCs erases evidence of faults / tampering.", {"pgns": clr})
        if self.j1939.get(0x0000):
            rep.observe("j1939-tsc1", "medium", "J1939 TSC1 torque / speed control messages",
                        "TSC1 overrides engine torque / speed; any node on the bus can send it (no authentication).",
                        {"frames": self.j1939[0x0000]})
        nmt = {k: v for k, v in self.canopen.items() if k in ("nmt:stop", "nmt:reset_node", "nmt:reset_communication",
                                                              "nmt:pre-operational")}
        if nmt:
            rep.observe("canopen-nmt-commands", "high", "CANopen NMT stop / reset commands (heuristic)",
                        "NMT commands on COB-ID 0x000 stop or reset nodes; CANopen has no authentication.",
                        {"commands": nmt})
        if self.canopen_written:
            rep.observe("canopen-sdo-writes", "medium", "CANopen SDO downloads (object dictionary writes, heuristic)",
                        "SDO downloads change node parameters (PDO mapping, node id, bitrate, application objects).",
                        {"writes": [{"node": n, "index": i, "subindex": si}
                                    for n, i, si in sorted(self.canopen_written)][:20]})
        if self.uds_req and not self.authentication_service:
            rep.observe("uds-no-authentication", "low", "No UDS Authentication service (0x29) observed",
                        "Access control relies on SecurityAccess seed/key (if any). Absence in a capture is "
                        "« not observed », not proof of absence.", ev_base)


# ════════════════════════════════════════════════ candump ═════════════════════════════════════════════════════
_CANDUMP_L = re.compile(r"\((\d{1,12}\.\d{1,9})\)\s+(\S{1,16})\s+([0-9A-Fa-f]{1,8})#(#?)([0-9A-Fa-f.]*|R\d?)\s*$")
_CANDUMP_C = re.compile(r"(?:\((\d{1,12}\.\d{1,9})\)\s+)?(\S{1,16})\s+([0-9A-Fa-f]{1,8})\s+\[(\d{1,2})\]\s*"
                        r"(remote request|(?:[0-9A-Fa-f]{2} ?)*)\s*$")


def _candump_python_can(rep, data):
    """python-can CanutilsLogReader (maintained reader of the `candump -l` format). None when unavailable or when
    the file is not in that format (the built-in parser also reads the console format)."""
    try:
        from can.io import CanutilsLogReader
    except Exception:  # noqa: BLE001
        return None
    text = data.decode("latin-1")
    lines = 0
    for ln in text.splitlines():                   # every line must be a well-formed `-l` record, else built-in
        ln = ln.strip()
        if not ln:
            continue
        lines += 1
        m = _CANDUMP_L.match(ln) if len(ln) <= 512 else None
        if m is None:
            return None
        hexdata = "" if m.group(5).startswith("R") else m.group(5).replace(".", "")[1 if m.group(4) else 0:]
        if len(hexdata) % 2 or len(hexdata) > 128:
            return None
    can = CanStats()
    try:
        for k, m in enumerate(CanutilsLogReader(io.StringIO(text))):
            if k >= 5_000_000:
                break
            can.frame(m.timestamp, m.arbitration_id & 0x1FFFFFFF, m.is_extended_id, bytes(m.data),
                      str(m.channel) if m.channel is not None else None, m.is_remote_frame, m.is_error_frame,
                      bool(m.is_fd))
    except Exception as exc:  # noqa: BLE001
        rep.error(f"python-can could not read the log ({type(exc).__name__}); built-in parser used")
        return None
    return can, lines


def analyse_candump(rep, data):
    pc = _candump_python_can(rep, data)
    if pc is not None and pc[0].frames:
        can, lines = pc
        _candump_report(rep, can, lines, max(0, lines - can.frames), "python-can")
        return
    can = CanStats()
    unparsed, lines = 0, 0
    for raw in data.split(b"\n"):
        line = raw.decode("latin-1").strip()
        if not line:
            continue
        lines += 1
        if len(line) > 512:
            unparsed += 1
            continue
        m = _CANDUMP_L.match(line)
        if m:
            ts, iface, cid, fdmark, payload = m.groups()
            idv = int(cid, 16)
            ext = len(cid) > 3
            rtr = payload.startswith("R")
            hexdata = "" if rtr else payload.replace(".", "")
            if fdmark:
                hexdata = hexdata[1:]                     # CAN FD flags nibble
            if len(hexdata) % 2 or len(hexdata) > 128:
                unparsed += 1
                continue
            err = ext and bool(idv & 0x20000000)
            can.frame(float(ts), idv & 0x1FFFFFFF, ext, bytes.fromhex(hexdata), iface, rtr, err, bool(fdmark))
            continue
        m = _CANDUMP_C.match(line)
        if m:
            ts, iface, cid, dlc, payload = m.groups()
            idv = int(cid, 16)
            ext = len(cid) > 3
            rtr = payload.startswith("remote")
            hexdata = "" if rtr else payload.replace(" ", "")
            if len(hexdata) % 2 or len(hexdata) > 128:
                unparsed += 1
                continue
            err = ext and bool(idv & 0x20000000)
            can.frame(float(ts) if ts else None, idv & 0x1FFFFFFF, ext, bytes.fromhex(hexdata), iface, rtr, err,
                      len(dlc) == 2)
            continue
        unparsed += 1
    if not can.frames:
        raise Refused("no candump frame recognised (expected `(ts) can0 123#DEADBEEF` or `can0 123 [4] DE AD BE EF`)")
    _candump_report(rep, can, lines, unparsed, "builtin")


def _candump_report(rep, can, lines, unparsed, decoder):
    """Summary + observations of a candump log, whichever reader (python-can or built-in) produced the frames."""
    rep.level = "decoded"
    s = can.summary()
    ts = list(can.first.values()) + list(can.last.values())
    if ts:
        s["duration_s"] = round(max(ts) - min(ts), 6)
    s["lines"] = lines
    s["unparsed_lines"] = unparsed
    s["decoder"] = decoder
    rep.summary = s
    if unparsed:
        rep.error(f"{unparsed} line(s) not recognised as candump frames")
    can.observations(rep)


# ════════════════════════════════════════════════ dbc ═════════════════════════════════════════════════════════
_BO = re.compile(r"BO_\s+(\d{1,10})\s+(\w{1,128})\s*:\s*(\d{1,3})\s+(\w{1,128})")
_SG = re.compile(r"SG_\s+(\w{1,128})\s*(?:M|m\d{1,6}M?)?\s*:\s*(\d{1,4})\|(\d{1,4})@([01])([+-])")
_VAL = re.compile(r"VAL_\s+(\d{1,10})\s+(\w{1,128})\s")
_BU = re.compile(r"BU_\s*:(.*)")
DIAG_NAME = re.compile(r"(?i)diag|uds|obd|xcp|ccp|kwp|tester|flash|bootload|calib")
SEC_NAME = re.compile(r"(?i)immo|secur|seed|key|auth|secoc|crypt|fresh|theft|challenge|token|pin(?:code)?$|"
                      r"(?:^|_)mac(?:$|_)|cmac")
SECOC_NAME = re.compile(r"(?i)secoc|authenticator|freshness|(?:^|_)(?:c?mac|fv|trunc_?mac)(?:$|_)")
SAFETY_NAME = re.compile(r"(?i)brake|steer|throttle|torque|accel|gear|airbag|(?:^|_)abs(?:$|_)|(?:^|_)esc(?:$|_)")
INTEGRITY_NAME = re.compile(r"(?i)counter|cnt|alive|crc|chks|checksum|rolling")


def _dbc_builtin(text):
    msgs, cur, nodes, vals = [], None, [], 0
    for raw in text.splitlines():
        if len(raw) > 4096:
            continue
        line = raw.strip()
        if line.startswith("BO_ "):
            m = _BO.match(line)
            cur = None
            if m:
                raw_id = int(m.group(1))
                cur = {"id": raw_id & 0x1FFFFFFF, "ext": bool(raw_id & 0x80000000) or (raw_id & 0x1FFFFFFF) > 0x7FF,
                       "name": m.group(2), "dlc": int(m.group(3)), "senders": [m.group(4)], "signals": []}
                if len(msgs) < 20000:
                    msgs.append(cur)
        elif line.startswith("SG_ ") and cur is not None:
            m = _SG.match(line)
            if m and len(cur["signals"]) < 512:
                cur["signals"].append({"name": m.group(1), "start": int(m.group(2)), "length": int(m.group(3)),
                                       "byte_order": "little_endian" if m.group(4) == "1" else "big_endian",
                                       "signed": m.group(5) == "-"})
        elif line.startswith("VAL_ "):
            if _VAL.match(line):
                vals += 1
        elif line.startswith("BU_"):
            m = _BU.match(line)
            if m:
                nodes = m.group(1).split()[:200]
    return msgs, nodes, vals


def _dbc_cantools(text, cantools):
    db = cantools.database.load_string(text, database_format="dbc")
    msgs = []
    for m in db.messages[:20000]:
        msgs.append({"id": m.frame_id, "ext": bool(getattr(m, "is_extended_frame", m.frame_id > 0x7FF)),
                     "name": m.name, "dlc": m.length, "senders": list(getattr(m, "senders", []) or []),
                     "signals": [{"name": s.name, "start": s.start, "length": s.length,
                                  "byte_order": s.byte_order, "signed": bool(getattr(s, "is_signed", False))}
                                 for s in m.signals[:512]]})
    vals = sum(1 for m in db.messages for s in m.signals if getattr(s, "choices", None))
    return msgs, [n.name for n in db.nodes][:200], vals


def analyse_dbc(rep, data, use_cantools=True):
    text = data.decode("utf-8", "replace")
    if not re.search(r"(?m)^[ \t]*(BO_|BU_|VERSION)\b", text[:4 * 1024 * 1024]):
        raise Refused("not a DBC file (no BO_/BU_/VERSION markers)")
    decoder = "builtin"
    cantools = None
    if use_cantools:
        try:
            import cantools  # noqa: F811 — optional, maintained parser
        except Exception:  # noqa: BLE001
            cantools = None
    msgs = None
    if cantools is not None:
        try:
            msgs, nodes, vals = _dbc_cantools(text, cantools)
            decoder = "cantools"
        except Exception as exc:  # noqa: BLE001
            rep.error(f"cantools rejected the DBC ({type(exc).__name__}); built-in parser used")
    if msgs is None:
        msgs, nodes, vals = _dbc_builtin(text)
    if not msgs and not nodes:
        raise Refused("DBC markers present but no message (BO_) nor node (BU_) definition")
    rep.level = "decoded" if decoder == "cantools" else "metadata"
    sigs = [s for m in msgs for s in m["signals"]]
    rep.summary = {"decoder": decoder, "messages": len(msgs), "signals": len(sigs), "nodes": nodes,
                   "value_tables": vals, "extended_ids": sum(1 for m in msgs if m["ext"]),
                   "messages_sample": [{"id": f"0x{m['id']:X}", "name": m["name"], "dlc": m["dlc"],
                                        "senders": m["senders"][:4], "signals": [s["name"] for s in m["signals"]][:12]}
                                       for m in msgs[:30]],
                   "note": "a bus description is evidence for the analyst, not a vulnerability"}
    diag = [m for m in msgs if _diag_id(m["id"], m["ext"])[1] and _diag_id(m["id"], m["ext"])[0]
            or DIAG_NAME.search(m["name"])]
    if diag:
        rep.observe("diagnostic-messages", "info", "Diagnostic / calibration messages described",
                    "UDS / OBD / XCP-style frames are defined: they are the entry points of reprogramming and "
                    "calibration attacks if reachable from an exposed bus segment.",
                    {"messages": [{"id": f"0x{m['id']:X}", "name": m["name"]} for m in diag[:30]], "count": len(diag)})
    secs = [(m["name"], s["name"]) for m in msgs for s in m["signals"] if SEC_NAME.search(s["name"])]
    secs += [(m["name"], None) for m in msgs if SEC_NAME.search(m["name"])]
    if secs:
        rep.observe("security-signals", "info", "Security / immobiliser related messages or signals",
                    "Names suggest immobiliser, seed/key, authentication or MAC content; check whether they are "
                    "protected (SecOC) and how they are validated.",
                    {"items": [{"message": a, "signal": b} for a, b in secs[:40]], "count": len(secs)})
    secoc = [s["name"] for s in sigs if SECOC_NAME.search(s["name"])]
    if msgs and not secoc:
        rep.observe("no-secoc", "low", "No SecOC MAC / freshness signal described",
                    "No signal looks like a message authenticator or freshness value: frames are likely "
                    "unauthenticated. Risk factor, not a vulnerability: SecOC may be configured outside the DBC "
                    "(AUTOSAR ARXML).", {"messages": len(msgs)})
    weak = [m["name"] for m in msgs if SAFETY_NAME.search(m["name"] + " " + " ".join(s["name"] for s in m["signals"]))
            and not any(INTEGRITY_NAME.search(s["name"]) for s in m["signals"])]
    if weak:
        rep.observe("safety-without-counter", "low", "Safety-relevant messages without alive counter / checksum",
                    "Brake / steering / torque-type messages without counter or CRC signal: replay and injection "
                    "are not detected by the receivers (E2E protection absent from the description).",
                    {"messages": weak[:30], "count": len(weak)})
