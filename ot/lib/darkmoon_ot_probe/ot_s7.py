# Toolbox wrapper ot-s7 of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — S7comm identification (ADR-012, architecture v2 §4).

connect       : COTP connection request / confirm, then close. No S7 PDU.
read_identity : COTP connect, S7 Setup Communication, then two SZL reads (0x0011 module/order code, 0x001C component
                identification), then close.

The S7 request PDUs are assembled in-process with ``struct`` (Setup Communication and Read-SZL, index 0, for the two
allow-listed SZL ids only) — python-snap7 2.0.2 is a ctypes binding around native libsnap7 and ships no pure-python
S7 codec, so nothing here imports or links it. No write/control PDU is ever assembled (write var, PLC start/stop,
block up/download, password, compress, copy-RAM-to-ROM …), so no such frame is reachable. The envelope is unchanged:
every frame (COTP + S7) is decoded by a FINAL FRAME CHECK (``final_check``) before it is written, and that check — not
the builder — is the guarantee: it accepts only a COTP CR, the exact Setup Communication, or an SZL read of an allowed
id, and aborts on anything else. SZL replies are parsed by hand (``decode_szl``). Rack/slot select the destination TSAP.
"""
import ipaddress, json, os, re, socket, struct, sys, time

# S7comm identification is built and parsed in-process with struct — no native libsnap7, no I/O in the codec, and no
# dependency on a pure-python S7 codec module (python-snap7 2.0.2 is a ctypes binding and ships none). Only the two
# read PDUs below are ever produced; final_check() re-decodes the exact bytes before any write, so no write/control
# frame is reachable. The request layout is defined by SETUP_PARAM / SZL_PARAM, which final_check() enforces.
_S7_REF = 0x0100  # S7 PDU reference; its value is not checked by final_check (identification is stateless here).

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
KEYS = {"target", "port", "operation", "deadline_ms", "rack", "slot"}
OPS = ("connect", "read_identity")
SZL_ALLOWED = (0x0011, 0x001C)
SZL_PARAM = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00])
PACING_S = 0.2
SETUP_PARAM = bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0])


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def validate(raw):
    args = json.loads(raw)
    if not isinstance(args, dict) or set(args) != KEYS or args.get("operation") not in OPS:
        raise ValueError("unexpected keys or operation")
    ip = ipaddress.ip_address(args["target"])
    if str(ip) != args["target"] or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified:
        raise ValueError("target must be a canonical unicast IP literal")
    for k, lo, hi in (("port", 1, 65535), ("deadline_ms", 500, 30000), ("rack", 0, 7), ("slot", 0, 31)):
        if not isinstance(args[k], int) or isinstance(args[k], bool) or not lo <= args[k] <= hi:
            raise ValueError(f"{k} out of range")
    return args


def tpkt(payload):
    return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload


def cotp_cr(rack, slot):
    body = bytes([0xE0, 0, 0, 0, 1, 0, 0xC0, 1, 0x0A, 0xC1, 2, 0x01, 0x00, 0xC2, 2, 0x01, (rack << 5) | slot])
    return tpkt(bytes([len(body)]) + body)


def _cotp_dt(s7_pdu):
    return tpkt(bytes([2, 0xF0, 0x80]) + s7_pdu)


def setup_comm():
    # S7 Setup Communication job PDU (ROSCTR=1, SETUP_PARAM, no data), built directly and wrapped in COTP DT + TPKT.
    pdu = bytes([0x32]) + struct.pack(">BHHHH", 1, 0, _S7_REF, len(SETUP_PARAM), 0) + SETUP_PARAM
    return _cotp_dt(pdu)


def szl_read(szl_id):
    # Read-SZL userdata request PDU (ROSCTR=7, SZL_PARAM, data = FF 09 00 04 <szl_id> <index=0>) for an allow-listed id.
    if szl_id not in SZL_ALLOWED:
        raise ValueError("SZL id not allow-listed")
    data = bytes([0xFF, 0x09, 0x00, 0x04]) + struct.pack(">HH", szl_id, 0)
    pdu = bytes([0x32]) + struct.pack(">BHHHH", 7, 0, _S7_REF, len(SZL_PARAM), len(data)) + SZL_PARAM + data
    return _cotp_dt(pdu)


_CR_FIXED = bytes([0x11, 0xE0, 0, 0, 0, 1, 0, 0xC0, 1, 0x0A, 0xC1, 2, 0x01, 0x00, 0xC2, 2, 0x01])


def final_check(frame):
    """Abort unless the bytes are a COTP CR, an S7 Setup Communication, or an SZL read of an allowed id. This decodes
    the actual bytes python-snap7 produced, independent of the codec, so only identification can ever be written."""
    if len(frame) < 7 or frame[0] != 3 or struct.unpack(">H", frame[2:4])[0] != len(frame):
        raise ValueError("TPKT")
    cotp = frame[4:]
    if cotp[1] == 0xE0:
        if len(cotp) != 18 or cotp[:17] != _CR_FIXED:
            raise ValueError("COTP CR is not the fixed identification request")
        return "cotp-cr"
    if cotp[:3] != bytes([2, 0xF0, 0x80]):
        raise ValueError("only COTP CR or a single DT TPDU")
    s7 = cotp[3:]
    if len(s7) < 10 or s7[0] != 0x32:
        raise ValueError("not S7")
    rosctr, _r, _ref, plen, dlen = struct.unpack(">BHHHH", s7[1:10])
    param, data = s7[10:10 + plen], s7[10 + plen:10 + plen + dlen]
    if len(s7) != 10 + plen + dlen:
        raise ValueError("S7 length")
    if rosctr == 1 and param == SETUP_PARAM and dlen == 0:
        return "setup-communication"
    if rosctr == 7 and param == SZL_PARAM and len(data) == 8 and data[:4] == bytes([0xFF, 0x09, 0, 4]):
        szl_id, index = struct.unpack(">HH", data[4:8])
        if szl_id in SZL_ALLOWED and index == 0:
            return f"szl-read-{szl_id:04x}"
    raise ValueError("S7 function not allowed (identification only)")


def recv_tpkt(sock, deadline):
    def exact(n):
        buf = b""
        while len(buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("deadline")
            sock.settimeout(left)
            c = sock.recv(n - len(buf))
            if not c:
                raise ConnectionError("closed")
            buf += c
        return buf
    hdr = exact(4)
    ln = struct.unpack(">H", hdr[2:4])[0]
    if not 7 <= ln <= 4096:
        raise ConnectionError("bad TPKT length")
    return hdr + exact(ln - 4)


def strings(b):
    return [m.decode("latin-1").strip() for m in re.findall(rb"[\x20-\x7e]{4,}", b)][:20]


def decode_szl(reply, szl_id):
    """Decode an SZL identification reply by hand (no native snap7 codec): locate the FF 09 success marker, read the
    SZL data header (<szl_id><index><LengthDR><N_DR>) and its records, and surface the printable identification fields
    (0x0011 = module order code / MlfB; 0x001C = component identification strings). A printable-strings view of the
    whole reply is always kept as a fallback for devices whose record layout differs."""
    s7 = reply[7:]
    res = {"strings": strings(reply[17:])}
    try:
        i = s7.find(b"\xff\x09")
        if i < 0:
            return res
        dlen = struct.unpack(">H", s7[i + 2:i + 4])[0]
        raw = s7[i + 4:i + 4 + dlen]                       # <szl_id:2><index:2><LengthDR:2><N_DR:2><records...>
        if len(raw) < 8:
            return res
        _r_szl, _idx, length_dr, n_dr = struct.unpack(">HHHH", raw[:8])
        body = raw[8:]
        records = [body[k * length_dr:(k + 1) * length_dr] for k in range(n_dr)] if length_dr else [body]
        clean = lambda b: b.decode("latin-1").replace("\x00", " ").strip()
        if szl_id == 0x0011 and records:
            m = re.search(rb"[\x20-\x7e]{6,}", records[0])  # the 20-char MlfB order code is the printable run
            if m:
                res["order_code"] = clean(m.group(0))
        elif szl_id == 0x001C:
            res["identification"] = [t for t in (clean(rc) for rc in records) if t]
    except (ValueError, struct.error, IndexError):
        pass  # keep the printable-strings fallback
    return res


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        args = validate(sys.argv[1]) if len(sys.argv) == 2 else validate("null")
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    deadline = time.monotonic() + args["deadline_ms"] / 1000
    plan = [cotp_cr(args["rack"], args["slot"])]
    if args["operation"] == "read_identity":
        plan += [setup_comm(), szl_read(0x0011), szl_read(0x001C)]
    try:
        kinds = [final_check(f) for f in plan]
    except ValueError as exc:
        out({"ok": False, "error": f"final frame check refused: {exc}"}, 3)
    sent, res = 0, {"frames": kinds}
    try:
        with socket.create_connection((args["target"], args["port"]), timeout=max(0.5, deadline - time.monotonic())) as s:
            for i, (frame, kind) in enumerate(zip(plan, kinds)):
                if i:
                    time.sleep(PACING_S)
                    if os.path.lexists(STOP_FLAG):
                        out({"ok": False, "error": "emergency stop set during the call", "frames_sent": sent, **res}, 6)
                final_check(frame)  # re-checked immediately before the write
                s.sendall(frame); sent += 1
                reply = recv_tpkt(s, deadline)
                if kind == "cotp-cr":
                    if len(reply) < 6 or reply[5] != 0xD0:
                        out({"ok": False, "error": "COTP connection refused", "frames_sent": sent}, 4)
                    res["cotp"] = "connected"
                elif kind == "setup-communication":
                    s7r = reply[7:]
                    if len(s7r) < 12 or s7r[0] != 0x32 or s7r[1] != 3 or s7r[10:12] != b"\x00\x00":
                        out({"ok": False, "error": "S7 setup communication refused: identification stopped",
                             "frames_sent": sent, **res}, 4)
                    res["setup"] = "accepted"
                elif kind.startswith("szl-read"):
                    szl_id = int(kind.split("-")[-1], 16)
                    res[kind] = decode_szl(reply, szl_id)
            out({"ok": True, "frames_sent": sent, **res})
    except (OSError, TimeoutError, ConnectionError, ValueError) as exc:
        out({"ok": False, "error": type(exc).__name__, "frames_sent": sent}, 5)


if __name__ == "__main__":
    main()
