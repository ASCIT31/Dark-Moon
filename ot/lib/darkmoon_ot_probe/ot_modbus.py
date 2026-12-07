# Toolbox wrapper ot-modbus of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — Modbus/TCP, read-only (ADR-012, architecture v2 §3-§4), shipped for darkmoon_ot_probe.

Invoked only by ``ot-probe`` (argv, no shell). The archived wrapper built and decoded its PDUs with pymodbus, which
the Toolbox does not ship: here the ONE allowed read request is packed with ``struct`` (function code fixed by the
operation: 1, 2, 3, 4 or 43/MEI 14 basic) and the reply is unpacked by hand. The envelope is the archived one,
unchanged: a strict argv allow-list (``validate``), a FINAL FRAME CHECK (``final_check``, identical to the archive)
that independently decodes the exact bytes about to be written, one request on one connection, then close. No write
or diagnostic PDU can be expressed: ``build`` knows only the read layouts and ``final_check`` refuses anything else.
"""

import ipaddress
import json
import os
import socket
import struct
import sys
import time

# operation -> modbus function code. "connect" sends nothing.
ALLOWED_FC = {"connect": None, "read_coils": 1, "read_discrete_inputs": 2, "read_holding_registers": 3,
              "read_input_registers": 4, "read_device_identification": 43}
READ_FCS = (1, 2, 3, 4)
MAX_QTY = {1: 80, 2: 80, 3: 10, 4: 10}
KEYS = {"target", "port", "operation", "unit_id", "address", "count", "deadline_ms"}


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True))
    sys.stdout.flush()
    sys.exit(code)


def build(args, tid):
    """Pack the one allowed read ADU (MBAP + PDU). Only read layouts exist here; final_check re-validates the bytes."""
    fc = ALLOWED_FC[args["operation"]]
    if fc in READ_FCS:
        pdu = struct.pack(">BHH", fc, args["address"], args["count"])
    else:  # 43 / MEI 14 Read Device Identification, basic (read_code 1), object 0
        pdu = bytes([43, 14, 1, 0])
    return struct.pack(">HHHB", tid & 0xFFFF, 0, len(pdu) + 1, args["unit_id"]) + pdu


def final_check(adu, args):
    """Decode the exact bytes about to be written; abort unless they are the one allowed read (independent of the
    codec that built them)."""
    if len(adu) < 8:
        raise ValueError("frame too short")
    _tid, proto, length, unit = struct.unpack(">HHHB", adu[:7])
    pdu = adu[7:]
    if proto != 0 or length != len(pdu) + 1 or unit != args["unit_id"]:
        raise ValueError("MBAP header mismatch")
    fc = pdu[0]
    if fc != ALLOWED_FC[args["operation"]]:
        raise ValueError(f"function code {fc} not allowed for {args['operation']}")
    if fc in MAX_QTY:
        if len(pdu) != 5:
            raise ValueError("read PDU length")
        _, addr, qty = struct.unpack(">BHH", pdu)
        if addr != args["address"] or qty != args["count"] or not 1 <= qty <= MAX_QTY[fc] or addr + qty > 65536:
            raise ValueError("read bounds")
    elif fc == 43:
        if pdu != bytes([43, 14, 1, 0]):
            raise ValueError("only basic device identification")
    else:
        raise ValueError("function code not allowed")


def validate(raw):
    args = json.loads(raw)
    if not isinstance(args, dict) or set(args) - KEYS:
        raise ValueError("unexpected keys")
    ip = ipaddress.ip_address(args["target"])
    if str(ip) != args["target"] or ip.is_multicast or ip.is_unspecified or (ip.is_loopback and not ALLOW_LOOPBACK):
        raise ValueError("target must be a canonical unicast IP literal")
    for k in ("port", "deadline_ms"):
        if not isinstance(args[k], int) or isinstance(args[k], bool):
            raise ValueError(f"{k} must be an integer")
    if not 1 <= args["port"] <= 65535 or not 500 <= args["deadline_ms"] <= 30000:
        raise ValueError("port/deadline out of range")
    if args["operation"] not in ALLOWED_FC:
        raise ValueError("operation not supported")
    if args["operation"] != "connect":
        for k, lo, hi in (("unit_id", 0, 255), ("address", 0, 65535), ("count", 1, 80)):
            if args["operation"] == "read_device_identification" and k in ("address", "count"):
                continue
            v = args.get(k)
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise ValueError(f"{k} out of range")
    return args


def recv_exact(sock, n, deadline):
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("deadline")
        sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by device")
        buf += chunk
    return buf


def decode(fc, pdu, args):
    """Unpack the reply PDU (client side). Malformed replies raise IndexError / struct.error / ValueError."""
    if not pdu:
        return {"error": "undecodable reply", "raw": ""}
    if pdu[0] == (fc | 0x80):
        return {"exception_code": pdu[1]}
    if pdu[0] != fc:
        return {"error": "unexpected function code in reply", "raw": pdu.hex()}
    if fc in (3, 4):
        n = pdu[1]
        if n % 2 or len(pdu) < 2 + n:
            raise ValueError("register byte count")
        return {"registers": list(struct.unpack(f">{n // 2}H", pdu[2:2 + n]))}
    if fc in (1, 2):
        n = pdu[1]
        if len(pdu) < 2 + n:
            raise ValueError("bit byte count")
        bits = [(byte >> i) & 1 for byte in pdu[2:2 + n] for i in range(8)]
        return {"bits": bits[:args["count"]]}
    if fc == 43:
        if pdu[1] != 14:
            raise ValueError("MEI type")
        count, i, objs = pdu[6], 7, {}
        for _ in range(count):
            oid, ln = pdu[i], pdu[i + 1]
            value = pdu[i + 2:i + 2 + ln]
            if len(value) != ln:
                raise ValueError("object length")
            objs[str(oid)] = value.decode("latin-1")
            i += 2 + ln
        return {"device_identification": objs}
    return {"raw": pdu.hex()}


STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    if len(sys.argv) != 2:
        out({"ok": False, "error": "usage: ot-modbus '<json>'"}, 2)
    try:
        args = validate(sys.argv[1])
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    deadline = time.monotonic() + args["deadline_ms"] / 1000
    adu = None
    if args["operation"] != "connect":
        adu = build(args, int.from_bytes(os.urandom(2), "big"))
        try:
            final_check(adu, args)
        except ValueError as exc:
            out({"ok": False, "error": f"final frame check refused: {exc}"}, 3)
    started = time.monotonic()
    try:
        with socket.create_connection((args["target"], args["port"]), timeout=max(0.5, deadline - time.monotonic())) as s:
            if adu is None:
                out({"ok": True, "connected": True, "frames_sent": 0,
                     "connect_ms": round((time.monotonic() - started) * 1000)})
            s.sendall(adu)
            hdr = recv_exact(s, 7, deadline)
            _tid, proto, length, unit = struct.unpack(">HHHB", hdr)
            if proto != 0 or not 2 <= length <= 254:
                out({"ok": False, "error": "malformed MBAP reply", "frames_sent": 1}, 4)
            pdu = recv_exact(s, length - 1, deadline)
            try:
                res = decode(ALLOWED_FC[args["operation"]], pdu, args)
            except (IndexError, struct.error, ValueError, KeyError):
                res = {"error": "malformed reply", "raw": pdu[:256].hex()}
            out({"ok": "error" not in res and "exception_code" not in res, "frames_sent": 1, "unit_id": unit,
                 "request_hex": adu.hex(), **res})
    except (OSError, TimeoutError, ConnectionError) as exc:
        out({"ok": False, "error": f"{type(exc).__name__}", "frames_sent": 0 if adu is None else 1}, 5)


if __name__ == "__main__":
    main()
