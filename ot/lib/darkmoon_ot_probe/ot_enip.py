# Toolbox wrapper ot-enip of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — EtherNet/IP identification (ADR-012, architecture v2 §4).

connect       : TCP connect + close, no byte sent.
list_identity : ONE encapsulation ListIdentity request (command 0x0063, length 0, session 0) on TCP; no session is
                registered, no CIP service is sent. The final frame check decodes the 24-byte header before writing.
"""
import ipaddress, json, os, socket, struct, sys, time

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
KEYS = {"target", "port", "operation", "deadline_ms"}
OPS = ("connect", "list_identity")


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def validate(raw):
    args = json.loads(raw)
    if not isinstance(args, dict) or set(args) != KEYS or args.get("operation") not in OPS:
        raise ValueError("unexpected keys or operation")
    ip = ipaddress.ip_address(args["target"])
    if str(ip) != args["target"] or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified:
        raise ValueError("target must be a canonical unicast IP literal")
    if not all(isinstance(args[k], int) and not isinstance(args[k], bool) for k in ("port", "deadline_ms")) \
            or not 1 <= args["port"] <= 65535 or not 500 <= args["deadline_ms"] <= 30000:
        raise ValueError("port/deadline out of range")
    return args


def build():
    return struct.pack("<HHII8sI", 0x0063, 0, 0, 0, os.urandom(8), 0)


def final_check(frame):
    if len(frame) != 24:
        raise ValueError("ListIdentity must be a bare 24-byte header")
    cmd, length, session, status, _ctx, options = struct.unpack("<HHII8sI", frame)
    if cmd != 0x0063 or length or session or status or options:
        raise ValueError("only command 0x0063 with no payload and no session")


def recv_exact(sock, n, deadline):
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("deadline")
        sock.settimeout(left)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def decode(body):
    res = {"items": []}
    if len(body) < 2:
        return res
    count, i = struct.unpack("<H", body[:2])[0], 2
    for _ in range(min(count, 4)):
        if i + 4 > len(body):
            break
        itype, ilen = struct.unpack("<HH", body[i:i + 4]); data = body[i + 4:i + 4 + ilen]; i += 4 + ilen
        if itype == 0x0C and len(data) >= 33:
            vendor, dtype, pcode, rmaj, rmin, status, serial = struct.unpack("<HHHBBHI", data[18:32])
            nlen = data[32]
            res["items"].append({"vendor_id": vendor, "device_type": dtype, "product_code": pcode,
                                 "revision": f"{rmaj}.{rmin}", "status": status, "serial": f"{serial:08x}",
                                 "product_name": data[33:33 + nlen].decode("latin-1", "replace")})
        else:
            res["items"].append({"type": itype, "raw": data[:128].hex()})
    return res


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        args = validate(sys.argv[1]) if len(sys.argv) == 2 else validate("null")
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    deadline = time.monotonic() + args["deadline_ms"] / 1000
    frame = None
    if args["operation"] == "list_identity":
        frame = build()
        try:
            final_check(frame)
        except ValueError as exc:
            out({"ok": False, "error": f"final frame check refused: {exc}"}, 3)
    try:
        with socket.create_connection((args["target"], args["port"]), timeout=max(0.5, deadline - time.monotonic())) as s:
            if frame is None:
                out({"ok": True, "connected": True, "frames_sent": 0})
            s.sendall(frame)
            hdr = recv_exact(s, 24, deadline)
            cmd, length, _sess, status, _c, _o = struct.unpack("<HHII8sI", hdr)
            if cmd != 0x0063 or length > 4096:
                out({"ok": False, "error": "unexpected encapsulation reply", "frames_sent": 1}, 4)
            body = recv_exact(s, length, deadline) if length else b""
            try:
                res = decode(body)
            except (struct.error, IndexError, ValueError):
                res = {"error": "malformed reply", "raw": body[:256].hex()}
            out({"ok": status == 0 and "error" not in res, "frames_sent": 1, "encap_status": status, **res})
    except (OSError, TimeoutError, ConnectionError) as exc:
        out({"ok": False, "error": type(exc).__name__, "frames_sent": 0 if frame is None else 1}, 5)


if __name__ == "__main__":
    main()
