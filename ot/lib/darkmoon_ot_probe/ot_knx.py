# Toolbox wrapper ot-knx of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — KNXnet/IP identification (ADR-012, architecture v2 §4). UDP, unicast only.

search      : ONE SEARCH_REQUEST (0x0201) sent unicast to the interface (never to the 224.0.23.12 multicast group).
description : ONE DESCRIPTION_REQUEST (0x0203).
Both carry a NAT HPAI (0.0.0.0:0, « reply to the sender »). The FINAL FRAME CHECK refuses anything else: no
CONNECT_REQUEST (tunnelling / device management), no routing indication, no group telegram.
"""
import ipaddress, json, os, socket, struct, sys, time

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
SERVICES = {"search": 0x0201, "description": 0x0203}
HPAI_NAT = bytes([0x08, 0x01, 0, 0, 0, 0, 0, 0])
FAMILIES = {2: "core", 3: "device_management", 4: "tunnelling", 5: "routing", 6: "remote_logging",
            7: "remote_configuration", 8: "object_server", 9: "security"}


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def validate(raw):
    a = json.loads(raw)
    if not isinstance(a, dict) or set(a) != {"target", "port", "operation", "deadline_ms"} or a["operation"] not in SERVICES:
        raise ValueError("unexpected keys or operation")
    ip = ipaddress.ip_address(a["target"])
    if str(ip) != a["target"] or ip.version != 4 or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified \
            or str(ip).endswith(".255"):
        raise ValueError("target must be a canonical unicast IPv4 literal")
    for k, lo, hi in (("port", 1, 65535), ("deadline_ms", 500, 30000)):
        if not isinstance(a[k], int) or isinstance(a[k], bool) or not lo <= a[k] <= hi:
            raise ValueError(f"{k} out of range")
    return a


def build(op):
    return struct.pack(">BBHH", 0x06, 0x10, SERVICES[op], 14) + HPAI_NAT


def final_check(dg):
    if len(dg) != 14 or dg[:2] != b"\x06\x10" or struct.unpack(">H", dg[4:6])[0] != 14:
        raise ValueError("KNXnet/IP header")
    if struct.unpack(">H", dg[2:4])[0] not in SERVICES.values():
        raise ValueError("only SEARCH_REQUEST / DESCRIPTION_REQUEST")
    if dg[6:] != HPAI_NAT:
        raise ValueError("HPAI must be NAT (0.0.0.0:0)")
    return "search" if dg[3] == 0x01 else "description"


EXPECTED = {"search": 0x0202, "description": 0x0204}


def decode(r, op):
    if len(r) < 6 or r[:2] != b"\x06\x10":
        return {"error": "not KNXnet/IP", "raw": r[:64].hex()}
    svc = struct.unpack(">H", r[2:4])[0]
    if svc != EXPECTED[op]:
        return {"error": f"unexpected service {svc:#06x} (expected {EXPECTED[op]:#06x})"}
    body = r[6:] if svc == 0x0204 else r[14:]
    res, i = {"service": hex(svc)}, 0
    while i + 2 <= len(body):
        ln, typ = body[i], body[i + 1]
        dib = body[i:i + ln]
        if ln < 2:
            break
        if typ == 0x01 and ln >= 54:
            res["device"] = {"medium": dib[2], "programming_mode": bool(dib[3] & 1),
                             "individual_address": f"{dib[4] >> 4}.{dib[4] & 15}.{dib[5]}",
                             "serial": dib[8:14].hex(), "mac": dib[18:24].hex(":"),
                             "friendly_name": dib[24:54].split(b"\0")[0].decode("latin-1")}
        elif typ == 0x02:
            res["service_families"] = [{"family": FAMILIES.get(dib[j], dib[j]), "version": dib[j + 1]}
                                       for j in range(2, ln - 1, 2)]
        elif typ == 0x06:  # secured service families (KNX IP Secure), review L3-07
            res["secured_service_families"] = [{"family": FAMILIES.get(dib[j], dib[j]), "version": dib[j + 1]}
                                               for j in range(2, ln - 1, 2)]
        i += ln
    return res


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        a = validate(sys.argv[1]) if len(sys.argv) == 2 else validate("null")
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    dg = build(a["operation"])
    try:
        final_check(dg)
    except ValueError as exc:
        out({"ok": False, "error": f"final frame check refused: {exc}"}, 3)
    deadline = time.monotonic() + a["deadline_ms"] / 1000
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((a["target"], a["port"]))
        final_check(dg)
        s.send(dg)
        s.settimeout(max(0.1, min(3.0, deadline - time.monotonic())))
        try:
            r = s.recv(1500)
        except socket.timeout:
            out({"ok": False, "error": "no reply", "frames_sent": 1})
        try:
            res = decode(r, a["operation"])
        except (IndexError, struct.error, ValueError):
            res = {"error": "malformed reply", "raw": r[:64].hex()}
        out({"ok": "error" not in res, "frames_sent": 1, **res})
    except OSError as exc:
        out({"ok": False, "error": type(exc).__name__, "frames_sent": 1}, 5)
    finally:
        s.close()


if __name__ == "__main__":
    main()
