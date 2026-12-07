# Toolbox wrapper ot-bacnet of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — BACnet/IP identification (ADR-012, architecture v2 §4). UDP, unicast only.

who_is        : ONE unconfirmed Who-Is (no range) sent unicast to the target (BVLC Original-Unicast-NPDU).
read_property : ONE confirmed ReadProperty of an allow-listed property of an allow-listed object.
The FINAL FRAME CHECK decodes the datagram before it is sent: BVLC function 0x0A only (never broadcast 0x0B, never
foreign-device registration), no network-layer message, no routed destination, and the APDU is exactly Who-Is or
ReadProperty. WriteProperty, SubscribeCOV, ReinitializeDevice, DeviceCommunicationControl, AtomicWriteFile,
Create/DeleteObject and ReadPropertyMultiple(ALL) do not exist here.
"""
import ipaddress, json, os, socket, struct, sys, time

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
OPS = ("read_property",)  # who_is disabled: many stacks answer a unicast Who-Is with a BROADCAST
PROPS = {75, 77, 121, 120, 70, 44, 12, 28, 58, 98, 139, 112, 76, 85, 117}
WILDCARD = 4194303
OBJ_TYPES = {0, 1, 2, 3, 4, 5, 8, 13, 14, 19}


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def validate(raw):
    a = json.loads(raw)
    base = {"target", "port", "operation", "deadline_ms"}
    if not isinstance(a, dict) or a.get("operation") not in OPS:
        raise ValueError("operation")
    allowed = base | ({"object_type", "object_instance", "property", "array_index"} if a["operation"] == "read_property" else set())
    if set(a) - allowed or not base <= set(a):
        raise ValueError("unexpected keys")
    ip = ipaddress.ip_address(a["target"])
    if str(ip) != a["target"] or ip.version != 4 or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified \
            or str(ip).endswith(".255"):
        raise ValueError("target must be a canonical unicast IPv4 literal")
    for k, lo, hi in (("port", 1, 65535), ("deadline_ms", 500, 30000)):
        if not isinstance(a[k], int) or isinstance(a[k], bool) or not lo <= a[k] <= hi:
            raise ValueError(f"{k} out of range")
    if a["operation"] == "read_property":
        for k, lo, hi in (("object_type", 0, 1023), ("object_instance", 0, WILDCARD), ("property", 0, 255)):
            if not isinstance(a.get(k), int) or isinstance(a[k], bool) or not lo <= a[k] <= hi:
                raise ValueError(f"{k} out of range")
        if a["object_type"] not in OBJ_TYPES or a["property"] not in PROPS:
            raise ValueError("object type / property not allowed")
        if a["object_instance"] == WILDCARD and a["object_type"] != 8:
            raise ValueError("the wildcard instance is only valid for the device object")
        if "array_index" in a and (not isinstance(a["array_index"], int) or isinstance(a["array_index"], bool)
                                   or not 0 <= a["array_index"] <= 64 or a["property"] != 76):
            raise ValueError("array_index only for object-list, 0-64")
    return a


def bvlc(npdu_apdu):
    return struct.pack(">BBH", 0x81, 0x0A, len(npdu_apdu) + 4) + npdu_apdu


def who_is():
    return bvlc(bytes([0x01, 0x00, 0x10, 0x08]))


def read_property(invoke, otype, inst, prop, array_index=None):
    apdu = bytes([0x00, 0x05, invoke, 0x0C]) + bytes([0x0C]) + struct.pack(">I", (otype << 22) | inst)
    apdu += bytes([0x19, prop]) if prop < 256 else bytes([0x1A]) + struct.pack(">H", prop)
    if array_index is not None:
        apdu += bytes([0x29, array_index])
    return bvlc(bytes([0x01, 0x04]) + apdu)


def final_check(dg):
    """Exact templates only (review L3-05): Who-Is = 81 0A 0008 | 01 00 | 10 08; ReadProperty = 81 0A len | 01 04 |
    00 05 <invoke> 0C | 0C <oid:4> | 19 <prop> [| 29 <idx>] with an allowed object type / property."""
    if len(dg) < 8 or dg[0] != 0x81 or dg[1] != 0x0A or struct.unpack(">H", dg[2:4])[0] != len(dg):
        raise ValueError("BVLC must be Original-Unicast-NPDU")
    if dg == bytes([0x81, 0x0A, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08]):
        return "who-is"
    if dg[4:6] != b"\x01\x04":
        raise ValueError("NPDU: no network message, no routed destination")
    apdu = dg[6:]
    if len(apdu) not in (11, 13) or apdu[0:2] != b"\x00\x05" or apdu[3] != 0x0C or apdu[4] != 0x0C or apdu[9] != 0x19:
        raise ValueError("APDU is neither Who-Is nor ReadProperty")
    oid = struct.unpack(">I", apdu[5:9])[0]
    otype, inst, prop = oid >> 22, oid & 0x3FFFFF, apdu[10]
    if otype not in OBJ_TYPES or prop not in PROPS or (inst == WILDCARD and otype != 8):
        raise ValueError("object type / property not allowed")
    if len(apdu) == 13 and not (apdu[11] == 0x29 and prop == 76 and apdu[12] <= 64):
        raise ValueError("array index only for object-list")
    return "read-property"


def _app_values(b):
    """Decode a run of application-tagged values (enough for identification properties)."""
    vals, i = [], 0
    while i < len(b) and len(vals) < 64:
        tag, lvt = b[i] >> 4, b[i] & 0x07
        if b[i] & 0x08:  # context tag: stop
            break
        i += 1
        ln = lvt
        if lvt == 5:
            ln = b[i]; i += 1
        v = b[i:i + ln]; i += ln
        if tag == 7 and v:
            vals.append(v[1:].decode("utf-8" if v[0] == 0 else "latin-1", "replace"))
        elif tag in (2, 9):
            vals.append(int.from_bytes(v, "big"))
        elif tag == 12 and len(v) == 4:
            o = int.from_bytes(v, "big"); vals.append({"object_type": o >> 22, "instance": o & 0x3FFFFF})
        elif tag == 4 and len(v) == 4:
            vals.append(round(struct.unpack(">f", v)[0], 4))
        elif tag == 1:
            vals.append(bool(lvt))
        else:
            vals.append(v.hex())
    return vals


def _npdu_skip(dg):
    """Offset of the APDU after BVLC + NPDU (review L3-03): DNET/DLEN/DADR, SNET/SLEN/SADR, hop count."""
    ctl, off = dg[5], 6
    if ctl & 0x80:
        raise ValueError("network-layer message")
    if ctl & 0x20:
        dlen = dg[off + 2]; off += 3 + dlen
    if ctl & 0x08:
        slen = dg[off + 2]; off += 3 + slen
    if ctl & 0x20:
        off += 1  # hop count
    return off


def decode(dg, kind, invoke):
    """Decode a reply and match it to the request (review L3-02/L3-04): anything else is « unrelated »."""
    if len(dg) < 8 or dg[0] != 0x81:
        return {"unrelated": True}
    apdu = dg[_npdu_skip(dg):]
    t = apdu[0] >> 4
    if kind == "who-is":
        if t == 1 and apdu[1] == 0x00:
            v = _app_values(apdu[2:])
            return {"i_am": {"device": v[0] if v else None, "max_apdu": v[1] if len(v) > 1 else None,
                             "segmentation": v[2] if len(v) > 2 else None, "vendor_id": v[3] if len(v) > 3 else None}}
        return {"unrelated": True}
    if t in (5, 6, 7) and apdu[1] == invoke:
        return {"bacnet_error": {5: "error", 6: "reject", 7: "abort"}[t], "raw": apdu[:16].hex()}
    if t == 3 and apdu[1] == invoke and apdu[2] == 0x0C:
        i = 3
        if apdu[i] != 0x0C:
            raise ValueError("object identifier tag")
        i += 5
        if apdu[i] == 0x19:
            i += 2
        elif apdu[i] == 0x1A:
            i += 3
        else:
            raise ValueError("property tag")
        if apdu[i] == 0x29:
            i += 2
        if apdu[i] != 0x3E or apdu[-1] != 0x3F:
            raise ValueError("value brackets")
        return {"value": _app_values(apdu[i + 1:-1]), "raw": apdu[:96].hex()}
    return {"unrelated": True}


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        a = validate(sys.argv[1]) if len(sys.argv) == 2 else validate("null")
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    invoke = int.from_bytes(os.urandom(1), "big")
    dg = who_is() if a["operation"] == "who_is" else read_property(
        invoke, a["object_type"], a["object_instance"], a["property"], a.get("array_index"))
    try:
        kind = final_check(dg)
    except ValueError as exc:
        out({"ok": False, "error": f"final frame check refused: {exc}"}, 3)
    deadline = time.monotonic() + a["deadline_ms"] / 1000
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((a["target"], a["port"]))  # replies from any other address are dropped by the kernel
        final_check(dg)
        s.send(dg)
        replies = []
        while time.monotonic() < deadline and len(replies) < 4:
            s.settimeout(max(0.05, min(1.5, deadline - time.monotonic())))
            try:
                r = s.recv(1500)
            except socket.timeout:
                break
            try:
                d = decode(r, kind, invoke)
            except (IndexError, struct.error, ValueError):
                d = {"error": "malformed reply", "raw": r[:96].hex()}
            if d.get("unrelated"):
                continue
            replies.append(d)
            if kind == "read-property":
                break
        out({"ok": bool(replies) and not any("bacnet_error" in r or "error" in r for r in replies),
             "frames_sent": 1, "kind": kind, "replies": replies})
    except OSError as exc:
        out({"ok": False, "error": type(exc).__name__, "frames_sent": 1}, 5)
    finally:
        s.close()


if __name__ == "__main__":
    main()
