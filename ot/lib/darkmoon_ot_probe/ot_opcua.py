# Toolbox wrapper ot-opcua of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — OPC UA endpoint discovery without a session (ADR-012, architecture v2 §4).

connect       : Hello / Acknowledge, then close (no secure channel).
get_endpoints : Hello, OpenSecureChannel (SecurityPolicy#None, Issue), GetEndpoints, CloseSecureChannel.
No CreateSession / ActivateSession, so no Browse / Read / Write / Call is even possible. The FINAL FRAME CHECK decodes
every message before it is sent: HEL, OPN(None, Issue), MSG whose body is a GetEndpointsRequest (ns=0;i=428), CLO
(CloseSecureChannelRequest i=452). Anything else aborts.
"""
import ipaddress, json, os, socket, struct, sys, time

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
POLICY_NONE = "http://opcfoundation.org/UA/SecurityPolicy#None"
OPS = ("connect", "get_endpoints")
T_OPN_REQ, T_GETEP_REQ, T_CLO_REQ = 446, 428, 452


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def validate(raw):
    a = json.loads(raw)
    if not isinstance(a, dict) or set(a) != {"target", "port", "operation", "deadline_ms"} or a["operation"] not in OPS:
        raise ValueError("unexpected keys or operation")
    ip = ipaddress.ip_address(a["target"])
    if str(ip) != a["target"] or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified:
        raise ValueError("target must be a canonical unicast IP literal")
    for k, lo, hi in (("port", 1, 65535), ("deadline_ms", 500, 30000)):
        if not isinstance(a[k], int) or isinstance(a[k], bool) or not lo <= a[k] <= hi:
            raise ValueError(f"{k} out of range")
    return a


def s_(v):
    if v is None:
        return struct.pack("<i", -1)
    b = v.encode()
    return struct.pack("<i", len(b)) + b


def nodeid(i):
    return bytes([0x01, 0x00]) + struct.pack("<H", i)


def req_header(handle):
    # null auth token, timestamp, handle, no diagnostics, no audit id, timeout, null additional header
    return bytes([0x00, 0x00]) + struct.pack("<qIIiI", 0, handle, 0, -1, 10000) + bytes([0x00, 0x00, 0x00])


def msg(mtype, body):
    return mtype + b"F" + struct.pack("<I", len(body) + 8) + body


def hel(url):
    return msg(b"HEL", struct.pack("<IIIII", 0, 65536, 65536, 0, 0) + s_(url))


def opn(seq):
    body = struct.pack("<I", 0) + s_(POLICY_NONE) + struct.pack("<ii", -1, -1) + struct.pack("<II", seq, seq)
    body += nodeid(T_OPN_REQ) + req_header(1) + struct.pack("<III", 0, 0, 1) + struct.pack("<i", -1) + struct.pack("<I", 600000)
    return msg(b"OPN", body)


def sym(mtype, chan, token, seq, type_id, payload):
    return msg(mtype, struct.pack("<IIII", chan, token, seq, seq) + nodeid(type_id) + payload)


def get_endpoints(chan, token, seq, url):
    return sym(b"MSG", chan, token, seq, T_GETEP_REQ, req_header(2) + s_(url) + struct.pack("<ii", -1, -1))


def clo(chan, token, seq):
    return sym(b"CLO", chan, token, seq, T_CLO_REQ, req_header(3))


def final_check(m, url):
    """The message must be byte-identical to one of the four templates rebuilt from its own header fields
    (review L4-05): no other policy, request type, security mode, service, chunk type or trailing byte."""
    if len(m) < 8 or m[3:4] != b"F" or struct.unpack("<I", m[4:8])[0] != len(m):
        raise ValueError("header")
    t = m[:3]
    if t == b"HEL" and m == hel(url):
        return "hello"
    if t == b"OPN" and len(m) > 32:
        plen = struct.unpack("<i", m[12:16])[0]
        if 0 < plen < 256:
            seq = struct.unpack("<I", m[16 + plen + 8:16 + plen + 12])[0]
            if m == opn(seq):
                return "open-secure-channel"
    if t in (b"MSG", b"CLO") and len(m) >= 24:
        chan, token, seq = struct.unpack("<III", m[8:20])
        if t == b"MSG" and m == get_endpoints(chan, token, seq, url):
            return "get-endpoints"
        if t == b"CLO" and m == clo(chan, token, seq):
            return "close-secure-channel"
    raise ValueError("not one of HEL / OPN(None, Issue) / MSG GetEndpoints / CLO (no session, no service)")


class R:
    def __init__(self, b, i=0):
        self.b, self.i = b, i

    def take(self, n):
        v = self.b[self.i:self.i + n]
        if len(v) != n:
            raise ValueError("truncated")
        self.i += n
        return v

    def u8(self): return self.take(1)[0]
    def u32(self): return struct.unpack("<I", self.take(4))[0]
    def i32(self): return struct.unpack("<i", self.take(4))[0]

    def string(self):
        n = self.i32()
        return None if n < 0 else self.take(n).decode("utf-8", "replace")

    def bytestring(self):
        n = self.i32()
        return None if n < 0 else self.take(n)

    def nodeid(self):
        k = self.u8() & 0x0F
        if k == 0: self.take(1)
        elif k == 1: self.take(3)
        elif k == 2: self.take(6)
        elif k == 3: self.take(2); self.string()
        else: raise ValueError("nodeid encoding")

    def loctext(self):
        m = self.u8()
        if m & 1:
            self.string()  # locale
        txt = self.string() if m & 2 else None
        return txt

    def resp_header(self):
        self.take(8); self.u32(); status = self.u32()
        if self.u8():
            raise ValueError("diagnostics not supported")
        n = self.i32()
        for _ in range(max(n, 0)):
            self.string()
        self.nodeid(); self.u8()
        return status


def _s(v, n=200):
    return v[:n] if isinstance(v, str) else v


def parse_endpoints(body):
    r = R(body)
    r.take(16)          # channel, token, seq, request id
    r.nodeid()          # 431 GetEndpointsResponse
    status = r.resp_header()
    n, eps = r.i32(), []
    for _ in range(max(0, min(n, 32))):
        url = r.string()
        app = {"application_uri": _s(r.string()), "product_uri": _s(r.string()), "application_name": _s(r.loctext()),
               "application_type": r.u32()}
        r.string(); r.string()
        k = r.i32()
        for _ in range(max(k, 0)):
            r.string()
        cert = r.bytestring()
        mode = {1: "None", 2: "Sign", 3: "SignAndEncrypt"}.get(r.u32(), "invalid")
        policy = (r.string() or "").rsplit("#", 1)[-1]
        tokens = []
        for _ in range(max(r.i32(), 0)):
            r.string(); ttype = {0: "Anonymous", 1: "UserName", 2: "Certificate", 3: "IssuedToken"}.get(r.u32(), "?")
            r.string(); r.string(); tpol = (r.string() or "").rsplit("#", 1)[-1]
            tokens.append({"type": ttype, "policy": tpol or None})
        r.string()
        level = r.u8()
        import hashlib
        eps.append({"endpoint_url": _s(url), "security_mode": mode, "security_policy": _s(policy, 60), "user_tokens": tokens[:8],
                    "security_level": level, "server_certificate_sha256": hashlib.sha256(cert).hexdigest() if cert else None,
                    **({"application": app} if not eps else {})})
    return status, eps


def recv_msg(s, deadline):
    def exact(n):
        buf = b""
        while len(buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("deadline")
            s.settimeout(left)
            c = s.recv(n - len(buf))
            if not c:
                raise ConnectionError("closed")
            buf += c
        return buf
    h = exact(8)
    n = struct.unpack("<I", h[4:8])[0]
    if not 8 <= n <= 1 << 20:
        raise ConnectionError("bad message size")
    return h[:3], exact(n - 8)


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        a = validate(sys.argv[1]) if len(sys.argv) == 2 else validate("null")
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    host = a["target"] if ipaddress.ip_address(a["target"]).version == 4 else f"[{a['target']}]"
    url = f"opc.tcp://{host}:{a['port']}"
    deadline = time.monotonic() + a["deadline_ms"] / 1000
    sent, res = 0, {}

    def send(s, m):
        nonlocal sent
        if sent:
            time.sleep(0.2)
            if os.path.lexists(STOP_FLAG):  # stop re-checked between frames (review L4-09)
                out({"ok": False, "error": "emergency stop set during the call", "frames_sent": sent, **res}, 6)
        final_check(m, url)
        s.sendall(m)
        sent += 1

    def err(t, body, what):
        if t == b"ERR" and len(body) >= 4:  # the server closes after ERR: never send anything more (L4-06)
            r = R(body)
            code = r.u32()
            try:
                reason = r.string()
            except ValueError:
                reason = None
            out({"ok": False, "error": f"{what}: server ERR 0x{code:08X}", "reason": (reason or "")[:200],
                 "frames_sent": sent, **res}, 4)

    try:
        with socket.create_connection((a["target"], a["port"]), timeout=max(0.5, deadline - time.monotonic())) as s:
            send(s, hel(url))
            t, body = recv_msg(s, deadline)
            err(t, body, "Hello")
            if t != b"ACK":
                out({"ok": False, "error": f"no Acknowledge ({t!r})", "frames_sent": sent}, 4)
            res["hello"] = "acknowledged"
            if a["operation"] == "connect":
                out({"ok": True, "frames_sent": sent, **res})
            send(s, opn(1))
            t, body = recv_msg(s, deadline)
            err(t, body, "OpenSecureChannel")
            if t != b"OPN":
                out({"ok": False, "error": "secure channel (None) refused", "frames_sent": sent, **res}, 4)
            r = R(body)
            chan = r.u32(); r.string(); r.bytestring(); r.bytestring(); r.take(8); r.nodeid()
            if r.resp_header() != 0:
                out({"ok": False, "error": "OpenSecureChannel rejected", "frames_sent": sent, **res}, 4)
            r.u32(); r.u32(); token = r.u32()
            send(s, get_endpoints(chan, token, 2, url))
            t, body = recv_msg(s, deadline)
            err(t, body, "GetEndpoints")
            try:
                if t != b"MSG":
                    raise ValueError(f"unexpected reply {t!r}")
                tid = body[16:20]
                if tid == nodeid(397):  # ServiceFault
                    rr = R(body, 20)
                    res.update({"error": "ServiceFault", "service_result": f"0x{rr.resp_header():08X}"})
                elif tid != nodeid(431):
                    raise ValueError("not a GetEndpointsResponse")
                else:
                    status, eps = parse_endpoints(body)
                    res.update({"service_result": f"0x{status:08X}", "endpoints_total": len(eps)})
                    while eps and len(json.dumps(eps)) > 24000:  # stay far below the exec / envelope caps (L4-04)
                        eps = eps[:-1]
                    res["endpoints"] = eps
                    if len(eps) < res["endpoints_total"]:
                        res["endpoints_truncated"] = True
            except (ValueError, struct.error, IndexError) as exc:
                res["error"] = f"malformed GetEndpoints response ({exc})"
            send(s, clo(chan, token, 3))
            out({"ok": "error" not in res and bool(res.get("endpoints")), "frames_sent": sent, **res})
    except (OSError, TimeoutError, ConnectionError, ValueError) as exc:
        out({"ok": False, "error": type(exc).__name__, "frames_sent": sent, **res}, 5)


if __name__ == "__main__":
    main()
