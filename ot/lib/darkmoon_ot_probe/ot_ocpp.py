# Toolbox wrapper ot-ocpp of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — OCPP-J central system (CSMS) observation (ADR-012, architecture v2 §4, decisions §12).

handshake : WebSocket upgrade to <ws_path>/<declared test identity> with the OCPP sub-protocol, then a close frame.
            Not one OCPP message. Reports: upgrade accepted or not (HTTP status), sub-protocol, TLS, auth demanded.
boot      : as the operator-declared TEST identity only: BootNotification, then Heartbeat (only after an Accepted
            boot), then close. CSMS requests received meanwhile (GetConfiguration, RemoteStart...) are recorded by
            action name and NEVER answered — not even with a CALLERROR (a deliberate choice: an answer is a frame);
            pings are not ponged and fragmented frames are not reassembled (the session is a few seconds long).
The FINAL FRAME CHECK unmasks and decodes every outgoing WebSocket frame: only a CALL BootNotification / Heartbeat
with the fixed payloads, a close frame, or nothing. No transaction, authorisation, status or meter value exists here.
"""
import base64, hashlib, ipaddress, json, os, re, socket, ssl, struct, sys, time

try:  # X.509 decoding of the OBSERVED certificate (never trusted because decoded)
    from cryptography import x509 as _x509
except Exception:  # noqa: BLE001
    _x509 = None
CERT_DIR = "/etc/darkmoon-ot/certs/"  # operator test material, mounted in ot-probe only; never read by the gateway

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
IDENT = re.compile(r"[A-Za-z0-9_-]{4,48}")
PATH = re.compile(r"(/[A-Za-z0-9._~/-]{0,200})?")
SUBPROTO = {"1.6": "ocpp1.6", "2.0.1": "ocpp2.0.1"}


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def validate(raw):
    a = json.loads(raw)
    base = {"target", "port", "operation", "deadline_ms", "ws_path", "ocpp_version", "tls", "identity", "tls_trust",
            "tls_server_name", "client_cert", "basic_auth"}
    if not isinstance(a, dict) or a.get("operation") not in ("handshake",):
        raise ValueError("operation")
    if set(a) != base:
        raise ValueError("unexpected keys")
    for k in ("tls_trust", "client_cert", "basic_auth"):
        v = a[k]
        if v and (not isinstance(v, str) or not v.startswith(CERT_DIR) or ".." in v or "//" in v[len(CERT_DIR):]):
            raise ValueError(f"{k} must be a path under {CERT_DIR}")
    if a["tls_server_name"] and (not isinstance(a["tls_server_name"], str) or not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}",
                                                                                               a["tls_server_name"])):
        raise ValueError("tls_server_name")
    if not a["tls"] and (a["tls_trust"] or a["client_cert"] or a["tls_server_name"]):
        raise ValueError("TLS settings on a ws:// target")
    if a["operation"] == "tls_compare" and not (a["tls"] and a["client_cert"]):
        raise ValueError("tls_compare needs a wss target and a client certificate")
    ip = ipaddress.ip_address(a["target"])
    if str(ip) != a["target"] or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified:
        raise ValueError("target must be a canonical unicast IP literal")
    for k, lo, hi in (("port", 1, 65535), ("deadline_ms", 500, 30000)):
        if not isinstance(a[k], int) or isinstance(a[k], bool) or not lo <= a[k] <= hi:
            raise ValueError(f"{k} out of range")
    if not isinstance(a["ws_path"], str) or not PATH.fullmatch(a["ws_path"]) or a["ws_path"].endswith("/") \
            or ".." in a["ws_path"].split("/"):
        raise ValueError("ws_path")
    if a["ocpp_version"] not in SUBPROTO or not isinstance(a["tls"], bool):
        raise ValueError("ocpp_version / tls")
    if "//" in a["ws_path"] or not isinstance(a["identity"], str) or not IDENT.fullmatch(a["identity"]):
        raise ValueError("identity")
    return a


def boot_payload(version):
    if version == "1.6":
        return {"chargePointVendor": "Darkmoon", "chargePointModel": "ReadOnlyProbe"}
    return {"reason": "PowerUp", "chargingStation": {"model": "ReadOnlyProbe", "vendorName": "Darkmoon"}}


def call(uid, action, version):
    payload = boot_payload(version) if action == "BootNotification" else {}
    return json.dumps([2, uid, action, payload], separators=(",", ":"))


def ws_frame(text, opcode=0x1):
    data = text.encode() if isinstance(text, str) else text
    mask = os.urandom(4)
    head = bytes([0x80 | opcode])
    n = len(data)
    head += bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n)
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data))


def close_frame():
    return ws_frame(struct.pack(">H", 1000), opcode=0x8)


def final_check(frame, version, expected_uids):
    """Unmask and decode the outgoing frame: a close (code 1000) or a CALL BootNotification / Heartbeat with the
    fixed payload and one of our own message ids. Anything else aborts the call."""
    if len(frame) < 6 or not frame[0] & 0x80 or not frame[1] & 0x80:
        raise ValueError("unmasked or fragmented frame")
    op, n, i = frame[0] & 0x0F, frame[1] & 0x7F, 2
    if n == 126:
        n, i = struct.unpack(">H", frame[2:4])[0], 4
    elif n == 127:
        raise ValueError("oversized frame")
    mask, body = frame[i:i + 4], frame[i + 4:]
    if len(body) != n:
        raise ValueError("length")
    data = bytes(b ^ mask[k % 4] for k, b in enumerate(body))
    if op == 0x8:
        if data != struct.pack(">H", 1000):
            raise ValueError("close frame")
        return "close"
    if op != 0x1:
        raise ValueError("only text and close frames")
    msg = json.loads(data)
    if not (isinstance(msg, list) and len(msg) == 4 and msg[0] == 2 and msg[1] in expected_uids
            and msg[2] in ("BootNotification", "Heartbeat")):
        raise ValueError("only CALL BootNotification / Heartbeat")
    if msg[3] != (boot_payload(version) if msg[2] == "BootNotification" else {}):
        raise ValueError("payload is not the fixed one")
    return msg[2]


def upgrade_request(a, host, key, auth=None):
    extra = f"Authorization: Basic {auth}\r\n" if auth else ""
    return (f"GET {a['ws_path']}/{a['identity']} HTTP/1.1\r\nHost: {host}:{a['port']}\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
            f"Sec-WebSocket-Protocol: {SUBPROTO[a['ocpp_version']]}\r\n{extra}\r\n").encode("ascii")


def check_upgrade(req, a):
    """Structural check of the HTTP upgrade (review L6-11): one GET of <ws_path>/<identity>, the 6 fixed headers and,
    only when the operator gave a test password file, one Basic Authorization header for the test identity."""
    head, sep, body = req.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if sep != b"\r\n\r\n" or body or lines[0] != f"GET {a['ws_path']}/{a['identity']} HTTP/1.1".encode():
        raise ValueError("upgrade request line")
    names = [l.split(b":", 1)[0] for l in lines[1:]]
    fixed = [b"Host", b"Upgrade", b"Connection", b"Sec-WebSocket-Key", b"Sec-WebSocket-Version", b"Sec-WebSocket-Protocol"]
    if names == fixed + [b"Authorization"]:
        if not a["basic_auth"]:
            raise ValueError("Authorization without an operator password file")
        user = base64.b64decode(lines[-1].split(b"Basic ", 1)[1]).split(b":", 1)[0]
        if user != a["identity"].encode():
            raise ValueError("Authorization for another identity")
    elif names != fixed:
        raise ValueError("upgrade headers")


def describe_cert(der):
    """Facts of the OBSERVED server certificate (decoding is not validation)."""
    out = {"sha256": hashlib.sha256(der).hexdigest()}
    if _x509 is not None:
        try:
            c = _x509.load_der_x509_certificate(der)
            out.update({"subject": c.subject.rfc4514_string()[:200], "issuer": c.issuer.rfc4514_string()[:200],
                        "not_before": c.not_valid_before_utc.isoformat(), "not_after": c.not_valid_after_utc.isoformat(),
                        "self_issued": c.subject == c.issuer})
            try:
                san = c.extensions.get_extension_for_class(_x509.SubjectAlternativeName).value
                out["san"] = [str(n.value)[:100] for n in san][:10]
            except Exception:  # noqa: BLE001
                out["san"] = []
        except Exception:  # noqa: BLE001
            out["decode_error"] = True
    return out


def tls_context(a, with_client_cert=True):
    """Observation context (no trust anchor) or validation context (operator trust anchor, optional server name check,
    optional operator client certificate). The key file is read by the TLS library only, never printed."""
    if a["tls_trust"]:
        ctx = ssl.create_default_context(cafile=a["tls_trust"])
        ctx.check_hostname = bool(a["tls_server_name"])
    else:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if with_client_cert and a["client_cert"]:
        ctx.load_cert_chain(a["client_cert"].rstrip("/") + "/cert.pem", a["client_cert"].rstrip("/") + "/key.pem")
    return ctx


def tls_connect(a, with_client_cert=True):
    """Returns (socket or None, tls facts). Classifies the outcome without over-claiming."""
    facts = {"trust_anchor": "operator" if a["tls_trust"] else "none (observation only)",
             "client_certificate_presented": bool(with_client_cert and a["client_cert"])}
    raw = socket.create_connection((a["target"], a["port"]), timeout=5)
    try:
        s = tls_context(a, with_client_cert).wrap_socket(raw, server_hostname=a["tls_server_name"] or None)
    except ssl.SSLCertVerificationError as exc:
        raw.close()
        facts.update({"handshake": "failed", "chain": "invalid" if exc.verify_code != 62 else "valid",
                      "server_identity": "mismatch" if exc.verify_code == 62 else "not_reached",
                      "verify_message": str(exc.verify_message)[:120]})
        return None, facts
    except ssl.SSLError as exc:
        raw.close()
        facts.update({"handshake": "failed", "tls_alert": (exc.reason or type(exc).__name__)[:80]})
        return None, facts
    der = s.getpeercert(binary_form=True)
    facts.update({"handshake": "completed", "version": s.version(), "certificate": describe_cert(der) if der else None,
                  "chain": "valid" if a["tls_trust"] else "not_evaluated",
                  "server_identity": ("verified" if a["tls_server_name"] else "not_evaluated") if a["tls_trust"]
                  else "not_evaluated"})
    return s, facts


class Reader:
    """Frames from the socket, starting with any bytes already read after the 101 (review L6-07)."""

    def __init__(self, sock, pending=b""):
        self.sock, self.buf = sock, pending

    def exact(self, n, deadline):
        while len(self.buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("deadline")
            self.sock.settimeout(left)
            c = self.sock.recv(65536)
            if not c:
                raise ConnectionError("closed")
            self.buf += c
        out, self.buf = self.buf[:n], self.buf[n:]
        return out


def read_frame(reader, deadline):
    def exact(n):
        return reader.exact(n, deadline)
    h = exact(2)
    op, n = h[0] & 0x0F, h[1] & 0x7F
    if n == 126:
        n = struct.unpack(">H", exact(2))[0]
    elif n == 127:
        n = struct.unpack(">Q", exact(8))[0]
    if n > 1 << 20:
        raise ConnectionError("oversized frame from the CSMS")
    if h[1] & 0x80:
        m = exact(4)
        return op, bytes(b ^ m[k % 4] for k, b in enumerate(exact(n)))
    return op, exact(n)


def read_password(a):
    if not a["basic_auth"]:
        return None
    with open(a["basic_auth"], "r", encoding="utf-8") as fh:  # the test password never leaves this process
        pw = fh.read().strip()
    if not pw or len(pw) > 128 or any(c in pw for c in "\r\n"):
        raise ValueError("unusable basic_auth file")
    return base64.b64encode(f"{a['identity']}:{pw}".encode()).decode()


# TLS alerts a server raises specifically because the client certificate is missing / unacceptable (mutual-TLS
# evidence). A generic protocol/transport alert is NOT in this set.
_CERT_REQUEST_ALERT = ("certificate required", "certificate_required", "handshake failure", "handshake_failure",
                       "bad certificate", "bad_certificate", "unknown ca", "unknown_ca", "no certificate",
                       "sslv3 alert handshake failure", "tlsv13 alert certificate required", "peer did not return")


# TLS 1.3 post-handshake alerts that specifically mean the server wanted a client certificate. A bare transport error
# raised while reading the HTTP answer (unexpected EOF, internal error, decrypt error, a reset) is NOT one of these.
_CERT_POST_HANDSHAKE = ("certificate required", "certificate_required", "certificate requested", "bad certificate",
                        "bad_certificate", "unknown ca", "unknown_ca", "unsupported certificate",
                        "no_certificate", "certificate")


def _cert_attributable(facts):
    """Did THIS attempt (made WITHOUT a client certificate) fail in a way attributable to the missing certificate?
    A transport error (unexpected EOF / internal error / decrypt error / reset) is NEVER taken as mutual-TLS evidence,
    even post-handshake — only a certificate-specific alert, or a post-handshake close by contrast, counts."""
    tls = facts.get("tls") or {}
    pha = (facts.get("post_handshake_alert") or "").lower()
    alert = (tls.get("tls_alert") or "").lower()
    if pha and any(a in pha for a in _CERT_POST_HANDSHAKE):     # TLS 1.3 certificate_required, specifically
        return True, f"tls1.3 certificate alert after handshake: {pha[:50]}"
    if pha:                                                     # some other post-handshake SSLError = transport, NOT mTLS
        return False, f"post-handshake transport error, not a certificate request: {pha[:50]}"
    if tls.get("handshake") == "failed" and any(a in alert for a in _CERT_REQUEST_ALERT):
        return True, f"tls alert on the certificate request: {alert[:60]}"
    if tls.get("handshake") == "completed" and facts.get("upgrade") == "closed_after_handshake_without_http_answer":
        return True, "server completed TLS then closed without an HTTP answer (the only difference is the certificate)"
    return False, alert[:60] or "no certificate-attributable failure"


def mtls_verdict(with_cert, without):
    """Honest mutual-TLS verdict from the two attempts, never equating a transport failure with 'mTLS required'.
    Categories: mutual_tls_demonstrated / not_required / http_auth_not_mutual_tls / rejected_even_with_certificate
    (invalid_certificate | wrong_identity | transport_error | protocol_mismatch) / indeterminate."""
    ok_with, ok_without = bool(with_cert.get("upgrade_accepted")), bool(without.get("upgrade_accepted"))
    wtls = with_cert.get("tls") or {}
    if ok_with and ok_without:
        return "not_required", "the upgrade is accepted with AND without a client certificate"
    if ok_with and not ok_without:
        attributable, why = _cert_attributable(without)
        if attributable:
            return "mutual_tls_demonstrated", f"accepted with the certificate; without it the handshake is refused — {why}"
        if (without.get("tls") or {}).get("handshake") == "completed" and "401" in str(without.get("upgrade_status")):
            return "http_auth_not_mutual_tls", ("without the certificate the TLS handshake still COMPLETES and the "
                                                "refusal is an HTTP 401 — the control is HTTP authentication, not a TLS "
                                                "client certificate")
        return "indeterminate", ("the without-certificate attempt failed, but not in a way attributable to the missing "
                                 f"certificate ({why or 'transport error / timeout'}); mutual TLS is not established")
    if not ok_with:
        # the test certificate itself was refused — say why, from the WITH-cert TLS facts
        if wtls.get("server_identity") == "mismatch":
            sub = "wrong_identity (server certificate name/IP mismatch)"
        elif wtls.get("chain") == "invalid":
            sub = "invalid_certificate (chain not trusted by the operator anchor)"
        elif wtls.get("handshake") == "failed" and wtls.get("tls_alert"):
            sub = f"transport_error ({str(wtls.get('tls_alert'))[:50]})"
        elif "401" in str(with_cert.get("upgrade_status")):
            sub = "http_auth (TLS ok with the certificate, upgrade refused at the HTTP layer)"
        else:
            sub = "transport_error / protocol_mismatch"
        return "rejected_even_with_certificate", sub
    return "indeterminate", "inconclusive"


def attempt(a, deadline, with_client_cert=True, auth=None):
    """One connection + one upgrade request. Returns (socket or None, facts, pending bytes, key)."""
    host = a["target"] if ipaddress.ip_address(a["target"]).version == 4 else f"[{a['target']}]"
    key = base64.b64encode(os.urandom(16)).decode()
    req = upgrade_request(a, host, key, auth)
    check_upgrade(req, a)
    facts = {"basic_credentials_presented": bool(auth)}
    if a["tls"]:
        s, tls = tls_connect(a, with_client_cert)
        facts["tls"] = tls
        if s is None:
            facts["upgrade"] = "not_sent (TLS handshake failed)"
            return None, facts, b"", key
    else:
        s = socket.create_connection((a["target"], a["port"]), timeout=max(0.5, deadline - time.monotonic()))
    s.sendall(req)
    head = b""
    try:
        while b"\r\n\r\n" not in head and len(head) < 16384 and time.monotonic() < deadline:
            s.settimeout(max(0.1, deadline - time.monotonic()))
            c = s.recv(4096)
            if not c:
                break
            head += c
    except ssl.SSLError as exc:  # e.g. TLS 1.3 « certificate required » alert after the handshake
        facts["post_handshake_alert"] = (exc.reason or type(exc).__name__)[:80]
    except (OSError, TimeoutError):
        pass
    if b"\r\n\r\n" not in head:
        facts["upgrade"] = ("closed_after_handshake_without_http_answer" if a["tls"] else "closed_without_http_answer")
        s.close()
        return None, facts, b"", key
    head, _, pending = head.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    status = lines[0] if lines else ""
    hdr = {l.split(":", 1)[0].strip().lower(): l.split(":", 1)[1].strip()[:200] for l in lines[1:30] if ":" in l}
    expect = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
    accepted = " 101 " in status + " " and hdr.get("sec-websocket-accept") == expect
    facts.update({"upgrade_status": status[:80], "upgrade_accepted": accepted, "www_authenticate": hdr.get("www-authenticate"),
                  "server": hdr.get("server"), "subprotocol": hdr.get("sec-websocket-protocol")})
    if not accepted:
        s.close()
        return None, facts, b"", key
    return s, facts, pending, key


def close_ws(s, version, uids):
    f = close_frame()
    final_check(f, version, uids)
    s.sendall(f)
    s.close()


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        a = validate(sys.argv[1]) if len(sys.argv) == 2 else validate("null")
        auth = read_password(a)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        out({"ok": False, "error": f"invalid arguments or test material: {type(exc).__name__}: {str(exc)[:80]}"}, 2)
    deadline = time.monotonic() + a["deadline_ms"] / 1000
    csms_requests = []
    res, sent = {"identity": "declared-test-identity", "csms_requests_not_answered": csms_requests}, 0
    try:
        if a["operation"] == "tls_compare":
            # mutual TLS is OBSERVED only as a contrast: with the operator's test client certificate, then without it
            s1, with_cert, _p, _k = attempt(a, deadline, True, auth)
            sent += 1 + (1 if with_cert.get("tls", {}).get("handshake") == "completed" else 0)
            if s1 is not None:
                close_ws(s1, a["ocpp_version"], set()); sent += 1
            time.sleep(0.3)
            s2, without, _p, _k = attempt(a, deadline + 5, False, auth)
            sent += 1 + (1 if without.get("tls", {}).get("handshake") == "completed" else 0)
            if s2 is not None:
                close_ws(s2, a["ocpp_version"], set()); sent += 1
            verdict, reason = mtls_verdict(with_cert, without)
            out({"ok": True, "frames_sent": sent, "mutual_tls": verdict, "mutual_tls_reason": reason,
                 "with_client_certificate": with_cert, "without_client_certificate": without,
                 "note": "a verdict needs both attempts; a TLS handshake failure alone does not prove mutual TLS — only "
                         "a failure attributable to the MISSING client certificate (a certificate-request alert, a "
                         "TLS 1.3 certificate_required, or a post-handshake close by contrast) does; an HTTP 401 is "
                         "transport-independent auth, and an unrelated alert / timeout is indeterminate."})
        s, facts, pending, _k = attempt(a, deadline, True, auth)
        sent += 1
        res.update(facts)
        if s is None or a["operation"] == "handshake":
            if s is not None:
                close_ws(s, a["ocpp_version"], set()); sent += 1
            out({"ok": True, "frames_sent": sent, **res})
        with s:
            reader = Reader(s, pending)
            uids = {os.urandom(8).hex(), os.urandom(8).hex()}
            boot_uid, hb_uid = sorted(uids)
            answers = {}
            for uid, action in ((boot_uid, "BootNotification"), (hb_uid, "Heartbeat")):
                if sent:
                    time.sleep(0.3)
                    if os.path.lexists(STOP_FLAG):
                        out({"ok": False, "error": "emergency stop set during the call", "frames_sent": sent, **res}, 6)
                f = ws_frame(call(uid, action, a["ocpp_version"]))
                final_check(f, a["ocpp_version"], uids)
                s.sendall(f); sent += 1
                while uid not in answers and time.monotonic() < deadline:
                    op, data = read_frame(reader, deadline)
                    if op == 0x8:
                        raise ConnectionError("closed by the CSMS")
                    if op != 0x1:
                        continue  # ping/pong/binary: ignored, never answered
                    try:
                        msg = json.loads(data)
                    except (ValueError, RecursionError):  # hostile nesting (review L6-08)
                        continue
                    if isinstance(msg, list) and msg and msg[0] == 2 and len(msg) >= 3:
                        csms_requests.append(str(msg[2])[:40])  # a command from the CSMS: recorded, NEVER answered
                    elif isinstance(msg, list) and len(msg) >= 3 and msg[1] == uid:
                        answers[uid] = msg
                if action == "BootNotification":
                    if boot_uid not in answers:  # no answer: never send the Heartbeat (review L6-05)
                        res["boot"] = {"result": "no answer before the deadline"}
                        break
                    m = answers[boot_uid]
                    pl = m[2] if m[0] == 3 and isinstance(m[2], dict) else {}
                    iv = pl.get("interval")
                    res["boot"] = {"result": "CALLRESULT" if m[0] == 3 else "CALLERROR",
                                   "status": str(pl.get("status"))[:20],
                                   "interval": iv if isinstance(iv, int) and not isinstance(iv, bool) and 0 <= iv <= 86400
                                   else None}  # never a free / huge value (review L6-02)
                    if m[0] != 3 or pl.get("status") != "Accepted":
                        break
            if hb_uid in answers:
                res["heartbeat"] = "answered"
            del csms_requests[20:]
            close_ws(s, a["ocpp_version"], uids); sent += 1
            out({"ok": "boot" in res, "frames_sent": sent, **res})
    except (OSError, ValueError, TimeoutError, ConnectionError, RecursionError, KeyError, IndexError, TypeError) as exc:
        del csms_requests[20:]
        out({"ok": False, "error": type(exc).__name__, "frames_sent": sent, **res}, 5)


if __name__ == "__main__":
    main()
