# Toolbox wrapper ot-http of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — HTTP(S) GET of one operator-listed path on an OT web UI (ADR-012, architecture v2 §3-§4).

One request: « GET <path> HTTP/1.1 », Host = target IP, no query string, no cookie, no body, Connection: close.
Redirects are reported, never followed; the body is capped. Some OT web UIs change state on GET (start/stop pages):
the path list is the operator's, the gateway enforces exact membership, and this wrapper refuses any path that is
not a plain path (the final check rebuilds and compares the request line).
"""
import hashlib, ipaddress, json, os, re, socket, ssl, sys, time

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,200}")
MAX_BODY = 32768
SECRET_NAME = re.compile(r"(?i)pass|secret|token|key|auth|psk|credential")
PLACEHOLDER = re.compile(r"(?i)^(_?dummy[_a-z]*|\*+|x+|•+|<hidden>|hidden|redacted|\[masked\])$")


def secret_fields(doc, prefix="", depth=0):
    """JSON fields whose NAME looks secret: status only (empty / placeholder / returned in clear), never the value."""
    res = []
    if depth > 2 or not isinstance(doc, dict):
        return res
    for k, v in list(doc.items())[:200]:
        name = f"{prefix}{k}"[:80]
        if isinstance(v, dict):
            res += secret_fields(v, name + ".", depth + 1)
        elif isinstance(v, str) and SECRET_NAME.search(str(k)):
            st = "empty" if v == "" else "placeholder" if PLACEHOLDER.match(v) else "returned_in_clear (value withheld)"
            res.append({"field": name, "status": st})
    return res[:40]


def withhold(doc, depth=0):
    if depth > 3:
        return doc
    if isinstance(doc, dict):
        return {k: ("[withheld]" if isinstance(v, str) and v and SECRET_NAME.search(str(k)) and not PLACEHOLDER.match(v)
                    else withhold(v, depth + 1)) for k, v in doc.items()}
    if isinstance(doc, list):
        return [withhold(x, depth + 1) for x in doc[:200]]
    return doc


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def validate(raw):
    a = json.loads(raw)
    if not isinstance(a, dict) or set(a) != {"target", "port", "operation", "deadline_ms", "path", "tls"} \
            or a["operation"] != "get":
        raise ValueError("unexpected keys or operation")
    ip = ipaddress.ip_address(a["target"])
    if str(ip) != a["target"] or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified:
        raise ValueError("target must be a canonical unicast IP literal")
    for k, lo, hi in (("port", 1, 65535), ("deadline_ms", 500, 30000)):
        if not isinstance(a[k], int) or isinstance(a[k], bool) or not lo <= a[k] <= hi:
            raise ValueError(f"{k} out of range")
    if not isinstance(a["path"], str) or not PATH.fullmatch(a["path"]) or ".." in a["path"] or "//" in a["path"]:
        raise ValueError("path must be a plain path")
    if not isinstance(a["tls"], bool):
        raise ValueError("tls must be a boolean")
    return a


def build(a):
    host = a["target"] if ipaddress.ip_address(a["target"]).version == 4 else f"[{a['target']}]"
    return (f"GET {a['path']} HTTP/1.1\r\nHost: {host}:{a['port']}\r\nUser-Agent: Darkmoon-OT-ReadOnly\r\n"
            f"Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii")


_HEADERS = (b"Host", b"User-Agent", b"Accept", b"Connection")


def final_check(req, a):
    """Structural check, independent of build() (review L4-05): one request line « GET <the path> HTTP/1.1 », exactly
    the four fixed headers, an empty line, no body."""
    head, sep, body = req.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if sep != b"\r\n\r\n" or body or lines[0] != b"GET " + a["path"].encode("ascii") + b" HTTP/1.1":
        raise ValueError("request is not the single allowed GET")
    if [l.split(b":", 1)[0] for l in lines[1:]] != list(_HEADERS) or not PATH.fullmatch(a["path"]):
        raise ValueError("unexpected headers")


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        a = validate(sys.argv[1]) if len(sys.argv) == 2 else validate("null")
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    req = build(a)
    try:
        final_check(req, a)
    except ValueError as exc:
        out({"ok": False, "error": f"final frame check refused: {exc}"}, 3)
    deadline = time.monotonic() + a["deadline_ms"] / 1000
    res, sent = {}, 0
    try:
        raw = socket.create_connection((a["target"], a["port"]), timeout=max(0.5, deadline - time.monotonic()))
        s = raw
        if a["tls"]:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # observation only: the cert is reported
            s = ctx.wrap_socket(raw)
            der = s.getpeercert(binary_form=True)
            res["tls"] = {"version": s.version(), "cipher": s.cipher()[0] if s.cipher() else None,
                          "certificate_sha256": hashlib.sha256(der).hexdigest() if der else None}
        with s:
            s.sendall(req)
            sent = 1
            data = b""
            while len(data) < MAX_BODY + 8192 and time.monotonic() < deadline:
                s.settimeout(max(0.1, deadline - time.monotonic()))
                try:
                    c = s.recv(8192)
                except socket.timeout:
                    break
                if not c:
                    break
                data += c
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1", "replace").split("\r\n")
        status = lines[0] if lines else ""
        hdrs, cookies, chunked = {}, [], False
        for l in lines[1:60]:
            k, _, v = l.partition(":")
            k = k.lower()
            if k == "set-cookie":  # cookie NAMES and flags only, never the value (review L4-02)
                name = v.strip().split("=", 1)[0][:60]
                flags = [f.strip().split("=")[0].lower() for f in v.split(";")[1:]][:8]
                cookies.append({"name": name, "flags": flags})
            elif k == "transfer-encoding" and "chunked" in v.lower():
                chunked = True
            elif k in ("server", "content-type", "location", "www-authenticate", "x-powered-by",
                       "strict-transport-security", "content-security-policy"):
                hdrs[k] = v.strip()[:200]
        if chunked:  # decode chunked bodies (review L4-10)
            out_b, rest = b"", body
            while rest:
                size_line, _, rest = rest.partition(b"\r\n")
                try:
                    n = int(size_line.split(b";")[0] or b"0", 16)
                except ValueError:
                    break
                if n == 0:
                    break
                out_b, rest = out_b + rest[:n], rest[n + 2:]
            body = out_b
        if cookies:
            hdrs["set-cookie"] = cookies
        m = re.search(rb"<title[^>]*>(.*?)</title>", body[:MAX_BODY], re.I | re.S)
        extra, excerpt = {}, body[:2000].decode("latin-1", "replace")
        if "json" in hdrs.get("content-type", "").lower():
            try:
                doc = json.loads(body[:MAX_BODY].decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                doc = None
            if isinstance(doc, dict):
                extra = {"json_top_level_keys": sorted(map(str, doc))[:120], "secret_like_fields": secret_fields(doc)}
                excerpt = json.dumps(withhold(doc))[:2000]   # secret-looking values never leave the wrapper
        out({"ok": True, "frames_sent": sent, "status_line": status[:120], "headers": hdrs,
             "title": m.group(1).decode("latin-1", "replace").strip()[:200] if m else None,
             "body_excerpt": excerpt, "body_bytes": len(body), **extra,
             "redirect_not_followed": hdrs.get("location"), **res})
    except ssl.SSLError as exc:  # keep the reason: an obsolete TLS server is a finding (review L4-12)
        out({"ok": False, "error": "SSLError", "tls_error": str(exc)[:200], "frames_sent": sent, **res}, 5)
    except (OSError, ValueError) as exc:
        out({"ok": False, "error": type(exc).__name__, "frames_sent": sent, **res}, 5)


if __name__ == "__main__":
    main()
