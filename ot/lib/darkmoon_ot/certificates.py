"""x509: PEM / DER bundles, certificate facts, chains built inside the bundle, ISO 15118 / V2G profile
checks. Private keys are reported by fingerprint only."""
import base64
import binascii
import datetime as dt
import hashlib
import re
from collections import Counter

from .core import Refused


try:  # optional: certificate decoding (present in the Toolbox); without it x509 degrades to metadata
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes as _hashes  # noqa: F401
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.serialization import Encoding as _Enc
except Exception:  # noqa: BLE001
    x509 = None


# ════════════════════════════════════════════════ x509 ════════════════════════════════════════════════════════
_PEM_LABEL = re.compile(rb"[A-Z0-9 ]{3,40}")
_PEM_BODY_CAP = 1024 * 1024


def split_pem(data, max_blocks=512):
    """Linear PEM splitter (C-04: no backtracking regex). One pass over the lines; a BEGIN line opens a block, the
    matching END line closes it. Returns [(label, body | None, encrypted)]: body None = header without a complete
    body (unterminated, mismatched END, or empty)."""
    blocks, label, body, size, enc = [], None, [], 0, False
    for raw in data.split(b"\n"):
        s = raw.strip()
        if s.startswith(b"-----BEGIN ") and s.endswith(b"-----") and len(s) <= 64 \
                and _PEM_LABEL.fullmatch(s[11:-5]):
            if label is not None:
                blocks.append((label, None, enc))
            label, body, size, enc = s[11:-5].decode(), [], 0, False
        elif s.startswith(b"-----END ") and s.endswith(b"-----") and label is not None:
            complete = s[9:-5].decode("latin-1") == label and size > 0
            blocks.append((label, b"".join(body) if complete else None, enc))
            label = None
        elif label is not None:
            if s.startswith((b"Proc-Type:", b"DEK-Info:")):
                enc = True
            elif s and size < _PEM_BODY_CAP:
                body.append(s)
                size += len(s)
        if len(blocks) >= max_blocks:
            break
    if label is not None and len(blocks) < max_blocks:
        blocks.append((label, None, enc))
    return blocks


def _b64(body):
    try:
        return base64.b64decode(body, validate=False)
    except (binascii.Error, ValueError):
        return None


def _utc(c, attr):
    v = getattr(c, attr + "_utc", None)
    if v is None:
        v = getattr(c, attr).replace(tzinfo=dt.timezone.utc)
    return v


def _role_of(name):
    dc = [a.value for a in name if a.oid.dotted_string == "0.9.2342.19200300.100.1.25"]
    return dc[0] if dc else None


def _key_facts(pub):
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"type": "EC", "curve": pub.curve.name, "bits": pub.curve.key_size}
    if isinstance(pub, rsa.RSAPublicKey):
        return {"type": "RSA", "bits": pub.key_size}
    return {"type": type(pub).__name__}


def _signed_by(child, parent):
    try:
        pub = parent.public_key()
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        elif isinstance(pub, rsa.RSAPublicKey):
            pub.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        else:
            return False
        return True
    except Exception:  # noqa: BLE001
        return False


def cert_facts(c, now):
    nb, na = _utc(c, "not_valid_before"), _utc(c, "not_valid_after")
    try:
        sig_hash = getattr(c.signature_hash_algorithm, "name", None)
    except Exception:  # noqa: BLE001
        sig_hash = None
    f = {"subject": c.subject.rfc4514_string()[:200], "issuer": c.issuer.rfc4514_string()[:200],
         "serial": format(c.serial_number, "x")[:40], "sha256": hashlib.sha256(c.public_bytes(_Enc.DER)).hexdigest(),
         "not_before": nb.isoformat(), "not_after": na.isoformat(), "time_valid": nb <= now <= na,
         "self_issued": c.subject == c.issuer, "key": _key_facts(c.public_key()), "signature_hash": sig_hash,
         "v2g_role_dc": _role_of(c.subject)}
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value
        f["ca"], f["path_length"] = bc.ca, bc.path_length
    except Exception:  # noqa: BLE001
        f["ca"] = None
    try:
        ku = c.extensions.get_extension_for_class(x509.KeyUsage).value
        f["key_usage"] = [n for n in ("digital_signature", "key_cert_sign", "crl_sign", "key_agreement")
                          if getattr(ku, n, False)]
    except Exception:  # noqa: BLE001
        f["key_usage"] = None
    v2g = []
    if f["v2g_role_dc"] or "V2G" in f["subject"].upper():
        if f["key"].get("curve") != "secp256r1":
            v2g.append("ISO 15118-2 profile expects ECDSA secp256r1 keys")
        if f["signature_hash"] != "sha256":
            v2g.append("ISO 15118-2 profile expects SHA-256 signatures")
    f["v2g_profile_remarks"] = v2g
    return f


def x509_bundle(data, now):
    """Facts + chains of a bundle (also used by iso15118). Returns (summary dict, list of DER errors)."""
    blocks = split_pem(data)
    ders, errors, keys = [], [], []
    for label, body, enc in blocks:
        if label in ("CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"):
            d = _b64(body) if body else None
            if d:
                ders.append(d)
            else:
                errors.append(f"{label} block without a decodable body")
        elif "PRIVATE KEY" in label:
            d = _b64(body) if body else None
            keys.append({"label": label, "complete": bool(d), "encrypted": enc or label == "ENCRYPTED PRIVATE KEY",
                         "sha256_prefix": hashlib.sha256(d).hexdigest()[:16] if d else None})
    if not blocks and data[:1] == b"\x30":
        ders.append(bytes(data))
    certs, facts = [], []
    for d in ders[:64]:
        try:
            c = x509.load_der_x509_certificate(d)
            f = cert_facts(c, now)
        except Exception:  # noqa: BLE001
            facts.append({"error": "undecodable certificate"})
            errors.append("undecodable certificate")
            continue
        certs.append((c, len(facts)))
        facts.append(f)
    chains = []
    for c, i in certs:
        if facts[i].get("ca"):
            continue
        path, cur, ok, seen = [i], c, True, {i}
        while cur.subject != cur.issuer and len(path) < 8:
            parents = [(p, j) for p, j in certs if p.subject == cur.issuer and j not in seen]
            if not parents:
                break
            p, j = parents[0]
            ok = ok and _signed_by(cur, p)
            path.append(j)
            seen.add(j)
            cur = p
        anchor = cur.subject == cur.issuer and _signed_by(cur, cur)
        chains.append({"leaf": facts[i]["subject"], "path": [facts[k]["subject"] for k in path],
                       "signatures_valid": ok, "ends_on_self_signed_root_in_bundle": anchor,
                       "all_time_valid": all(facts[k]["time_valid"] for k in path),
                       "note": "built only from the bundle; trust in the root is NOT asserted"})
    return {"certificates": facts, "chains": chains, "private_keys": keys, "reference_time": now.isoformat(),
            "pem_blocks": len(blocks)}, errors


def x509_observations(rep, s, prefix=""):
    for f in s["certificates"]:
        if "error" in f:
            continue
        ev = {"subject": f["subject"], "sha256": f["sha256"]}
        if not f["time_valid"]:
            rep.observe("cert-time-invalid", "medium", f"{prefix}Certificate outside its validity period",
                        f"not_before {f['not_before']}, not_after {f['not_after']} at the reference time.", ev)
        k = f["key"]
        if (k.get("type") == "RSA" and k.get("bits", 0) < 2048) or (k.get("type") == "EC" and k.get("bits", 0) < 256):
            rep.observe("cert-weak-key", "high", f"{prefix}Weak certificate key", f"{k}", ev)
        if f["signature_hash"] in ("md5", "sha1"):
            rep.observe("cert-weak-digest", "high", f"{prefix}Certificate signed with {f['signature_hash'].upper()}",
                        "Collision-prone signature digest.", ev)
        if f["v2g_profile_remarks"]:
            rep.observe("v2g-profile", "low", f"{prefix}Certificate deviates from the ISO 15118-2 profile",
                        "; ".join(f["v2g_profile_remarks"]), ev)
    for ch in s["chains"]:
        if not ch["signatures_valid"]:
            rep.observe("chain-signature-invalid", "high", f"{prefix}Certificate chain signature does not verify",
                        "A certificate in the path is not signed by its issuer found in the bundle (forged or "
                        "mismatched).", {"path": ch["path"]})
    for k in s.get("private_keys", []):
        rep.observe("private-key-present", "high" if not k["encrypted"] else "medium",
                    f"{prefix}Private key material in the artefact",
                    "Reported by presence and fingerprint only; the value is never printed.", k)


def analyse_x509(rep, data, now):
    if x509 is None:
        blocks = split_pem(data)
        if not blocks and data[:1] != b"\x30":
            raise Refused("no PEM block and not DER")
        rep.level = "metadata"
        rep.summary = {"pem_blocks": Counter(lbl for lbl, _, _ in blocks), "der": not blocks}
        rep.error("cryptography not importable: certificates not decoded")
        return
    s, errors = x509_bundle(data, now)
    if not s["certificates"] and not s["private_keys"]:
        raise Refused("no certificate found (neither PEM CERTIFICATE block nor DER)")
    for e in errors[:20]:
        rep.error(e)
    rep.level = "decoded"
    rep.summary = s
    x509_observations(rep, s)
