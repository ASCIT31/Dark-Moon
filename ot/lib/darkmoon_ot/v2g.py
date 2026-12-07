"""ISO 15118 session logs (-2 / -20 / DIN 70121 kept apart) and ISO 15118-20 EXI decoded by the external
libcbv2g codec (the only subprocess besides tshark)."""
import base64
import json
import os
import re
import struct

from .core import _dict, _list, _txt, Refused
from .certificates import _b64, x509, x509_bundle, x509_observations


# ════════════════════════════════════════════════ iso15118 ════════════════════════════════════════════════════
NS = {"urn:iso:15118:2:2013:MsgDef": "ISO 15118-2", "urn:iso:15118:2:2010:MsgDef": "ISO 15118-2 (2010 draft)",
      "urn:din:70121:2012:MsgDef": "DIN 70121", "urn:iso:std:iso:15118:-20:AC": "ISO 15118-20 AC",
      "urn:iso:std:iso:15118:-20:DC": "ISO 15118-20 DC", "urn:iso:std:iso:15118:-20:WPT": "ISO 15118-20 WPT",
      "urn:iso:std:iso:15118:-20:ACDP": "ISO 15118-20 ACDP", "urn:iso:std:iso:15118:-20:CommonMessages": "ISO 15118-20"}
_ANSI = re.compile(r"\x1b\[[0-9;]{0,16}m")
_MARKERS = ("Decoded message (ns=Namespace.", "Message to encode (ns=Namespace.")


def _v2g_line(line):
    """Linear extraction of « <marker>(ns=Namespace.X): {json} » (str.find, no backtracking)."""
    for mk in _MARKERS:
        i = line.find(mk)
        if i < 0:
            continue
        j = line.find("): ", i + len(mk))
        if j < 0 or j - (i + len(mk)) > 64:
            return None
        payload = line[j + 3:].strip()
        if payload.startswith("{") and payload.endswith("}"):
            return payload
        return None
    return None


def iso15118_parse(text, now):
    events, offered, negotiated, payments, selected = [], [], None, [], None
    sdp_security, chains, emaid, auth, cert_install, sig_algs, failures = set(), [], None, [], False, set(), []
    for line in text.splitlines():
        if len(line) > 1_000_000:
            continue
        if "Sending SDPRequest" in line or "SDPResponse received" in line:
            i = line.find("Security: ")
            if i >= 0:
                sdp_security.add(_txt(line[i + 10:].split(",")[0].split("]")[0].strip(), 16))
        payload = _v2g_line(_ANSI.sub("", line))
        if payload is None:
            continue
        try:
            j = json.loads(payload)
        except (ValueError, RecursionError):
            continue
        body = _dict(_dict(j.get("V2G_Message")).get("Body")) if isinstance(j, dict) and "V2G_Message" in j else j
        if not isinstance(body, dict) or not body:
            continue
        name = next(iter(body))
        if not isinstance(name, str) or not isinstance(body[name], dict):
            continue                                       # malformed message: not counted, not interpreted
        val = body[name]
        events.append(name[:64])
        if name == "supportedAppProtocolReq":
            for p in _list(val.get("AppProtocol")):
                p = _dict(p)
                ns = p.get("ProtocolNamespace")
                ns = ns if isinstance(ns, str) else ""
                offered.append({"namespace": _txt(ns, 80), "protocol": NS.get(ns, "unknown"),
                                "version": f"{p.get('VersionNumberMajor')}.{p.get('VersionNumberMinor')}"[:16],
                                "schema_id": p.get("SchemaID") if isinstance(p.get("SchemaID"), int) else None})
        elif name == "supportedAppProtocolRes":
            sid = val.get("SchemaID")
            hit = [o for o in offered if o["schema_id"] == sid]
            negotiated = {"response": _txt(val.get("ResponseCode"), 40), "schema_id": sid if isinstance(sid, int) else None,
                          "protocol": hit[0]["protocol"] if hit else None}
        elif name == "ServiceDiscoveryRes":
            payments = [_txt(x, 40) for x in _list(_dict(val.get("PaymentOptionList")).get("PaymentOption"))][:8]
        elif name == "PaymentServiceSelectionReq":
            selected = _txt(val.get("SelectedPaymentOption"), 40)
        elif name == "PaymentDetailsReq":
            e = _txt(val.get("eMAID") or "", 40)
            emaid = (e[:4] + "…" + e[-2:]) if len(e) > 6 else ("…" if e else None)   # identifier, partially masked
            chain = _dict(val.get("ContractSignatureCertChain"))
            ders = []
            for b in [chain.get("Certificate")] + _list(_dict(chain.get("SubCertificates")).get("Certificate")):
                if isinstance(b, str):
                    d = _b64(b.encode("ascii", "ignore"))
                    if d:
                        ders.append(d)
            if ders and x509 is not None and len(chains) < 8:
                pem = b"".join(b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(d) + b"-----END CERTIFICATE-----\n"
                               for d in ders[:8])
                chains.append(x509_bundle(pem, now)[0])
        elif name == "AuthorizationRes":
            auth.append({"response": _txt(val.get("ResponseCode"), 40), "evse_processing": _txt(val.get("EVSEProcessing"), 40)})
        elif name in ("CertificateInstallationReq", "CertificateUpdateReq"):
            cert_install = True
        elif name == "SignedInfo":
            alg = _dict(val.get("SignatureMethod")).get("Algorithm")
            if isinstance(alg, str):
                sig_algs.add(_txt(alg, 120))
        rc = val.get("ResponseCode")
        if isinstance(rc, str) and rc.startswith("FAILED") and len(failures) < 20:
            failures.append(f"{name[:64]}: {_txt(rc, 40)}")
    fam = {"ISO 15118-2": any(o["protocol"].startswith("ISO 15118-2") for o in offered),
           "ISO 15118-20": any(o["protocol"].startswith("ISO 15118-20") for o in offered),
           "DIN 70121": any(o["protocol"] == "DIN 70121" for o in offered)}
    return {"messages_seen": len(events), "message_types": sorted(set(events))[:40], "protocols_offered": offered[:16],
            "protocol_families_offered": fam, "negotiated": negotiated, "sdp_security": sorted(sdp_security)[:8],
            "payment_options_offered": payments, "payment_option_selected": selected,
            "plug_and_charge_attempted": selected == "Contract", "emaid_masked": emaid,
            "contract_chains": chains, "authorization": auth[:20],
            "authorization_final": auth[-1] if auth else None, "certificate_installation_seen": cert_install,
            "xmldsig_signature_methods": sorted(sig_algs)[:10], "failures": failures,
            "limits": "decoded-message logs only; a property absent from the log is « not observed », not « absent »"}


def analyse_iso15118(rep, data, now):
    s = iso15118_parse(data.decode("utf-8", "replace"), now)
    rep.summary = s
    rep.level = "decoded" if s["messages_seen"] else "metadata"
    if not s["messages_seen"]:
        rep.error("no decoded V2G message line found in the log")
        return
    if s["sdp_security"] and "TLS" not in s["sdp_security"]:
        rep.observe("sdp-no-tls", "high", "V2G session without TLS",
                    "SDP announced no TLS: V2G messages (and Plug & Charge material) travel in clear on the PLC link.",
                    {"sdp_security": s["sdp_security"]})
    neg = s["negotiated"] or {}
    if neg.get("protocol") == "DIN 70121":
        rep.observe("din70121", "medium", "DIN 70121 negotiated",
                    "DIN SPEC 70121 has no TLS nor contract authentication: identification relies on EIM / EVCCID.",
                    neg)
    if s["failures"]:
        rep.observe("v2g-failures", "low", "V2G responses with FAILED codes", "; ".join(s["failures"][:5]),
                    {"failures": s["failures"]})
    for ch in s["contract_chains"]:
        x509_observations(rep, ch, prefix="Contract chain: ")


# ════════════════════════════════════════════════ iso20-exi (external codec) ══════════════════════════════════
ISO20_DECODER = "/opt/darkmoon/ot/bin/iso20-exi-decode"
ISO20_MESSAGES = frozenset((
    "SessionSetupReq", "SessionSetupRes", "AuthorizationSetupReq", "AuthorizationSetupRes", "AuthorizationReq",
    "AuthorizationRes", "ServiceDiscoveryReq", "ServiceDiscoveryRes", "ServiceDetailReq", "ServiceDetailRes",
    "ServiceSelectionReq", "ServiceSelectionRes", "ScheduleExchangeReq", "ScheduleExchangeRes", "PowerDeliveryReq",
    "PowerDeliveryRes", "MeteringConfirmationReq", "MeteringConfirmationRes", "SessionStopReq", "SessionStopRes",
    "CertificateInstallationReq", "CertificateInstallationRes", "VehicleCheckInReq", "VehicleCheckInRes",
    "VehicleCheckOutReq", "VehicleCheckOutRes", "unknown"))
ISO20_TIMEOUT = 20


def analyse_iso20_exi(rep, b, path=None, decoder=None):
    """ISO 15118-20 CommonMessages EXI (bare or behind a V2GTP header) decoded by the libcbv2g codec installed in the
    Toolbox. The only subprocess of this kind: argv list, no shell, timeout, empty environment."""
    decoder = decoder or ISO20_DECODER
    v2gtp = len(b) >= 8 and b[0] == 0x01 and b[1] == 0xFE
    s = {"size": len(b), "v2gtp_header": v2gtp, "decoder": decoder}
    if v2gtp:
        s["v2gtp_payload_type"] = f"0x{struct.unpack('>H', b[2:4])[0]:04X}"
        s["v2gtp_payload_length"] = struct.unpack(">I", b[4:8])[0]
    if len(b) < 2:
        raise Refused("input too short for an EXI stream")
    if len(b) > 65536:
        raise Refused("EXI artefact larger than 64 KiB (one V2G message expected)")
    if not (os.path.isfile(decoder) and os.access(decoder, os.X_OK)):
        rep.level = "unsupported"
        s["note"] = ("ISO 15118-20 EXI codec not installed in this Toolbox (/opt/darkmoon/ot/bin/iso20-exi-decode): "
                     "the message is NOT decoded; nothing is inferred from the bytes")
        rep.summary = s
        rep.error("iso20-exi codec not installed: analysis_level unsupported")
        return
    if path is None:
        raise Refused("iso20-exi needs the artefact path (CLI) to hand it to the codec")
    import subprocess
    try:
        p = subprocess.run([decoder, path], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=ISO20_TIMEOUT, env={"PATH": "/usr/bin:/bin"},
                           close_fds=True, shell=False, check=False)
    except subprocess.TimeoutExpired:
        raise Refused("iso20-exi codec timed out")
    except OSError as exc:
        raise Refused(f"iso20-exi codec could not run: {type(exc).__name__}")
    out = p.stdout[:65536].decode("utf-8", "replace").strip().splitlines()
    try:
        d = json.loads(out[-1]) if out else {}
    except ValueError:
        d = {}
    if not isinstance(d, dict) or not d.get("ok"):
        rc = d.get("decode_rc") if isinstance(d, dict) else None
        raise Refused(f"not a decodable ISO 15118-20 CommonMessages EXI stream (codec exit {p.returncode}"
                      + (f", decode_rc {rc}" if isinstance(rc, int) else "") + ")")
    msg = d.get("message") if d.get("message") in ISO20_MESSAGES else "unknown"
    rep.level = "decoded"
    s.update({"protocol": "ISO 15118-20", "schema": "urn:iso:std:iso:15118:-20:CommonMessages", "message": msg,
              "exi_bytes": d.get("exi_bytes") if isinstance(d.get("exi_bytes"), int) else None,
              "codec": "libcbv2g",
              "note": "message / namespace recognition of an authentic -20 EXI artefact, not a -20 session"})
    rep.summary = s
    if msg in ("CertificateInstallationReq", "CertificateInstallationRes"):
        rep.observe("iso20-certificate-installation", "info", "ISO 15118-20 certificate installation message",
                    "Plug & Charge contract certificate provisioning (contract keys travel encrypted inside); "
                    "review the PKI chain with kind x509.", {"message": msg})
    if msg in ("AuthorizationSetupRes", "AuthorizationReq"):
        rep.observe("iso20-authorization", "info", "ISO 15118-20 authorisation exchange",
                    "EIM vs PnC selection / contract signature happen here; -20 mandates TLS 1.3 on the link.",
                    {"message": msg})
