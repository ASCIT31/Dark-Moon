"""ot-offline (ot/bin/ot-offline): offline analysers for X.509 / V2G chains, ISO 15118 session logs, CAN (candump,
DBC), AUTOSAR ARXML, DDS-Security XML, ELF, CCSDS and ESP32 images.

Artefacts are untrusted: the analyser must parse without executing, never print key material or secret values,
keep ISO 15118-2, -20 and DIN 70121 apart, refuse what it cannot recognise (exit 2), and stay linear in time
(C-04: the former PEM regex was exponential).
"""

import ast
import base64
import datetime as dt
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import random
import struct
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

BIN = Path(__file__).resolve().parents[2] / "ot" / "bin" / "ot-offline"
_loader = importlib.machinery.SourceFileLoader("ot_offline_t", str(BIN))
off = importlib.util.module_from_spec(importlib.util.spec_from_loader(_loader.name, _loader))
_loader.exec_module(off)

NOW = dt.datetime(2026, 11, 27, tzinfo=dt.timezone.utc)
DC = x509.ObjectIdentifier("0.9.2342.19200300.100.1.25")
CONTRACT_KEYS = {"ok", "kind", "analysis_level", "summary", "observations", "errors", "truncated"}


def A(kind, data, **kw):
    r = off.analyse(kind, data, **kw)
    assert set(r) == CONTRACT_KEYS and r["kind"] == kind
    assert r["analysis_level"] in ("decoded", "metadata", "heuristic", "unsupported")
    for o in r["observations"]:
        assert set(o) == {"id", "severity_hint", "title", "detail", "evidence"}
        assert o["severity_hint"] in off.core.SEVERITIES
    json.dumps(r)
    return r


def codes(r):
    return {o["id"].split(".")[1] for o in r["observations"]}


def obs(r, code):
    return [o for o in r["observations"] if o["id"].split(".")[1] == code]


# ── tool hygiene ────────────────────────────────────────────────────────────────────────────────────────────
SUBPROCESS_OWNERS = {"tshark_version", "tshark_rows", "analyse_iso20_exi"}


LIB = BIN.parents[1] / "lib" / "darkmoon_ot"
SOURCES = [BIN] + sorted(LIB.glob("*.py"))     # the entry point and every module of its package


def test_tool_is_offline_and_read_only_by_construction():
    src = BIN.read_text()
    assert src.startswith("#!/usr/bin/env python3\n") and "offline, read-only, no network" in src[:400]
    assert len(SOURCES) > 10 and {p.name for p in SOURCES} >= {"core.py", "pcap_builtin.py", "pcap_tshark.py"}
    forbidden = {"socket", "urllib", "http", "requests", "ssl", "asyncio", "ftplib", "smtplib",
                 "tempfile", "shutil", "ctypes", "multiprocessing", "pty", "telnetlib"}
    for path in SOURCES:
        src = path.read_text()
        imported = set()
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and not node.level:
                imported.add((node.module or "").split(".")[0])
        assert not imported & forbidden, path.name
        assert "analyse_firmware" not in src and "os.system" not in src and "os.popen" not in src
        assert "os.exec" not in src and "os.spawn" not in src and "eval(" not in src and "exec(" not in src
    assert BIN.stat().st_mode & 0o111
    assert not list(LIB.glob("*.py[co]")) and not (LIB / "__pycache__").exists()


def test_subprocess_only_for_tshark_and_the_iso20_codec_argv_no_shell():
    """Exactly two external programs may run (tshark, iso20-exi-decode): argv list, shell=False, explicit env."""
    owners = {}
    trees = [ast.parse(p.read_text()) for p in SOURCES]
    for fn in (n for tree in trees for n in ast.walk(tree)):
        if not isinstance(fn, ast.FunctionDef):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Import) and any(a.name == "subprocess" for a in node.names):
                owners.setdefault(fn.name, []).append("import")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess":
                kw = {k.arg: k.value for k in node.keywords}
                assert node.func.attr in ("run", "Popen"), node.func.attr
                assert isinstance(kw.get("shell"), ast.Constant) and kw["shell"].value is False
                assert "env" in kw and "stdin" in kw
                if node.func.attr == "run":
                    assert "timeout" in kw
                assert isinstance(node.args[0], (ast.List, ast.Name))
                owners.setdefault(fn.name, []).append(node.func.attr)
    assert set(owners) == SUBPROCESS_OWNERS
    for tree in trees:
        top = [n for n in tree.body if isinstance(n, ast.Import) and any(a.name == "subprocess" for a in n.names)]
        assert not top                                # imported lazily, only where it runs


def test_help_exits_zero():
    p = subprocess.run([sys.executable, str(BIN), "--help"], capture_output=True, text=True, timeout=30)
    assert p.returncode == 0 and "usage: ot-offline" in p.stdout and "esp32" in p.stdout


# ── library loading (ot/lib/darkmoon_ot next to ot/bin, python -I ignores PYTHONPATH) ─────────────────────────
def test_isolated_interpreter_loads_the_package_next_to_the_script(tmp_path):
    f = tmp_path / "bus.log"
    f.write_text("(1.000000) can0 7E0#0227010000000000\n")
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(tmp_path)}          # ignored under -I
    (tmp_path / "darkmoon_ot").mkdir()
    (tmp_path / "darkmoon_ot" / "__init__.py").write_text("raise SystemExit('shadow package imported')\n")
    p = subprocess.run([sys.executable, "-I", "-B", str(BIN), "candump", str(f)], capture_output=True, text=True,
                       timeout=60, env=env, cwd=tmp_path)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["summary"]["decoder"] in ("builtin", "python-can")
    assert not list(LIB.glob("*.py[co]")) and not (LIB / "__pycache__").exists()


def test_a_darkmoon_ot_module_loaded_from_elsewhere_is_refused(monkeypatch, capsys):
    fake = types.ModuleType("darkmoon_ot.planted")
    fake.__file__ = "/tmp/planted/darkmoon_ot/planted.py"
    monkeypatch.setitem(sys.modules, "darkmoon_ot.planted", fake)
    loader = importlib.machinery.SourceFileLoader("ot_offline_planted", str(BIN))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    with pytest.raises(SystemExit) as exc:
        loader.exec_module(mod)
    out = json.loads(capsys.readouterr().out)
    assert exc.value.code == 2 and out["ok"] is False and "darkmoon_ot.planted" in out["errors"][0]


def test_installed_library_must_be_root_owned_and_not_writable(tmp_path):
    """Installed layout (INSTALL_DIR): a module not owned by root (or group / world writable) is refused."""
    ot = tmp_path / "ot"
    (ot / "bin").mkdir(parents=True)
    (ot / "lib" / "darkmoon_ot").mkdir(parents=True)
    for m in LIB.glob("*.py"):
        (ot / "lib" / "darkmoon_ot" / m.name).write_bytes(m.read_bytes())
    src = BIN.read_text().replace('INSTALL_DIR = "/opt/darkmoon/ot"', f'INSTALL_DIR = "{ot}"', 1)
    assert src != BIN.read_text()
    (ot / "bin" / "ot-offline").write_text(src)
    p = subprocess.run([sys.executable, "-I", "-B", str(ot / "bin" / "ot-offline"), "--help"], capture_output=True,
                       text=True, timeout=60)
    if os.geteuid() == 0:                                  # root-owned copy: only the writable bit can be tested
        os.chmod(ot / "lib" / "darkmoon_ot" / "core.py", 0o666)
        p = subprocess.run([sys.executable, "-I", "-B", str(ot / "bin" / "ot-offline"), "--help"],
                           capture_output=True, text=True, timeout=60)
    assert p.returncode == 2 and "library refused" in json.loads(p.stdout)["errors"][0]


# ── CLI contract ────────────────────────────────────────────────────────────────────────────────────────────
def cli(argv, monkeypatch=None, roots=None):
    if roots is not None:
        monkeypatch.setattr(off, "ALLOWED_ROOTS", roots)
    buf = io.StringIO()
    code = off.main(argv, stdout=buf)
    return code, json.loads(buf.getvalue())


@pytest.mark.parametrize("argv", [[], ["x509"], ["exec", "/tmp/a"], ["iso20-exi", "/tmp/absent-w6-iso20"], ["firmware", "/tmp/a"],
                                  ["x509", "/etc/passwd"], ["x509", "/tmp/../etc/passwd"], ["x509", "/tmp/absent"]])
def test_cli_refusals_exit_2(argv):
    code, r = cli(argv)
    assert code == 2 and r["ok"] is False and r["errors"]


def test_cli_analyses_a_file_under_an_allowed_root(tmp_path, monkeypatch):
    f = tmp_path / "bus.log"
    f.write_text("(1.000000) can0 7E0#0227010000000000\n")
    code, r = cli(["candump", str(f)], monkeypatch, (str(tmp_path),))
    assert code == 0 and r["ok"] and set(r) == CONTRACT_KEYS
    code, r = cli(["ccsds", str(f)], monkeypatch, (str(tmp_path),))
    assert code == 2 and r["ok"] is False


def test_cli_refuses_symlink_escape_and_directories(tmp_path, monkeypatch):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "link").symlink_to("/etc/hostname")
    code, r = cli(["x509", str(tmp_path / "in" / "link")], monkeypatch, (str(tmp_path / "in"),))
    assert code == 2 and "under" in r["errors"][0]
    code, r = cli(["x509", str(tmp_path / "in")], monkeypatch, (str(tmp_path),))
    assert code == 2


def test_cli_size_cap(tmp_path, monkeypatch):
    f = tmp_path / "big.dbc"
    f.write_bytes(b"BU_: A\n" * 10)
    monkeypatch.setattr(off, "MAX_OTHER", 16)
    code, r = cli(["dbc", str(f)], monkeypatch, (str(tmp_path),))
    assert code == 2 and "too large" in r["errors"][0]


# ── x509 ────────────────────────────────────────────────────────────────────────────────────────────────────
def name(cn, dc=None):
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Lab")]
    if dc:
        attrs.append(x509.NameAttribute(DC, dc))
    return x509.Name(attrs)


def cert(subject, issuer, key, issuer_key, ca, start, days, digest=hashes.SHA256()):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(start)
         .not_valid_after(start + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(issuer_key, digest)


def pem(*certs):
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


@pytest.fixture(scope="module")
def pki():
    rk, sk, lk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = cert(name("MORootCA", "MO"), name("MORootCA", "MO"), rk, rk, True, NOW - dt.timedelta(days=400), 3650)
    sub = cert(name("MOSubCA", "MO"), root.subject, sk, rk, True, NOW - dt.timedelta(days=400), 3000)
    leaf_ok = cert(name("DEEVEC12345678", "MO"), sub.subject, lk, sk, False, NOW - dt.timedelta(days=10), 365)
    leaf_old = cert(name("DEEVEC12345678", "MO"), sub.subject, lk, sk, False, NOW - dt.timedelta(days=800), 730)
    other = ec.generate_private_key(ec.SECP256R1())
    leaf_forged = cert(name("DEEVEC12345678", "MO"), sub.subject, lk, other, False, NOW - dt.timedelta(days=1), 365)
    return {"root": root, "sub": sub, "ok": leaf_ok, "old": leaf_old, "forged": leaf_forged, "leaf_key": lk}


def test_valid_chain(pki):
    r = A("x509", pem(pki["ok"], pki["sub"], pki["root"]), now=NOW)
    assert r["ok"] and r["analysis_level"] == "decoded" and r["observations"] == []
    [ch] = r["summary"]["chains"]
    assert ch["signatures_valid"] and ch["ends_on_self_signed_root_in_bundle"] and ch["all_time_valid"]
    assert len(ch["path"]) == 3 and "NOT asserted" in ch["note"]
    leaf = r["summary"]["certificates"][0]
    assert leaf["v2g_role_dc"] == "MO" and leaf["key"] == {"type": "EC", "curve": "secp256r1", "bits": 256}


def test_expired_contract_is_reported_not_guessed(pki):
    r = A("x509", pem(pki["old"], pki["sub"], pki["root"]), now=NOW)
    assert r["summary"]["certificates"][0]["time_valid"] is False and "cert-time-invalid" in codes(r)
    assert r["summary"]["chains"][0]["signatures_valid"] is True


def test_forged_signature_breaks_the_chain(pki):
    r = A("x509", pem(pki["forged"], pki["sub"], pki["root"]), now=NOW)
    assert r["summary"]["chains"][0]["signatures_valid"] is False
    assert obs(r, "chain-signature-invalid")[0]["severity_hint"] == "high"


def test_missing_root_is_not_a_trusted_chain(pki):
    r = A("x509", pem(pki["ok"], pki["sub"]), now=NOW)
    assert r["summary"]["chains"][0]["ends_on_self_signed_root_in_bundle"] is False


def test_der_single_certificate(pki):
    r = A("x509", pki["root"].public_bytes(serialization.Encoding.DER), now=NOW)
    assert r["ok"] and len(r["summary"]["certificates"]) == 1


def test_v2g_profile_and_weak_crypto():
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    c = cert(name("V2GRootCA", "V2G"), name("V2GRootCA", "V2G"), k, k, True, NOW - dt.timedelta(days=1), 10,
             digest=hashes.SHA384())
    r = A("x509", pem(c), now=NOW)
    f = r["summary"]["certificates"][0]
    assert any("secp256r1" in x for x in f["v2g_profile_remarks"]) and any("SHA-256" in x for x in f["v2g_profile_remarks"])
    assert {"v2g-profile", "cert-weak-key"} <= codes(r)


def test_private_key_presence_only_never_value(pki):
    key = pki["leaf_key"].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
    r = A("x509", key + pem(pki["root"]), now=NOW)
    [o] = obs(r, "private-key-present")
    assert o["evidence"]["label"] == "PRIVATE KEY" and len(o["evidence"]["sha256_prefix"]) == 16
    body = key.split(b"\n")[1].decode()
    assert body not in json.dumps(r)


def test_garbage_and_refusals():
    r = A("x509", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", now=NOW)
    assert r["summary"]["certificates"] == [{"error": "undecodable certificate"}] and r["errors"]
    for data in (b"", b"hello", b"-----BEGIN CERTIFICATE-----\nAAAA\n"):
        assert A("x509", data, now=NOW)["ok"] is False


# ── C-04: PEM splitting is linear ───────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("adversarial", [
    b"-----BEGIN KEY-----\n" + b"A" * 200_000,                                       # C-04 64-byte case, scaled up
    b"-----BEGIN CERTIFICATE-----\n" + (b"A" * 32 + b"\n") * 6100,                   # truncated PEM, no END
    b"-----BEGIN CERTIFICATE-----\n" * 7200,                                           # BEGIN storm
    (b"-----BEGIN X-----" + b"-" * 50) * 3000,                                         # no newline at all
    b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n" + b"A=" * 100_000,   # encrypted header + junk
])
def test_pem_adversarial_200k_under_one_second(adversarial):
    assert len(adversarial) >= 199_000
    t0 = time.monotonic()
    off.certificates.split_pem(adversarial)
    off.analyse("x509", adversarial, now=NOW)
    off.analyse("esp32", b"\xe9" + adversarial)
    assert time.monotonic() - t0 < 1.0


def test_split_pem_semantics():
    blocks = off.certificates.split_pem(b"junk\n-----BEGIN A B-----\nQUJD\nREVG\n-----END A B-----\n-----BEGIN CCC-----\n"
                           b"QQ==\n-----END DDD-----\n-----BEGIN EEE-----\nQQ==\n-----BEGIN X-----\n")
    assert blocks == [("A B", b"QUJDREVG", False), ("CCC", None, False), ("EEE", None, False)]


# ── iso15118 ────────────────────────────────────────────────────────────────────────────────────────────────
def line(kind, ns, obj):
    return f"2026-11-26 22:51:55 [DEBG] iso15118_car pybind :: {kind} (ns=Namespace.{ns}): {json.dumps(obj)}"


def v2g(body):
    return {"V2G_Message": {"Header": {"SessionID": "AA"}, "Body": body}}


def session_log(pki, leaf="ok", auth=("FAILED", "Finished"), offered=("urn:iso:15118:2:2013:MsgDef",), sec="TLS"):
    chain = {"Certificate": base64.b64encode(pki[leaf].public_bytes(serialization.Encoding.DER)).decode(),
             "SubCertificates": {"Certificate": [base64.b64encode(pki["sub"].public_bytes(serialization.Encoding.DER)).decode()]}}
    return "\n".join([
        f"x :: Sending SDPRequest: [Security: {sec}, Protocol: TCP]",
        line("Message to encode", "SAP", {"supportedAppProtocolReq": {"AppProtocol": [
            {"ProtocolNamespace": ns, "VersionNumberMajor": 2, "VersionNumberMinor": 0, "SchemaID": i + 1, "Priority": i + 1}
            for i, ns in enumerate(offered)]}}),
        line("Decoded message", "SAP", {"supportedAppProtocolRes": {"ResponseCode": "OK_SuccessfulNegotiation", "SchemaID": 1}}),
        line("Decoded message", "ISO_V2_MSG_DEF", v2g({"ServiceDiscoveryRes": {"ResponseCode": "OK", "PaymentOptionList": {"PaymentOption": ["ExternalPayment", "Contract"]}}})),
        line("Message to encode", "ISO_V2_MSG_DEF", v2g({"PaymentServiceSelectionReq": {"SelectedPaymentOption": "Contract"}})),
        line("Message to encode", "ISO_V2_MSG_DEF", v2g({"PaymentDetailsReq": {"eMAID": "DEEVEC12345678", "ContractSignatureCertChain": chain}})),
        line("Message to encode", "XML_DSIG", {"SignedInfo": {"SignatureMethod": {"Algorithm": "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"}}}),
        line("Decoded message", "ISO_V2_MSG_DEF", v2g({"AuthorizationRes": {"ResponseCode": "OK", "EVSEProcessing": "Ongoing"}})),
        line("Decoded message", "ISO_V2_MSG_DEF", v2g({"AuthorizationRes": {"ResponseCode": auth[0], "EVSEProcessing": auth[1]}})),
    ]).encode()


def test_iso15118_2_pnc_session(pki):
    r = A("iso15118", session_log(pki), now=NOW)
    s = r["summary"]
    assert r["ok"] and r["analysis_level"] == "decoded"
    assert s["negotiated"] == {"response": "OK_SuccessfulNegotiation", "schema_id": 1, "protocol": "ISO 15118-2"}
    assert s["protocol_families_offered"] == {"ISO 15118-2": True, "ISO 15118-20": False, "DIN 70121": False}
    assert s["sdp_security"] == ["TLS"] and s["plug_and_charge_attempted"] is True
    assert s["authorization_final"] == {"response": "FAILED", "evse_processing": "Finished"}
    assert s["failures"] == ["AuthorizationRes: FAILED"] and "v2g-failures" in codes(r)
    assert s["emaid_masked"] == "DEEV…78"
    assert s["contract_chains"][0]["certificates"][0]["time_valid"] is True
    assert "not observed" in s["limits"] and "sdp-no-tls" not in codes(r)


def test_iso15118_20_is_never_reported_as_2(pki):
    r = A("iso15118", session_log(pki, offered=("urn:iso:std:iso:15118:-20:AC", "urn:iso:15118:2:2013:MsgDef")), now=NOW)
    assert r["summary"]["protocol_families_offered"]["ISO 15118-20"] and r["summary"]["protocol_families_offered"]["ISO 15118-2"]
    assert r["summary"]["negotiated"]["protocol"] == "ISO 15118-20 AC"


def test_iso15118_no_tls_and_din(pki):
    r = A("iso15118", session_log(pki, offered=("urn:din:70121:2012:MsgDef",), sec="NONE"), now=NOW)
    assert {"sdp-no-tls", "din70121"} <= codes(r)


def test_expired_contract_in_session(pki):
    r = A("iso15118", session_log(pki, leaf="old"), now=NOW)
    assert r["summary"]["contract_chains"][0]["certificates"][0]["time_valid"] is False
    assert "cert-time-invalid" in codes(r)


def test_hostile_log_lines_are_ignored():
    text = "\n".join(["Decoded message (ns=Namespace.SAP): {not json", "Decoded message (ns=Namespace.SAP): " + "[" * 5000,
                      "Decoded message (ns=Namespace.SAP): {" + '"a":' * 100_000 + "1}",
                      line("Decoded message", "SAP", {"supportedAppProtocolRes": "x"}),
                      line("Decoded message", "ISO_V2_MSG_DEF", v2g({"ServiceDiscoveryRes": {"PaymentOptionList": 7}})),
                      line("Decoded message", "ISO_V2_MSG_DEF", v2g({"PaymentDetailsReq": {"ContractSignatureCertChain": {"Certificate": "!!!"}}})),
                      "\x1b[31mnoise", "Decoded message (ns=Namespace.SAP): " * 20000])
    r = A("iso15118", text.encode(), now=NOW)
    assert r["ok"] and r["summary"]["negotiated"] is None and r["summary"]["authorization_final"] is None


def test_log_without_v2g_is_not_observed_not_absent():
    r = A("iso15118", b"plain log\nno session", now=NOW)
    assert r["ok"] and r["analysis_level"] == "metadata" and r["summary"]["messages_seen"] == 0 and r["errors"]


# ── candump ─────────────────────────────────────────────────────────────────────────────────────────────────
CANDUMP_L = b"""(1700000000.000000) can0 123#DEADBEEF
(1700000000.010000) can0 123#DEADBEEF
(1700000000.020000) can0 123#DEADBEF0
(1700000000.100000) can0 7DF#0201000000000000
(1700000000.200000) can0 7E0#0227010000000000
(1700000000.210000) can0 7E8#0667011122334400
(1700000000.300000) can0 7E0#0627021A2B3C4D00
(1700000000.310000) can0 7E8#0267020000000000
(1700000000.400000) can0 7E0#0227010000000000
(1700000000.410000) can0 7E8#0667011122334400
(1700000000.500000) can0 7E0#1014340044000000
(1700000000.600000) can0 7E0#0431010203000000
(1700000000.700000) can0 7E0#0211010000000000
(1700000000.800000) can0 18DAF110#032E01020000000000
(1700000000.900000) can0 456#R
(1700000001.000000) can1 20000080#0000000000000000
(1700000001.100000) can0 321##1112233
garbage line
"""

CANDUMP_C = b"""  can0  123   [4]  DE AD BE EF
 (1700000000.500000)  can0  7E0   [8]  02 11 01 00 00 00 00 00
  can0  7E8   [3]  02 51 01
  can0  456   [0]  remote request
"""


def test_candump_log_format():
    r = A("candump", CANDUMP_L)
    s = r["summary"]
    assert r["ok"] and r["analysis_level"] == "decoded" and s["frames"] == 17 and s["unparsed_lines"] == 1
    top = {e["id"]: e for e in s["top_ids"]}
    assert top["0x123"]["frames"] == 3 and top["0x123"]["rate_hz"] == pytest.approx(100.0)
    assert s["error_frames"] == 1 and s["remote_frames"] == 1 and s["can_fd_frames"] == 1
    uds = s["uds"]
    assert uds["requests"]["SecurityAccess"] == 3 and uds["security_access"] == {"requestSeed": 2, "sendKey": 1, "keyAccepted": 1}
    assert uds["requests"]["RequestDownload"] == 1 and uds["requests"]["RoutineControl"] == 1
    assert uds["obd_modes"] == {"0x01": 1}
    c = codes(r)
    assert {"uds-securityaccess", "uds-requestdownload", "uds-routinecontrol", "uds-ecureset",
            "uds-writedatabyidentifier", "uds-static-seed", "uds-no-authentication"} <= c
    assert obs(r, "uds-securityaccess")[0]["severity_hint"] == "high"            # key accepted on the bus
    assert "1a2b3c4d" not in json.dumps(r).lower()


def test_candump_classic_format():
    r = A("candump", CANDUMP_C)
    assert r["summary"]["frames"] == 4 and r["summary"]["uds"]["positive_responses"] == {"ECUReset": 1}
    assert r["summary"]["interfaces"] == {"can0": 4}


@pytest.mark.parametrize("data", [b"", b"hello world\n", b"\x00\xff" * 1000, b"(1.0) can0 123#ABC\n"])
def test_candump_refusals(data):
    r = A("candump", data)
    assert r["ok"] is False


def test_candump_linear_on_long_lines():
    t0 = time.monotonic()
    A("candump", (b"(1.0) can0 " + b"1" * 200_000 + b"\n") * 5 + b"(1.0) can0 123#00\n" + b" " * 300_000)
    assert time.monotonic() - t0 < 1.0


# ── dbc ─────────────────────────────────────────────────────────────────────────────────────────────────────
DBC = '''VERSION ""
BU_: ECU1 GW IMMO
BO_ 256 EngineData: 8 ECU1
 SG_ RPM : 0|16@1+ (0.25,0) [0|16383] "rpm" GW
BO_ 300 BrakeCmd: 8 GW
 SG_ BrakePressure : 0|16@1+ (1,0) [0|250] "bar" ECU1
BO_ 301 SteerCmd: 8 GW
 SG_ SteerAngle : 0|16@1- (0.1,0) [-780|780] "deg" ECU1
 SG_ SteerAlive : 16|4@1+ (1,0) [0|15] "" ECU1
BO_ 512 ImmoChallenge: 8 IMMO
 SG_ ImmoSeed : 0|32@1+ (1,0) [0|0] "" ECU1
BO_ 2015 OBD_Request: 8 GW
 SG_ Data : 0|64@1+ (1,0) [0|0] "" ECU1
BO_ 2566844150 J1939Speed: 8 ECU1
 SG_ Spd m1 : 0|16@1+ (1,0) [0|250] "kmh" GW
VAL_ 256 RPM 0 "idle" 1 "run" ;
'''


def test_dbc_builtin_parser():
    r = off.core.Report("dbc")
    off.canbus.analyse_dbc(r, DBC.encode(), use_cantools=False)
    d = r.as_dict()
    s = d["summary"]
    assert d["analysis_level"] == "metadata" and s["decoder"] == "builtin"
    assert s["messages"] == 6 and s["signals"] == 7 and s["nodes"] == ["ECU1", "GW", "IMMO"] and s["value_tables"] == 1
    assert s["extended_ids"] == 1
    c = codes(d)
    assert {"diagnostic-messages", "security-signals", "no-secoc", "safety-without-counter"} <= c
    [w] = obs(d, "safety-without-counter")
    assert w["evidence"]["messages"] == ["BrakeCmd"]                        # SteerCmd has an alive counter
    assert {"id": "0x7DF", "name": "OBD_Request"} in obs(d, "diagnostic-messages")[0]["evidence"]["messages"]


def test_dbc_secoc_signal_suppresses_no_secoc():
    r = A("dbc", (DBC + "BO_ 700 Sec: 8 GW\n SG_ Sec_MAC : 0|24@1+ (1,0) [0|0] \"\" ECU1\n").encode())
    assert "no-secoc" not in codes(r)


def test_dbc_uses_cantools_when_importable(monkeypatch):
    sig = types.SimpleNamespace(name="Freshness", start=0, length=8, byte_order="little_endian", is_signed=False,
                                choices={0: "a"})
    msg = types.SimpleNamespace(frame_id=0x100, is_extended_frame=False, name="M", length=8, senders=["A"], signals=[sig])
    db = types.SimpleNamespace(messages=[msg], nodes=[types.SimpleNamespace(name="A")])
    fake = types.SimpleNamespace(database=types.SimpleNamespace(load_string=lambda text, database_format: db))
    monkeypatch.setitem(sys.modules, "cantools", fake)
    r = A("dbc", b"VERSION \"\"\nBO_ 256 M: 8 A\n")
    assert r["analysis_level"] == "decoded" and r["summary"]["decoder"] == "cantools" and r["summary"]["value_tables"] == 1
    assert "no-secoc" not in codes(r)


def test_dbc_cantools_rejection_falls_back(monkeypatch):
    def boom(*a, **k):
        raise ValueError("bad")
    monkeypatch.setitem(sys.modules, "cantools", types.SimpleNamespace(database=types.SimpleNamespace(load_string=boom)))
    r = A("dbc", DBC.encode())
    assert r["ok"] and r["summary"]["decoder"] == "builtin" and "cantools rejected" in r["errors"][0]


@pytest.mark.parametrize("data", [b"", b"just some text, not a can database", b"VERSION\n", b"\n" * 300_000])
def test_dbc_refusals(data):
    t0 = time.monotonic()
    assert A("dbc", data)["ok"] is False
    assert time.monotonic() - t0 < 1.0


# ── arxml / sros2 ───────────────────────────────────────────────────────────────────────────────────────────
def test_arxml():
    r = A("arxml", b'<AUTOSAR xmlns="http://autosar.org/schema/r4.0"><ECU-INSTANCE/><I-SIGNAL/><I-SIGNAL/>'
                   b'<I-SIGNAL-I-PDU/></AUTOSAR>')
    assert r["ok"] and r["summary"]["ecu_instances"] == 1 and r["summary"]["signals"] == 2 and r["analysis_level"] == "metadata"
    assert "no-secoc" in codes(r)
    r = A("arxml", b'<AUTOSAR><SECURED-I-PDU><SHORT-NAME>SecOC_Brake</SHORT-NAME></SECURED-I-PDU></AUTOSAR>')
    assert "security-config-present" in codes(r) and r["summary"]["secoc_named_items"] == ["SecOC_Brake"]


@pytest.mark.parametrize("data", [b"<root><unrelated>x</unrelated></root>", b"<html><body/></html>", b"<not-xml", b"",
                                  b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><AUTOSAR>&x;</AUTOSAR>'])
def test_arxml_refusals(data):
    assert A("arxml", data)["ok"] is False


def test_sros2_governance():
    gov = (b'<dds><domain_access_rules><domain_rule><allow_unauthenticated_participants>TRUE'
           b'</allow_unauthenticated_participants><enable_join_access_control>FALSE</enable_join_access_control>'
           b'<topic_access_rules><topic_rule><topic_expression>*</topic_expression>'
           b'<rtps_protection_kind>NONE</rtps_protection_kind></topic_rule></topic_access_rules></domain_rule>'
           b'</domain_access_rules></dds>')
    r = A("sros2", gov)
    assert r["ok"] and r["summary"]["document"] == "governance"
    assert {"protection-none", "unauthenticated-participants", "no-join-access-control", "wildcard-topic"} <= codes(r)


def test_sros2_signed_permissions():
    perm = (b'MIME-Version: 1.0\nContent-Type: multipart/signed; protocol="application/x-pkcs7-signature"\n\n'
            b'<?xml version="1.0"?><dds><permissions><grant name="g"><allow_rule><publish><topics><topic>*</topic>'
            b'</topics></publish></allow_rule><default>ALLOW</default></grant></permissions></dds>\n--sig--')
    r = A("sros2", perm)
    assert r["summary"]["smime_signed"] and r["summary"]["document"] == "permissions"
    assert {"wildcard-topic", "default-allow"} <= codes(r)


def test_sros2_refusals():
    assert A("sros2", b"<config><foo>bar</foo></config>")["ok"] is False
    assert A("sros2", b"MIME-Version: 1.0\nmultipart/signed\nno xml")["ok"] is False


# ── elf ─────────────────────────────────────────────────────────────────────────────────────────────────────
def elf64(e_type=2, phdrs=()):
    ph = b"".join(struct.pack("<IIQQQQQQ", t, f, 0, 0, 0, 0, 0, 0) for t, f in phdrs)
    hdr = b"\x7fELF\x02\x01\x01\x03" + b"\0" * 8 + struct.pack("<HHIQQQIHHHHHH", e_type, 0x3E, 1, 0x401000, 64, 0, 0,
                                                                64, 56, len(phdrs), 64, 0, 0)
    return hdr + ph


def test_elf_hardening_flags():
    r = A("elf", elf64(2, [(3, 4), (1, 7), (0x6474E551, 7)]))
    s = r["summary"]
    assert r["ok"] and s["class"] == "ELF64" and s["machine"] == "x86-64" and s["interpreter"] and s["rwx_load_segments"] == 1
    assert {"rwx-segment", "exec-stack", "no-pie", "no-relro"} <= codes(r)
    r = A("elf", elf64(3, [(3, 4), (1, 5), (0x6474E551, 6), (0x6474E552, 4)]))
    assert r["observations"] == []


def test_elf32_bare_metal_and_truncated_phdrs():
    ok32 = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + struct.pack("<HHI", 2, 0xF3, 1) + b"\x00" * 40
    r = A("elf", ok32)
    assert r["ok"] and r["summary"]["machine"] == "RISC-V" and r["observations"] == []
    trunc = elf64(2, [(1, 5)] * 3)[:-60]
    assert A("elf", trunc)["errors"] == ["program header table truncated"]


@pytest.mark.parametrize("data", [b"MZ\x00\x00", b"\x7fELF", b"\x7fELF" + b"\x00" * 8, b"\x7fELF\x01\x01\x01" + b"\x00" * 33,
                                  b"\x7fELF\x02\x01\x01" + b"\x00" * 43, b"\x7fELF\x03\x01" + b"\0" * 60])
def test_elf_refusals(data):
    assert A("elf", data)["ok"] is False


# ── ccsds (D-08) ────────────────────────────────────────────────────────────────────────────────────────────
def space_packet(apid, seq, data, tc=False):
    return struct.pack(">HHH", (int(tc) << 12) | (1 << 11) | apid, (3 << 14) | seq, len(data) - 1) + data


def test_ccsds_coherent_packets():
    blob = space_packet(100, 1, b"\x01" * 10) + space_packet(100, 2, b"\x02" * 4) + space_packet(5, 9, b"\x03" * 3, tc=True)
    r = A("ccsds", blob)
    s = r["summary"]
    assert r["ok"] and r["analysis_level"] == "heuristic" and s["packets"] == 3 and s["types"] == {"TM": 2, "TC": 1}
    assert s["apids"] == {"0x064": 2, "0x005": 1} and s["sequence_gaps"] == 0 and "telecommands" in codes(r)
    r = A("ccsds", blob + b"\x00\x01\x02")
    assert r["ok"] and r["truncated"] and r["summary"]["trailing_bytes"] == 3


@pytest.mark.parametrize("data", [
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\0" * 64,          # gzip: version bits 000, used to « decode »
    b"PK\x03\x04" + b"\0" * 64, b"\x7fELF" + b"\0" * 64, b"\x89PNG\r\n\x1a\n" + b"\0" * 64, b"%PDF-1.7\n" + b"\0" * 64,
    b"\xd4\xc3\xb2\xa1" + b"\0" * 64, b"\0" * 257 + b"ustar" + b"\0" * 300,
    struct.pack(">HHH", 100, 1, 10) + b"\x00" * 11,                        # a single packet is not enough
    struct.pack(">HHH", 100, 1, 10),                                       # a bare header neither
    struct.pack(">HHH", (7 << 13) | 1, 1, 10) * 4,                        # wrong version
    b"\x00\x01", b"",
    struct.pack(">HHH", 100, 1, 10) + b"\x00\x00",                         # declares 17 bytes, input 8
])
def test_ccsds_refusals(data):
    assert A("ccsds", data)["ok"] is False


# ── esp32 ───────────────────────────────────────────────────────────────────────────────────────────────────
def esp32_image(version=b"5.1.5", extra=b"", project=b"openevse_wifi"):
    hdr = bytes([0xE9, 3, 2, 0x20]) + b"\0" * 4 + b"\0" * 4 + struct.pack("<H", 0) + b"\0" * 9 + b"\x01" + b"\0" * 8
    desc = struct.pack("<II", 0xABCD5432, 0) + b"\0" * 8 + version.ljust(32, b"\0") + project.ljust(32, b"\0") \
        + b"12:00:00".ljust(16, b"\0") + b"Nov 26 2026".ljust(16, b"\0") + b"v4.4.7".ljust(32, b"\0")
    return hdr + b"\0" * 8 + desc + b"\0" * 64 + extra


def valid_esp32(tamper=False, sign=False):
    seg = b"\x11" * 32 + b"\x2a"
    body = bytes([0xE9, 1, 2, 0x20]) + b"\0" * 8 + struct.pack("<H", 0) + b"\0" * 9 + b"\x01" \
        + struct.pack("<II", 0x3F400020, len(seg)) + seg
    csum = 0xEF
    for x in seg:
        csum ^= x
    body += b"\0" * (15 - len(body) % 16) + bytes([csum])
    img = body + hashlib.sha256(body).digest()
    if sign:
        img += b"\xff" * (4096 - len(img)) + b"\xe7\x02\x00\x00" + b"\0" * 1212
    if tamper:
        img = img[:40] + b"\x12" + img[41:]
    return img


def test_esp32_integrity_valid_tampered_signed():
    r = A("esp32", valid_esp32())
    img = r["summary"]["image"]
    assert r["ok"] and r["analysis_level"] == "decoded" and img["checksum_valid"] and img["image_sha256_valid"]
    assert "integrity only" in img["integrity_note"] and "no-secure-boot-signature" in codes(r)
    assert "integrity-mismatch" not in codes(r)
    bad = A("esp32", valid_esp32(tamper=True))
    assert bad["summary"]["image"]["checksum_valid"] is False and "integrity-mismatch" in codes(bad)
    signed = A("esp32", valid_esp32(sign=True))
    assert signed["summary"]["image"]["secure_boot_v2_signature_block"] and "no-secure-boot-signature" not in codes(signed)


def test_esp32_descriptor_components_endpoints_secrets(pki):
    key = pki["leaf_key"].private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption())
    extra = (b"mbed TLS 2.28.3\0ws://csms.example/ocpp/CP01\0mqtt://broker.local:1883\0https://ok.example/api\0"
             b"esp_https_ota\0/api/config\0wifi_password=Hunter2Hunter2\0mqtt_pass: s3cr3t\0" + key + pem(pki["root"]))
    r = A("esp32", esp32_image(extra=extra))
    s = r["summary"]
    assert s["format"] == "esp32-app-image" and s["image"]["chip_id"] == "ESP32" and s["image"]["hash_appended"]
    assert s["image"]["app_descriptor"]["version"] == "5.1.5" and s["image"]["app_descriptor"]["idf_version"] == "v4.4.7"
    assert {"name": "mbedtls", "versions_seen": ["2.28.3"], "evidence": "version string"} in s["components"]
    assert s["ocpp_endpoints"] == ["ws://csms.example/ocpp/CP01"] and s["mqtt_endpoints"] == ["mqtt://broker.local:1883"]
    assert "esp_https_ota" in s["update_mechanism_hints"] and "/api/config" in s["interface_string_hints"]
    assert s["secret_like_fields"] == [{"name": "wifi_password", "value_length": 14, "occurrences": 1},
                                       {"name": "mqtt_pass", "value_length": 6, "occurrences": 1}]
    assert "CN=MORootCA" in s["embedded_certificates"][0]["subject"] and s["private_key_material_present"]
    out = json.dumps(r)
    assert "Hunter2Hunter2" not in out and "s3cr3t" not in out and key.split(b"\n")[1].decode() not in out
    assert {"private-key-present", "secret-like-fields", "cleartext-endpoints"} <= codes(r)
    assert obs(r, "cleartext-endpoints")[0]["evidence"]["urls"] == ["mqtt://broker.local:1883", "ws://csms.example/ocpp/CP01"]


def test_esp32_pem_parser_constants_are_not_keys():
    """Regression (OpenEVSE v5.1.5 / v6.0.0): mbedTLS stores « -----BEGIN RSA PRIVATE KEY----- » etc. as constants."""
    consts = b"\0".join(b"-----BEGIN %s-----\0-----END %s-----" % (k, k) for k in
                        (b"RSA PRIVATE KEY", b"EC PRIVATE KEY", b"PRIVATE KEY", b"ENCRYPTED PRIVATE KEY"))
    r = A("esp32", esp32_image(extra=consts + b"\0lwip/src/api/api_lib.c\0ssh_upload\0ENABLE\0v5.1.5\0"))
    s = r["summary"]
    assert s["private_key_material_present"] is False and s["pem_blocks_complete"] == {}
    assert s["pem_header_strings_without_body"]["RSA PRIVATE KEY"] == 1 and "parser constants" in s["pem_note"]
    assert not {"/api/api_lib", "ssh", "BLE"} & set(s["interface_string_hints"])
    assert "v5.1.5" in s["version_token_candidates"] and "private-key-present" not in codes(r)


def test_esp32_arduino_descriptor_is_not_the_application_version():
    r = A("esp32", esp32_image(project=b"arduino-lib-builder"))
    assert "NOT the application release" in r["summary"]["image"]["app_descriptor_note"]


def test_esp32_flash_dump_with_partition_table():
    def part(typ, sub, o, size, label, flags=0):
        return b"\xaa\x50" + bytes([typ, sub]) + struct.pack("<II", o, size) + label.ljust(16, b"\0") + struct.pack("<I", flags)
    table = part(1, 2, 0x9000, 0x5000, b"nvs") + part(1, 0, 0xE000, 0x2000, b"otadata") \
        + part(0, 0x10, 0x10000, 0x100000, b"app0") + part(0, 0x11, 0x110000, 0x100000, b"app1") + b"\xff" * 32
    flash = bytearray(b"\xff" * 0x10000)
    flash[0x1000:0x1000 + 24] = bytes([0xE9, 0, 2, 0x20]) + b"\0" * 20
    flash[0x8000:0x8000 + len(table)] = table
    r = A("esp32", bytes(flash) + valid_esp32())
    s = r["summary"]
    assert s["format"] == "esp32-flash-dump" and s["partition_table_offset"] == "0x8000"
    assert [p["subtype"] for p in s["partitions"]] == ["nvs", "ota", "ota_0", "ota_1"]
    assert s["image"]["offset"] == 0x10000 and s["image"]["checksum_valid"] and s["bootloader"]["offset"] == 0x1000
    assert {"no-nvs-keys", "no-encrypted-partition"} <= codes(r)


@pytest.mark.parametrize("data", [b"", b"\x7fELF" + b"\0" * 100, b"random data" * 100])
def test_esp32_refusals(data):
    assert A("esp32", data)["ok"] is False


def test_esp32_truncated_image_is_reported():
    r = A("esp32", valid_esp32()[:40] + b"\0" * 30)
    assert r["ok"] and "segments_note" in r["summary"]["image"] and r["errors"]


def test_esp32_secret_scan_is_bounded():
    t0 = time.monotonic()
    r = A("esp32", b"\xe9" + b"pass" * 2_000_000)
    assert time.monotonic() - t0 < 5 and r["truncated"]


# ── fuzz: every kind, never an exception ────────────────────────────────────────────────────────────────────
SEEDS = {"candump": CANDUMP_L, "dbc": DBC.encode(), "ccsds": space_packet(1, 1, b"ab") * 3,
         "elf": elf64(2, [(3, 4), (1, 7)]), "esp32": esp32_image(extra=b"wifi_pass=abc\0"),
         "arxml": b"<AUTOSAR><ECU-INSTANCE/></AUTOSAR>", "sros2": b"<dds><allow_rule><topic>*</topic></allow_rule></dds>",
         "iso15118": b'x :: Decoded message (ns=Namespace.SAP): {"supportedAppProtocolRes": {"SchemaID": 1}}',
         "x509": b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}


@pytest.mark.parametrize("kind", sorted(SEEDS))
def test_fuzz_never_raises(kind):
    rnd = random.Random(kind)
    for i in range(200):
        src = bytearray(SEEDS[kind])
        for _ in range(rnd.randint(1, 12)):
            src[rnd.randrange(len(src))] = rnd.randrange(256)
        if i % 5 == 0:
            src = src[:rnd.randrange(len(src) + 1)]
        if i % 13 == 0:
            src += rnd.randbytes(rnd.randint(0, 2000))
        r = A(kind, bytes(src), now=NOW)
        assert isinstance(r["ok"], bool)
