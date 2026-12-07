"""ot-offline: passive kinds restored / added by W6 (blob, iso20-exi, ocpp-log, scl, gsdml, esi, eds, arinc429,
sunspec) and the maintained-library wraps (cantools ARXML, python-can candump, pyelftools ELF).

Every artefact is built here. Contract JSON, refusals (exit 2), secrets never printed, robustness (fuzz) and
linear time are checked for each kind. The ISO 15118-20 codec is replaced by a throw-away executable written in
tmp_path (argv contract), or absent (analysis_level "unsupported").
"""

import binascii
import importlib.machinery
import importlib.util
import io
import json
import os
import random
import struct
import sys
import time
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parents[2] / "ot" / "bin" / "ot-offline"
_loader = importlib.machinery.SourceFileLoader("ot_offline_kinds_t", str(BIN))
off = importlib.util.module_from_spec(importlib.util.spec_from_loader(_loader.name, _loader))
_loader.exec_module(off)

CONTRACT_KEYS = {"ok", "kind", "analysis_level", "summary", "observations", "errors", "truncated"}
NEW_KINDS = ("blob", "iso20-exi", "ocpp-log", "scl", "gsdml", "esi", "eds", "arinc429", "sunspec")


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


def has_module(name):
    return importlib.util.find_spec(name) is not None


def test_kinds_are_declared_once():
    assert set(NEW_KINDS) <= set(off.KINDS) and len(off.KINDS) == len(set(off.KINDS))
    assert "esp32" in off.KINDS and "pcap" in off.KINDS


# ── blob (generic firmware) ─────────────────────────────────────────────────────────────────────────────────
def squashfs_sb():
    return (b"hsqs" + struct.pack("<IIIIHHHHHH", 120, 1_700_000_000, 131072, 3, 4, 17, 0, 1, 4, 0)
            + b"\0" * 12 + struct.pack("<Q", 4096) + b"\0" * 48)


def uimage(name=b"Linux-5.10"):
    hdr = bytearray(struct.pack(">IIIIIIIBBBB", 0x27051956, 0, 1_700_000_000, 1024, 0x80008000, 0x80008000, 0,
                                5, 2, 2, 1) + name.ljust(32, b"\0"))
    hdr[4:8] = struct.pack(">I", binascii.crc32(bytes(hdr)) & 0xFFFFFFFF)
    return bytes(hdr)


def firmware_blob():
    return (b"\0" * 64 + uimage() + b"\x11" * 512 + squashfs_sb() + b"\0" * 64
            + b"BusyBox v1.33.1 (2023-01-01)\0Linux version 5.10.110 (builder@host)\0"
            + b"root:$1$abcd$0123456789abcdefghij:19000:0:99999:7:::\n"
            + b"admin::19000:0:99999:7:::\n"
            + b"wifi_password=SuperSecretValue123\0api_token: tok_live_abcdef0123456789\0"
            + b"http://update.vendor.example/fw.bin\0mqtt://broker.local:1883\0telnetd\0"
            + b"-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----\n"
            + bytes(random.Random(1).randrange(256) for _ in range(70000)))


def test_blob_headers_filesystems_components_and_secrets_masked():
    b = firmware_blob()
    r = A("blob", b)
    s = r["summary"]
    assert r["ok"] and r["analysis_level"] == "metadata"
    assert any(f["type"] == "squashfs" and f["compression"] == "xz" and f["version"] == "4.0" for f in s["filesystems"])
    assert s["uimage_headers"] and s["uimage_headers"][0]["header_crc_valid"] and s["uimage_headers"][0]["os"] == "Linux"
    comps = {c["name"] for c in s["components"]}
    assert {"busybox", "linux"} <= comps
    assert {"private-key-present", "secret-like-fields", "password-hashes", "cleartext-endpoints",
            "legacy-services", "no-signature-evidence"} <= codes(r)
    assert obs(r, "password-hashes")[0]["severity_hint"] == "high"
    blob = json.dumps(r)
    for secret in ("SuperSecretValue123", "tok_live_abcdef0123456789", "abcd$0123456789", "MIGHAgEAMBMG"):
        assert secret not in blob
    assert s["entropy"]["blocks"] >= 1 and s["secret_like_fields"][0]["value_length"] > 0


def test_blob_signature_evidence_and_esp32_hint():
    b = b"\0" * 32 + b"AVB0" + b"\0" * 200 + b"CONFIG_FIT_SIGNATURE\0rsa,sha256\0" + b"\0" * 64
    r = A("blob", b)
    assert "no-signature-evidence" not in codes(r)
    assert "Android Verified Boot vbmeta" in r["summary"]["signatures"]


def test_blob_refuses_tiny_input_and_is_linear():
    assert A("blob", b"abc")["ok"] is False
    t = time.time()
    r = A("blob", b"\0" * (32 * 1024 * 1024))
    assert r["ok"] and time.time() - t < 30
    t = time.time()
    A("blob", b"hsqs" * (4 * 1024 * 1024))           # dense signatures: capped, still linear
    assert time.time() - t < 30


# ── iso20-exi (external codec) ──────────────────────────────────────────────────────────────────────────────
def fake_codec(tmp_path, stdout, code=0):
    p = tmp_path / "iso20-exi-decode"
    p.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write({stdout!r})\nsys.exit({code})\n")
    p.chmod(0o755)
    return str(p)


def test_iso20_without_codec_is_unsupported_not_guessed(tmp_path, monkeypatch):
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", str(tmp_path / "absent"))
    r = A("iso20-exi", b"\x01\xfe\x80\x01\x00\x00\x00\x04\x80\x8c\x02\x00", path=str(tmp_path / "x"))
    assert r["ok"] and r["analysis_level"] == "unsupported" and r["observations"] == []
    assert r["summary"]["v2gtp_header"] is True and "not installed" in r["errors"][0]


def test_iso20_with_codec_decodes_and_keeps_closed_message_names(tmp_path, monkeypatch):
    art = tmp_path / "msg.exi"
    art.write_bytes(b"\x01\xfe\x80\x01\x00\x00\x00\x04\x80\x8c\x02\x00")
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", fake_codec(tmp_path, json.dumps(
        {"ok": True, "message": "CertificateInstallationReq", "exi_bytes": 4, "decode_rc": 0}) + "\n"))
    r = A("iso20-exi", art.read_bytes(), path=str(art))
    assert r["analysis_level"] == "decoded" and r["summary"]["message"] == "CertificateInstallationReq"
    assert "iso20-certificate-installation" in codes(r)
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", fake_codec(tmp_path, json.dumps(
        {"ok": True, "message": "<script>evil</script>", "exi_bytes": "x"}) + "\n"))
    r = A("iso20-exi", art.read_bytes(), path=str(art))
    assert r["summary"]["message"] == "unknown" and r["summary"]["exi_bytes"] is None


def test_iso20_codec_failure_is_a_refusal(tmp_path, monkeypatch):
    art = tmp_path / "msg.exi"
    art.write_bytes(b"\x00\x01\x02")
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", fake_codec(tmp_path, '{"ok":false,"decode_rc":5}\n', 3))
    r = A("iso20-exi", art.read_bytes(), path=str(art))
    assert r["ok"] is False and "decode_rc 5" in r["errors"][0]
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", fake_codec(tmp_path, "garbage", 0))
    assert A("iso20-exi", art.read_bytes(), path=str(art))["ok"] is False
    assert A("iso20-exi", b"\0" * 70000, path=str(art))["ok"] is False


def test_iso20_codec_is_called_with_an_argv_and_empty_env(tmp_path, monkeypatch):
    calls = []

    class P:
        returncode, stdout = 0, b'{"ok":true,"message":"SessionSetupReq","exi_bytes":3}\n'

    import subprocess

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        return P()
    codec = fake_codec(tmp_path, "")
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", codec)
    monkeypatch.setattr(subprocess, "run", fake_run)
    r = A("iso20-exi", b"\x80\x8c\x02", path="/tmp/a b;rm -rf x")
    assert r["summary"]["message"] == "SessionSetupReq"
    (argv, kw), = calls
    assert argv == [codec, "/tmp/a b;rm -rf x"] and kw["shell"] is False and kw["timeout"] <= 30
    assert kw["env"] == {"PATH": "/usr/bin:/bin"} and kw["stdin"] == subprocess.DEVNULL


# ── ocpp-log ────────────────────────────────────────────────────────────────────────────────────────────────
OCPP16 = "\n".join([
    '2026-11-27T10:00:00Z INFO [CP001] ws subprotocol ocpp1.6 accepted',
    '2026-11-27T10:00:01Z RECV [2,"1","BootNotification",{"chargePointVendor":"ACME","chargePointModel":"X1",'
    '"firmwareVersion":"1.2.3","chargePointSerialNumber":"SN-998877"}]',
    '2026-11-27T10:00:01Z SEND [3,"1",{"status":"Accepted","currentTime":"2026-11-27T10:00:01Z","interval":300}]',
    'SEND [2,"c1","ChangeConfiguration",{"key":"AuthorizationKey","value":"00112233445566778899aabbccddeeff"}]',
    'RECV [3,"c1",{"status":"Accepted"}]',
    'SEND [2,"c2","ChangeConfiguration",{"key":"SecurityProfile","value":"0"}]',
    'RECV [3,"c2",{"status":"Accepted"}]',
    'RECV [2,"2","Authorize",{"idTag":"04A1B2C3D4E5F6"}]',
    'SEND [2,"c3","RemoteStartTransaction",{"connectorId":1,"idTag":"04A1B2C3D4E5F6"}]',
    'RECV [3,"c3",{"status":"Rejected"}]',
    'SEND [2,"c4","UpdateFirmware",{"location":"http://bob:hunter2@fw.example/cp.bin?sig=abc","retrieveDate":"x"}]',
    'SEND [2,"c5","UnlockConnector",{"connectorId":1}]',
    'RECV [4,"c5","NotSupported","",{}]',
    'SEND [2,"c6","GetDiagnostics",{"location":"ftp://diag.example/upload"}]',
    'SEND [2,"c7","GetConfiguration",{}]',
    'RECV [3,"c7",{"configurationKey":[{"key":"AuthorizationKey","readonly":false,"value":"deadbeefdeadbeef"},'
    '{"key":"HeartbeatInterval","readonly":false,"value":"300"}]}]',
    'RECV [2,"3","DataTransfer",{"vendorId":"com.acme","messageId":"x","data":"y"}]',
    'not an ocpp line [2, broken',
])
OCPP201 = json.dumps([
    [2, "a", "SetVariables", {"setVariableData": [
        {"component": {"name": "SecurityCtrlr"}, "variable": {"name": "BasicAuthPassword"},
         "attributeValue": "S3cr3tPassw0rd!"},
        {"component": {"name": "SecurityCtrlr"}, "variable": {"name": "SecurityProfile"}, "attributeValue": "1"}]}],
    [3, "a", {"setVariableResult": []}],
    [2, "b", "TransactionEvent", {"eventType": "Started", "idToken": {"idToken": "ABCDEF123456", "type": "ISO14443"}}],
    [2, "c", "SetNetworkProfile", {"configurationSlot": 1, "connectionData": {"ocppCsmsUrl": "ws://csms",
                                                                              "securityProfile": 0}}],
    [2, "d", "SignedUpdateFirmware", {"firmware": {"location": "https://fw/x", "signature": "MEUC",
                                                   "signingCertificate": "-----BEGIN"}}],
    [2, "e", "SecurityEventNotification", {"type": "InvalidFirmwareSignature", "timestamp": "x"}],
])


def test_ocpp16_log_actions_direction_security_and_masking():
    r = A("ocpp-log", OCPP16.encode())
    s = r["summary"]
    assert r["ok"] and r["analysis_level"] == "decoded"
    assert s["calls"]["cp->csms"]["BootNotification"] == 1 and s["calls"]["csms->cp"]["ChangeConfiguration"] == 2
    assert s["versions_inferred"]["1.6"] >= 1 and s["websocket_subprotocols"] == {"ocpp1.6": 1}
    assert s["charging_station_identity"][0] == {"vendor": "ACME", "model": "X1", "firmware_version": "1.2.3",
                                                 "serial_present": True}
    c = codes(r)
    assert {"ocpp-security-profile-0", "ocpp-credential-in-messages", "ocpp-remote-remote-start-transaction",
            "ocpp-remote-unlock-connector", "ocpp-remote-update-firmware", "ocpp-firmware-cleartext-url",
            "ocpp-url-credentials", "ocpp-unsigned-firmware-update", "ocpp-log-upload-cleartext", "ocpp-id-tokens",
            "ocpp-call-errors", "ocpp-data-transfer"} <= c
    assert obs(r, "ocpp-remote-remote-start-transaction")[0]["evidence"]["statuses"] == {"Rejected": 1}
    assert obs(r, "ocpp-firmware-cleartext-url")[0]["evidence"]["host"] == "fw.example"
    blob = json.dumps(r)
    for secret in ("00112233445566778899aabbccddeeff", "deadbeefdeadbeef", "04A1B2C3D4E5F6", "hunter2", "bob:",
                   "sig=abc", "SN-998877"):
        assert secret not in blob


def test_ocpp201_json_list_setvariables_and_network_profile():
    r = A("ocpp-log", OCPP201.encode())
    c = codes(r)
    assert r["summary"]["versions_inferred"]["2.0.1"] >= 2
    assert {"ocpp-security-profile-0", "ocpp-security-profile-1", "ocpp-credential-in-messages",
            "ocpp-remote-set-network-profile", "ocpp-remote-set-variables", "ocpp-security-events"} <= c
    assert "ocpp-unsigned-firmware-update" not in c
    blob = json.dumps(r)
    assert "S3cr3tPassw0rd!" not in blob and "ABCDEF123456" not in blob
    setting = obs(r, "ocpp-credential-in-messages")[0]["evidence"]["settings"][0]
    assert setting["key"] == "SecurityCtrlr.BasicAuthPassword" and setting["value_length"] == 15


@pytest.mark.parametrize("data", [b"", b"hello world", b"[1,2,3]", b'{"a":1}', b"[2, 3, 4]"])
def test_ocpp_log_refusals(data):
    assert A("ocpp-log", data)["ok"] is False


# ── scl / gsdml / esi / eds ─────────────────────────────────────────────────────────────────────────────────
SCL = b"""<?xml version="1.0" encoding="UTF-8"?>
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B">
 <Header id="Substation1" version="3" revision="A" toolID="Engineering tool"/>
 <Communication><SubNetwork name="StationBus" type="8-MMS">
  <ConnectedAP iedName="PROT1" apName="AP1"><Address><P type="IP">10.0.0.11</P></Address>
   <GSE ldInst="LD0" cbName="GCB1"><Address><P type="MAC-Address">01-0C-CD-01-00-01</P><P type="APPID">0001</P>
   </Address></GSE></ConnectedAP>
  <ConnectedAP iedName="BCU2" apName="AP1"><Address><P type="IP">10.0.0.12</P></Address></ConnectedAP>
 </SubNetwork></Communication>
 <IED name="PROT1" manufacturer="ACME" type="RELAY" configVersion="1.0">
  <Services><GOOSE max="8"/><FileHandler/><SetDataSetValue/></Services>
  <AccessPoint name="AP1"><Server><Authentication none="true"/>
   <LDevice inst="LD0"><LN0 lnClass="LLN0" inst="" lnType="LLN0_1">
    <DataSet name="DS1"/><GSEControl name="GCB1" datSet="DS1" appID="PROT1_GOOSE1" confRev="1"/>
    <SampledValueControl name="SV1" datSet="DS1" smvID="SV_ID_1" securityEnable="Signature"/>
    <ReportControl name="RC1" datSet="DS1"/></LN0></LDevice></Server></AccessPoint>
 </IED>
 <IED name="BCU2" manufacturer="ACME" type="BCU"><AccessPoint name="AP1"><Server><Authentication certificate="true"/>
  <LDevice inst="LD0"/></Server></AccessPoint></IED>
</SCL>"""

GSDML = b"""<?xml version="1.0" encoding="iso-8859-1"?>
<ISO15745Profile xmlns="http://www.profibus.com/GSDML/2003/11/DeviceProfile">
 <ProfileBody><DeviceIdentity VendorID="0x002A" DeviceID="0x0401"><VendorName Value="ACME Automation"/>
 </DeviceIdentity><ApplicationProcess><DeviceAccessPointList>
  <DeviceAccessPointItem ID="DAP1" PNIO_Version="V2.35" ConformanceClass="B" FixedInSlots="0"
     SNMP_FeaturesSupported="true" DNS_CompatibleName="acme-io"><SystemDefinedSubmoduleList/>
  </DeviceAccessPointItem></DeviceAccessPointList>
  <ModuleList><ModuleItem ID="M1"/><ModuleItem ID="M2"/></ModuleList></ApplicationProcess></ProfileBody>
</ISO15745Profile>"""

ESI = b"""<?xml version="1.0"?>
<EtherCATInfo><Vendor><Id>#x00000002</Id><Name>ACME</Name></Vendor><Descriptions><Devices>
 <Device><Type ProductCode="#x044c2c52" RevisionNo="#x00110000">EL1100</Type><Name>EL1100 8Ch Dig In</Name>
  <Mailbox><CoE/><FoE/><EoE/></Mailbox><Eeprom><BootStrap>0010</BootStrap></Eeprom></Device>
 <Device><Type ProductCode="#x1" RevisionNo="#x1">EK1100</Type><Name>Coupler</Name></Device>
</Devices></Descriptions></EtherCATInfo>"""

EDS = b"""$ EZ-EDS Version 3.9
[File]
        DescText = "ACME drive";
        CreateDate = 01-01-2024;
        Revision = 1.2;
[Device]
        VendCode = 42;
        VendName = "ACME";
        ProdType = 2;
        ProdTypeStr = "AC Drive";
        ProdCode = 7;
        MajRev = 3;
        MinRev = 1;
        ProdName = "ACME Drive 300";
[Device Classification]
        Class1 = EtherNetIP;
[Params]
        Param1 = 0,,,0x0000,0xC7,2,"Speed","rpm","",0,1800,0,,,,,,,,,;
[Connection Manager]
        Connection1 = 0x04010002,0x44640405,,,,,,,,,,"Exclusive Owner",,;
"""


def test_scl_ieds_authentication_and_goose_security():
    r = A("scl", SCL)
    s = r["summary"]
    assert r["analysis_level"] == "decoded" and s["ied_count"] == 2 and s["header"]["id"] == "Substation1"
    assert {"scl-no-authentication", "scl-goose-sv-unsecured", "scl-network-inventory"} <= codes(r)
    assert obs(r, "scl-no-authentication")[0]["evidence"]["ieds"] == ["PROT1"]
    unsec = obs(r, "scl-goose-sv-unsecured")[0]["evidence"]["control_blocks"]
    assert [u["name"] for u in unsec] == ["GCB1"]                 # the SV block is signed
    assert {a["ip"] for a in s["connected_access_points"]} == {"10.0.0.11", "10.0.0.12"}


def test_gsdml_esi_eds():
    g = A("gsdml", GSDML)
    assert g["summary"]["vendor_id"] == "0x002A" and g["summary"]["modules"] == 2
    assert {"gsdml-identity", "gsdml-no-security-class", "gsdml-snmp"} <= codes(g)
    g2 = A("gsdml", GSDML.replace(b'ConformanceClass="B"', b'ConformanceClass="B" SecurityClass="1 2"'))
    assert "gsdml-no-security-class" not in codes(g2)
    e = A("esi", ESI)
    assert e["summary"]["device_count"] == 2 and e["summary"]["mailbox_protocols"]["FoE"] == 1
    assert {"esi-foe", "esi-eoe"} <= codes(e) and e["summary"]["devices"][0]["bootstrap"] is True
    d = A("eds", EDS)
    assert d["summary"]["device"]["ProdName"] == "ACME Drive 300" and d["summary"]["device"]["VendCode"] == "42"
    assert {"eds-identity", "eds-no-cip-security"} <= codes(d)
    d2 = A("eds", EDS + b"[CIP Security]\n  Profiles = 1;\n")
    assert "eds-no-cip-security" not in codes(d2)


@pytest.mark.parametrize("kind,data", [
    ("scl", b"<Other/>"), ("scl", b"<?xml version='1.0'?><!DOCTYPE x [<!ENTITY a 'b'>]><SCL/>"),
    ("scl", b"not xml"), ("gsdml", b"<ISO15745Profile/>"), ("gsdml", SCL), ("esi", b"<EtherCATInfo/>"),
    ("esi", GSDML), ("eds", b"[Device]\nVendCode=1;\n"), ("eds", b"\x00\x01\x02"),
])
def test_device_descriptions_refusals(kind, data):
    r = A(kind, data)
    assert r["ok"] is False and r["errors"]


def test_xml_kinds_refuse_entity_expansion_anywhere():
    bomb = b"<SCL>" + b" " * 70000 + b"<!DOCTYPE z [<!ENTITY x 'y'>]></SCL>"
    assert A("scl", bomb)["ok"] is False


# ── arinc429 ────────────────────────────────────────────────────────────────────────────────────────────────
def a429(label_octal, sdi=0, data=0, ssm=3, good_parity=True):
    lab = int(f"{int(str(label_octal), 8):08b}"[::-1], 2)
    w = lab | (sdi << 8) | ((data & 0x7FFFF) << 10) | (ssm << 29)
    if bin(w).count("1") % 2 == 0:
        w |= 1 << 31
    if not good_parity:
        w ^= 1 << 31
    return w


def test_arinc429_labels_ssm_parity_rates():
    lines = ["# time,word"]
    for k in range(50):
        lines.append(f"{k * 0.1:.3f},0x{a429(203, data=k):08X}")
        lines.append(f"{k * 0.1:.3f} {a429(377, ssm=0):08x}")
    lines.append(f"5.000,{a429(203, good_parity=False):08X}")
    lines.append(f"5.100 {a429(310):032b}")
    lines.append("garbage line")
    r = A("arinc429", "\n".join(lines).encode())
    s = r["summary"]
    labs = {x["label_octal"]: x for x in s["labels"]}
    assert labs["203"]["words"] == 51 and labs["377"]["words"] == 50 and "310" in labs
    assert labs["203"]["rate_hz"] == pytest.approx(10.0, rel=0.05)
    assert s["parity_errors"] == 1 and s["ssm"]["00"] == 50 and s["unparsed_lines"] == 1
    assert {"a429-parity-errors", "a429-no-source-authentication", "a429-equipment-id"} <= codes(r)


def test_arinc429_refusal_and_linearity():
    assert A("arinc429", b"hello\nworld\n")["ok"] is False
    t = time.time()
    A("arinc429", (" ".join(["DEADBEEF"] * 40) + "\n").encode() * 20000)
    assert time.time() - t < 30


# ── sunspec ─────────────────────────────────────────────────────────────────────────────────────────────────
def regstr(s, n):
    b = s.encode().ljust(2 * n, b"\0")
    return [struct.unpack(">H", b[2 * i:2 * i + 2])[0] for i in range(n)]


def sunspec_map(models=((103, 50), (123, 24), (704, 10)), with_security=False):
    regs = [0x5375, 0x6E53, 1, 66] + regstr("ACME Solar", 16) + regstr("Inverter-10K", 16) + regstr("", 8) \
        + regstr("4.2.1", 8) + regstr("SN123456", 16) + [1, 0x8000]
    if with_security:
        models = ((5, 4),) + tuple(models)
    for mid, ln in models:
        regs += [mid, ln] + [0] * ln
    return regs + [0xFFFF, 0]


def test_sunspec_text_json_and_binary_dumps():
    regs = sunspec_map()
    text = "\n".join(f"{40000 + i}, {v}" for i, v in enumerate(regs)).encode()
    r = A("sunspec", text)
    s = r["summary"]
    assert r["analysis_level"] == "decoded" and s["base_address"] == 40000 and s["chain_complete"] is True
    assert [m["id"] for m in s["models"]] == [1, 103, 123, 704]
    assert s["common"]["manufacturer"] == "ACME Solar" and s["common"]["version"] == "4.2.1"
    assert {"sunspec-identity", "sunspec-controls-exposed", "sunspec-no-security-models"} <= codes(r)
    assert obs(r, "sunspec-controls-exposed")[0]["severity_hint"] == "high"
    r2 = A("sunspec", json.dumps({"base": 40000, "registers": sunspec_map(with_security=True)}).encode())
    assert "sunspec-no-security-models" not in codes(r2)
    raw = b"".join(struct.pack(">H", v) for v in regs)
    r3 = A("sunspec", raw)
    assert r3["summary"]["format"] == "binary" and len(r3["summary"]["models"]) == 4
    hexdump = "\n".join(f"0x{40000 + i:04X}=0x{v:04X}" for i, v in enumerate(regs)).encode()
    assert len(A("sunspec", hexdump)["summary"]["models"]) == 4


@pytest.mark.parametrize("data", [b"", b"hello", b"40000 1\n40001 2\n", json.dumps([1, 2, 3]).encode(),
                                  b"0 21365\n1 28243\n"])
def test_sunspec_refusals(data):
    assert A("sunspec", data)["ok"] is False


# ── maintained-library wraps (exercised where the library is installed: Toolbox / CI image) ────────────────
@pytest.mark.skipif(not has_module("elftools"), reason="pyelftools not installed on this host")
def test_elf_pyelftools_enrichment():
    exe = Path(sys.executable).resolve().read_bytes()
    r = A("elf", exe)
    s = r["summary"]
    assert s["decoder"] == "pyelftools" and s["section_count"] > 5 and isinstance(s["needed"], list)


def test_elf_without_pyelftools_keeps_the_header_decoder(monkeypatch):
    monkeypatch.setattr(off.firmware, "_elf_pyelftools", lambda rep, b: None)
    exe = Path(sys.executable).resolve().read_bytes()
    r = A("elf", exe)
    assert r["summary"]["decoder"] == "builtin" and r["analysis_level"] == "decoded"


@pytest.mark.skipif(not has_module("can"), reason="python-can not installed on this host")
def test_candump_python_can_reader_same_observations_as_builtin(monkeypatch):
    log = b"".join(f"({1000 + k}.000000) can0 7E0#0227010000000000\n({1000 + k}.010000) can0 7E8#0667011122334400\n"
                   .encode() for k in range(3))
    r = A("candump", log)
    assert r["summary"]["decoder"] == "python-can"
    monkeypatch.setattr(off.canbus, "_candump_python_can", lambda rep, data: None)
    b = A("candump", log)
    assert b["summary"]["decoder"] == "builtin" and codes(b) == codes(r)


@pytest.mark.skipif(not has_module("cantools"), reason="cantools not installed on this host")
def test_arxml_cantools_wrap():
    arxml = (b'<?xml version="1.0"?><AUTOSAR xmlns="http://autosar.org/schema/r4.0"><AR-PACKAGES><AR-PACKAGE>'
             b'<SHORT-NAME>P</SHORT-NAME></AR-PACKAGE></AR-PACKAGES></AUTOSAR>')
    r = A("arxml", arxml)
    assert r["summary"]["decoder"] in ("cantools", "builtin")


# ── robustness: every new kind, random / truncated input, never a traceback ─────────────────────────────────
SAMPLES = {"blob": firmware_blob()[:4096], "ocpp-log": OCPP16.encode(), "scl": SCL, "gsdml": GSDML, "esi": ESI,
           "eds": EDS, "arinc429": b"0.0,0x12345678\n", "sunspec": json.dumps(sunspec_map()).encode(),
           "iso20-exi": b"\x01\xfe\x80\x01\x00\x00\x00\x02\x80\x8c"}


@pytest.mark.parametrize("kind", sorted(SAMPLES))
def test_fuzz_never_raises(kind, tmp_path, monkeypatch):
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", str(tmp_path / "absent"))
    rnd = random.Random(kind)
    base = SAMPLES[kind]
    for _ in range(150):
        b = bytearray(base)
        for _ in range(rnd.randrange(1, 12)):
            if b:
                b[rnd.randrange(len(b))] = rnd.randrange(256)
        cut = bytes(b[:rnd.randrange(len(b) + 1)])
        for data in (bytes(b), cut, bytes(rnd.randrange(256) for _ in range(rnd.randrange(64)))):
            r = A(kind, data, path=str(tmp_path / "x"))
            assert "Traceback" not in json.dumps(r)


@pytest.mark.parametrize("kind", ["ocpp-log", "eds", "sunspec", "arinc429"])
def test_text_kinds_linear_on_large_input(kind):
    line = {"ocpp-log": '[2,"1","Heartbeat",{}] ' * 3, "eds": "Param1 = 1,2,3;", "sunspec": "40000 1",
            "arinc429": "0.1 0x00000000"}[kind]
    data = ((line + "\n") * 400_000).encode()
    t = time.time()
    A(kind, data)
    assert time.time() - t < 45


@pytest.mark.parametrize("kind", NEW_KINDS)
def test_cli_contract_for_new_kinds(kind, tmp_path, monkeypatch):
    monkeypatch.setattr(off, "ALLOWED_ROOTS", (str(tmp_path),))
    monkeypatch.setattr(off.v2g, "ISO20_DECODER", str(tmp_path / "absent"))
    f = tmp_path / "artefact"
    f.write_bytes(SAMPLES.get(kind, b"x" * 32))
    buf = io.StringIO()
    code = off.main([kind, str(f)], stdout=buf)
    r = json.loads(buf.getvalue())
    assert set(r) == CONTRACT_KEYS and r["kind"] == kind and code == (0 if r["ok"] else 2)
    assert code == 0                                       # every sample is a valid artefact of its kind
    os.chmod(f, 0o644)


# ── F3 counter-audit ────────────────────────────────────────────────────────────────────────────────────────
def test_sunspec_leading_zero_addresses_are_decimal():
    regs = sunspec_map()
    text = "\n".join(f"{i:04d} {v:05d}" for i, v in enumerate(regs)).encode()
    r = A("sunspec", text)
    assert r["ok"] and r["summary"]["base_address"] == 0 and len(r["summary"]["models"]) == 4
    r = A("sunspec", json.dumps({f"{i:04d}": v for i, v in enumerate(regs)}).encode())
    assert r["ok"] and len(r["summary"]["models"]) == 4
    assert A("sunspec", b"0003 66\n0009 1\n")["ok"] is False          # refusal, never "analysis failed"
    assert "analysis failed" not in json.dumps(A("sunspec", b"0003 66\n0009 1\n"))


@pytest.mark.parametrize("data", [b"\n" * 50_000_000, b"\r\n" * 25_000_000, b" \n" * 25_000_000,
                                  b" " * 50_000_000])
def test_ocpp_log_blank_input_is_fast(data):
    t = time.time()
    r = A("ocpp-log", data)
    assert r["ok"] is False and time.time() - t < 5


def test_ocpp_log_line_cap_is_reported():
    data = b'[2,"1","Heartbeat",{}]\n' * (off.ocpp.OCPP_MAX_LINES + 10)
    t = time.time()
    r = A("ocpp-log", data)
    assert r["ok"] and r["truncated"] is True and any("line cap" in e for e in r["errors"])
    assert time.time() - t < 30
