"""Lot 1/2 — the protocol wrappers' FINAL FRAME CHECK (the last control before bytes reach a device).

Runs on the shipped Toolbox wrappers (ot/lib/darkmoon_ot_probe); formerly contrib/ot-active/tests."""

import importlib.machinery
import importlib.util
import json
import struct
import sys
from pathlib import Path

import pytest

LIB = Path(__file__).resolve().parents[2] / "ot" / "lib" / "darkmoon_ot_probe"


def load(name):
    """The shipped Toolbox wrapper ``ot/lib/darkmoon_ot_probe/ot_<protocol>.py`` for ``ot-<protocol>``."""
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(LIB / (name.replace("-", "_") + ".py")))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


s7, enip = load("ot-s7"), load("ot-enip")
try:  # ot-modbus builds its frames with pymodbus (3.7.4 in the former OT probe image); optional in isolation
    modbus = load("ot-modbus")
except ModuleNotFoundError as _exc:
    if (_exc.name or "").split(".")[0] != "pymodbus":
        raise
    modbus = None
NEEDS_PYMODBUS = pytest.mark.skipif(modbus is None, reason="pymodbus absent: ot-modbus cannot be loaded (explicit skip)")


def _s7_job(rosctr, param, data=b""):
    # Build a raw S7 PDU (0x32 header + param + data) and wrap it as a single COTP DT TPDU, bypassing the wrapper's
    # own builders so a forbidden frame can be presented to final_check (the device-facing control under test).
    pdu = bytes([0x32]) + struct.pack(">BHHHH", rosctr, 0, 0x0100, len(param), len(data)) + param + data
    return s7._cotp_dt(pdu)


def test_s7_allowed_frames():
    assert [s7.final_check(f) for f in (s7.cotp_cr(0, 2), s7.setup_comm(), s7.szl_read(0x0011),
                                        s7.szl_read(0x001C))] == ["cotp-cr", "setup-communication",
                                                                  "szl-read-0011", "szl-read-001c"]


@pytest.mark.parametrize("frame", [
    _s7_job(7, s7.SZL_PARAM, bytes([0xFF, 0x09, 0, 4]) + struct.pack(">HH", 0x0131, 0)),  # non-allow-listed SZL id
    _s7_job(1, bytes([0x29, 0, 0, 0, 0, 0, 9]) + b"P_PROGRAM"),                   # PLC stop
    _s7_job(1, bytes([0x28, 0, 0, 0, 0, 0, 0, 0xFD, 0, 0]) + b"P_PROGRAM"),       # PLC start
    _s7_job(1, bytes([0x04, 1, 0x12, 0x0A, 0x10, 2, 0, 1, 0, 1, 0x84, 0, 0, 0])),  # read var
    _s7_job(1, bytes([0x05, 1, 0x12, 0x0A, 0x10, 2, 0, 1, 0, 1, 0x84, 0, 0, 0]), b"\x00\x04\x00\x08\x01"),  # write
    _s7_job(7, bytes([0, 1, 0x12, 4, 0x11, 0x45, 1, 0])),                        # security group (password)
    _s7_job(7, s7.SZL_PARAM, bytes([0xFF, 9, 0, 4, 0, 0x11, 0, 1])),             # allowed SZL id, forbidden index
    s7.tpkt(bytes([2, 0xF0, 0x80])),                                             # empty DT
    s7.tpkt(bytes([0x13, 0xE0, 0, 0, 0, 1, 0, 0xC0, 1, 0x0A, 0xC1, 2, 1, 0, 0xC2, 2, 1, 2, 0xC6, 0])),  # CR + param
    s7.tpkt(bytes([0x11, 0xE0, 0, 0, 0, 1, 0, 0xC0, 1, 0x0A, 0xC1, 2, 3, 0, 0xC2, 2, 1, 2])),  # other src TSAP
], ids=["szl-0131", "stop", "start", "read-var", "write-var", "password", "szl-index", "empty", "cr-extra",
        "cr-tsap"])
def test_s7_forbidden_frames_are_refused(frame):
    with pytest.raises(ValueError):
        s7.final_check(frame)


def test_enip_only_bare_list_identity():
    enip.final_check(enip.build())
    for bad in (struct.pack("<HHII8sI", 0x65, 4, 0, 0, b"\0" * 8, 0),     # RegisterSession
                struct.pack("<HHII8sI", 0x6F, 0, 1, 0, b"\0" * 8, 0),     # SendRRData
                struct.pack("<HHII8sI", 0x63, 0, 7, 0, b"\0" * 8, 0),     # with a session
                enip.build() + b"\x00"):
        with pytest.raises(ValueError):
            enip.final_check(bad)


@NEEDS_PYMODBUS
@pytest.mark.parametrize("op,fc", [("read_holding_registers", 3), ("read_coils", 1)])
def test_modbus_frame_check(op, fc):
    args = {"operation": op, "unit_id": 1, "address": 10, "count": 5}
    adu = modbus.build(args, 7)
    modbus.final_check(adu, args)
    for evil in (adu[:7] + bytes([6]) + adu[8:], adu[:7] + bytes([16]) + adu[8:], adu[:7] + bytes([8, 0, 1, 0, 0])):
        with pytest.raises(ValueError):
            modbus.final_check(evil, args)


@pytest.mark.parametrize("wrapper,args", [
    ("ot-tcp", {"target": "10.0.0.1", "port": 2404, "operation": "connect", "deadline_ms": 1000, "payload": "68"}),
    ("ot-tcp", {"target": "10.0.0.1", "port": 2404, "operation": "startdt", "deadline_ms": 1000}),
    ("ot-enip", {"target": "10.0.0.1", "port": 44818, "operation": "send_rr_data", "deadline_ms": 1000}),
    ("ot-s7", {"target": "10.0.0.1", "port": 102, "operation": "stop", "deadline_ms": 1000, "rack": 0, "slot": 2}),
    pytest.param("ot-modbus", {"target": "10.0.0.1", "port": 502, "operation": "write_single_register", "unit_id": 1,
                               "address": 0, "count": 1, "deadline_ms": 1000}, marks=NEEDS_PYMODBUS),
    ("ot-s7", {"target": "localhost", "port": 102, "operation": "connect", "deadline_ms": 1000, "rack": 0, "slot": 2}),
])
def test_wrappers_reject_bad_arguments_before_any_socket(wrapper, args, tmp_path, monkeypatch):
    mod = load(wrapper)
    stop_dir = tmp_path / "stop"
    stop_dir.mkdir()
    monkeypatch.setattr(mod, "STOP_FLAG", str(stop_dir / "STOP"))
    monkeypatch.setattr(sys, "argv", [wrapper, json.dumps(args)])
    import socket
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("socket")))
    with pytest.raises(SystemExit) as exc:
        mod.main()
    assert exc.value.code in (2, 3)


@pytest.mark.parametrize("wrapper", ["ot-tcp", "ot-enip", "ot-s7", pytest.param("ot-modbus", marks=NEEDS_PYMODBUS), "ot-bacnet",
                                     "ot-knx", "ot-opcua", "ot-http", "ot-ocpp"])
def test_wrappers_refuse_while_stopped(wrapper, tmp_path, monkeypatch):
    mod = load(wrapper)
    (tmp_path / "STOP").write_text("")
    monkeypatch.setattr(mod, "STOP_FLAG", str(tmp_path / "STOP"))
    monkeypatch.setattr(sys, "argv", [wrapper, "{}"])
    with pytest.raises(SystemExit) as exc:
        mod.main()
    assert exc.value.code == 6


def test_L2_07_s7_stops_when_setup_is_refused(monkeypatch, tmp_path):
    (tmp_path / "stop").mkdir()
    monkeypatch.setattr(s7, "STOP_FLAG", str(tmp_path / "stop" / "STOP"))
    monkeypatch.setattr(s7, "PACING_S", 0)
    sent = []
    cc = bytes([3, 0, 0, 22, 17, 0xD0]) + bytes(16)
    refused = bytes([3, 0, 0, 27, 2, 0xF0, 0x80, 0x32, 3, 0, 0, 0, 1, 0, 8, 0, 0, 0x81, 4]) + bytes(8)
    replies = [cc, refused]

    class Sock:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def settimeout(self, t): pass
        def sendall(self, b): sent.append(b)
        def recv(self, n):
            buf = replies[0]
            chunk, replies[0] = buf[:n], buf[n:]
            if not replies[0]:
                replies.pop(0)
            return chunk

    import socket
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: Sock())
    monkeypatch.setattr(sys, "argv", ["ot-s7", json.dumps({"target": "10.0.0.1", "port": 102, "operation":
                                                           "read_identity", "deadline_ms": 2000, "rack": 0, "slot": 2})])
    with pytest.raises(SystemExit) as exc:
        s7.main()
    assert exc.value.code == 4 and len(sent) == 2  # CR + setup only: no SZL read after the refusal


bac, knx = load("ot-bacnet"), load("ot-knx")


def test_bacnet_allowed_frames():
    assert bac.final_check(bac.who_is()) == "who-is"
    assert bac.final_check(bac.read_property(1, 8, 1234, 77)) == "read-property"
    assert bac.final_check(bac.read_property(1, 8, 1234, 76, 0)) == "read-property"


@pytest.mark.parametrize("frame", [
    struct.pack(">BBH", 0x81, 0x0B, 8) + bytes([1, 0, 0x10, 8]),                        # broadcast Who-Is
    struct.pack(">BBH", 0x81, 0x05, 6) + b"\x00\x3c",                                    # register foreign device
    bac.bvlc(bytes([1, 4, 0, 5, 1, 0x0F, 0x0C, 0, 0, 0, 1, 0x19, 85, 0x3E, 0x44, 0, 0, 0, 0, 0x3F])),  # WriteProperty
    bac.bvlc(bytes([1, 4, 0, 5, 1, 0x05, 0x09, 1, 0x1C, 0, 0, 0, 1])),                   # SubscribeCOV
    bac.bvlc(bytes([1, 4, 0, 5, 1, 0x14, 0x09, 0])),                                     # ReinitializeDevice
    bac.bvlc(bytes([1, 4, 0, 5, 1, 0x11, 0x19, 1])),                                     # DeviceCommunicationControl
    bac.bvlc(bytes([1, 4, 0, 5, 1, 0x0E, 0x0C, 2, 0, 0, 1, 0x1E, 0x09, 8, 0x1F])),       # ReadPropertyMultiple
    bac.read_property(1, 8, 1, 8),                                                       # property ALL
    bac.read_property(1, 15, 1, 77),                                                     # notification-class object
    bac.read_property(1, 8, 1, 85, 3),                                                   # array index on a scalar
    bac.bvlc(bytes([1, 0x80, 0, 0])),                                                    # network-layer message
    bac.bvlc(bytes([1, 0x24, 0, 1, 2, 0, 1, 0xFF, 0x10, 0x08])),                         # routed (DNET) Who-Is
], ids=["bcast", "fdr", "write", "cov", "reinit", "dcc", "rpm", "all", "nc", "idx", "netmsg", "routed"])
def test_bacnet_forbidden_frames(frame):
    with pytest.raises(ValueError):
        bac.final_check(frame)


def test_knx_only_search_and_description():
    assert knx.final_check(knx.build("search")) == "search"
    assert knx.final_check(knx.build("description")) == "description"
    for bad in (struct.pack(">BBHH", 6, 0x10, 0x0205, 26) + bytes(20),                  # CONNECT_REQUEST (tunnel)
                struct.pack(">BBHH", 6, 0x10, 0x0530, 14) + bytes(8),                   # ROUTING_INDICATION
                struct.pack(">BBHH", 6, 0x10, 0x0201, 14) + bytes([8, 1, 10, 0, 0, 5, 0x0E, 0x57])):  # non-NAT HPAI
        with pytest.raises(ValueError):
            knx.final_check(bad)


@pytest.mark.parametrize("wrapper,args", [
    ("ot-bacnet", {"target": "10.0.0.255", "port": 47808, "operation": "who_is", "deadline_ms": 1000}),
    ("ot-bacnet", {"target": "10.0.0.5", "port": 47808, "operation": "write_property", "deadline_ms": 1000}),
    ("ot-knx", {"target": "224.0.23.12", "port": 3671, "operation": "search", "deadline_ms": 1000}),
    ("ot-knx", {"target": "10.0.0.5", "port": 3671, "operation": "connect", "deadline_ms": 1000}),
])
def test_udp_wrappers_reject_bad_arguments_before_any_socket(wrapper, args, tmp_path, monkeypatch):
    mod = load(wrapper)
    (tmp_path / "stop").mkdir()
    monkeypatch.setattr(mod, "STOP_FLAG", str(tmp_path / "stop" / "STOP"))
    monkeypatch.setattr(sys, "argv", [wrapper, json.dumps(args)])
    import socket
    monkeypatch.setattr(socket, "socket", lambda *a, **k: (_ for _ in ()).throw(AssertionError("socket")))
    with pytest.raises(SystemExit) as exc:
        mod.main()
    assert exc.value.code == 2


def _ack(invoke, oid_bytes, value):
    return bytes([0x81, 0x0A, 0, 0, 0x01, 0x00, 0x30, invoke, 0x0C, 0x0C]) + oid_bytes + bytes([0x19, 77, 0x3E]) \
        + value + bytes([0x3F])


def test_L3_02_ack_decoded_structurally_even_with_0x3e_in_header():
    oid = bytes([0x02, 0x00, 0x00, 0x3E])  # object id containing 0x3E
    v = bytes([0x75, 4, 0, ord("A"), ord("B"), ord("C")])
    d = bac.decode(_ack(0x3E, oid, v), "read-property", 0x3E)
    assert d["value"] == ["ABC"]


def test_L3_03_routed_reply_offset():
    # NPDU control 0x08: SNET(2) SLEN(1)=1 SADR(1)
    dg = bytes([0x81, 0x0A, 0, 0, 0x01, 0x08, 0x00, 0x05, 0x01, 0x07, 0x30, 9, 0x0C, 0x0C, 2, 0, 0, 1, 0x19, 77, 0x3E,
                0x75, 2, 0, ord("X"), 0x3F])
    assert bac.decode(dg, "read-property", 9)["value"] == ["X"]


def test_L3_04_replies_must_match_the_request():
    i_am = bytes([0x81, 0x0A, 0, 0, 0x01, 0x00, 0x10, 0x00, 0xC4, 2, 0, 0, 1])
    assert bac.decode(i_am, "read-property", 5) == {"unrelated": True}
    assert bac.decode(_ack(6, bytes(4), b""), "read-property", 5) == {"unrelated": True}
    assert "error" in knx.decode(bytes([6, 0x10, 0x02, 0x02, 0, 6]), "description")


def test_L3_05_exact_templates():
    who_is_expecting_reply = bytes([0x81, 0x0A, 0, 8, 0x01, 0x04, 0x10, 0x08])
    other_max_apdu = bac.read_property(1, 8, 1, 77)[:7] + bytes([0x00]) + bac.read_property(1, 8, 1, 77)[8:]
    two_byte_prop = bytes([0x81, 0x0A, 0, 18, 0x01, 0x04, 0x00, 0x05, 1, 0x0C, 0x0C, 2, 0, 0, 1, 0x1A, 0, 77])
    wildcard_ai = bac.read_property(1, 0, 4194303, 77)
    for bad in (who_is_expecting_reply, other_max_apdu, two_byte_prop, wildcard_ai):
        with pytest.raises(ValueError):
            bac.final_check(bad)
    for args in ({"array_index": True}, {"property": 70000}, {"property": 8}):
        a = {"target": "10.0.0.5", "port": 47808, "operation": "read_property", "deadline_ms": 1000,
             "object_type": 8, "object_instance": 1, "property": 76, **args}
        with pytest.raises(ValueError):
            bac.validate(json.dumps(a))


def test_L3_07_knx_secured_families_are_reported():
    dib_dev = bytes([54, 1]) + bytes(52)
    fam = bytes([6, 2, 2, 1, 4, 1])
    sec = bytes([4, 6, 4, 1])
    body = dib_dev + fam + sec
    r = struct.pack(">BBHH", 6, 0x10, 0x0204, len(body) + 6) + body
    d = knx.decode(r, "description")
    assert d["secured_service_families"] == [{"family": "tunnelling", "version": 1}]


ua, web = load("ot-opcua"), load("ot-http")


def test_opcua_allowed_messages():
    u = "opc.tcp://10.0.0.1:4840"
    assert [ua.final_check(m, u) for m in (ua.hel(u), ua.opn(1), ua.get_endpoints(5, 6, 2, u), ua.clo(5, 6, 3))] == \
        ["hello", "open-secure-channel", "get-endpoints", "close-secure-channel"]


@pytest.mark.parametrize("type_id", [461, 467, 631, 673, 527, 712, 488, 422, 428 + 1000],
                         ids=["CreateSession", "ActivateSession", "Read", "Write", "Browse", "Call", "AddNodes",
                              "FindServers", "other"])
def test_opcua_services_refused(type_id):
    with pytest.raises(ValueError):
        ua.final_check(ua.sym(b"MSG", 5, 6, 2, type_id, ua.req_header(2)), "opc.tcp://10.0.0.1:4840")


def test_opcua_secure_policies_refused():
    m = ua.opn(1)
    with pytest.raises(ValueError):
        ua.final_check(ua.msg(b"OPN", m[8:].replace(b"#None", b"#Ba25")), "opc.tcp://10.0.0.1:4840")
    with pytest.raises(ValueError):
        ua.final_check(b"ERRF" + struct.pack("<I", 16) + bytes(8), "opc.tcp://10.0.0.1:4840")


def test_http_single_get_template():
    a = {"target": "10.0.0.5", "port": 80, "operation": "get", "deadline_ms": 1000, "path": "/hmi", "tls": False}
    web.final_check(web.build(a), a)
    for evil in (b"POST /hmi HTTP/1.1\r\n\r\n", web.build(a).replace(b"/hmi", b"/hmi?x"), web.build(a) + b"x"):
        with pytest.raises(ValueError):
            web.final_check(evil, a)
    for bad in ("/a?b", "/../x", "//x", "/x y", "x", "/a\r\nH: v"):
        with pytest.raises(ValueError):
            web.validate(json.dumps({**a, "path": bad}))


def test_L4_05_opcua_exact_templates():
    u = "opc.tcp://10.0.0.1:4840"
    m = ua.opn(1)
    renew = m[:-12] + struct.pack("<III", 1, 3, 1) + m[-8:] if False else m.replace(struct.pack("<III", 0, 0, 1), struct.pack("<III", 0, 1, 3))
    for bad in (renew, ua.hel("opc.tcp://10.9.9.9:4840"), ua.get_endpoints(5, 6, 2, u) + b"x",
                ua.get_endpoints(5, 6, 2, u)[:3] + b"C" + ua.get_endpoints(5, 6, 2, u)[4:]):
        with pytest.raises(ValueError):
            ua.final_check(bad, u)


def test_L4_10_http_structural_check():
    a = {"target": "10.0.0.5", "port": 80, "operation": "get", "deadline_ms": 1000, "path": "/hmi", "tls": False}
    ok = web.build(a)
    web.final_check(ok, a)
    for evil in (ok.replace(b"Connection: close", b"Connection: keep-alive\r\nX-A: b"),
                 ok.replace(b"Accept: */*\r\n", b""), ok + b"GET /stop HTTP/1.1\r\n\r\n"):
        with pytest.raises(ValueError):
            web.final_check(evil, a)


oc = load("ot-ocpp")


def test_ocpp_allowed_frames():
    u = {"a1", "b2"}
    assert oc.final_check(oc.ws_frame(oc.call("a1", "BootNotification", "1.6")), "1.6", u) == "BootNotification"
    assert oc.final_check(oc.ws_frame(oc.call("b2", "Heartbeat", "2.0.1")), "2.0.1", u) == "Heartbeat"
    assert oc.final_check(oc.close_frame(), "1.6", u) == "close"


@pytest.mark.parametrize("frame", [
    oc.ws_frame(json.dumps([2, "a1", "StartTransaction", {"connectorId": 1, "idTag": "x", "meterStart": 0, "timestamp": "t"}])),
    oc.ws_frame(json.dumps([2, "a1", "Authorize", {"idTag": "x"}])),
    oc.ws_frame(json.dumps([2, "a1", "StatusNotification", {}])),
    oc.ws_frame(json.dumps([3, "a1", {"status": "Accepted"}])),           # answering a CSMS command
    oc.ws_frame(json.dumps([4, "a1", "NotImplemented", "", {}])),
    oc.ws_frame(json.dumps([2, "zz", "Heartbeat", {}])),                    # unknown message id
    oc.ws_frame(json.dumps([2, "a1", "BootNotification", {"chargePointVendor": "ABB", "chargePointModel": "Terra"}])),
    oc.ws_frame(b"\x00", 0x2), oc.ws_frame(b"", 0x9), oc.ws_frame(b"", 0xA),
    bytes([0x81, 0x05]) + b"hello",                                         # unmasked
    oc.ws_frame(struct.pack(">H", 1011), 0x8),
], ids=["start", "authorize", "status", "callresult", "callerror", "uid", "spoofed-vendor", "binary", "ping", "pong",
        "unmasked", "close-other"])
def test_ocpp_forbidden_frames(frame):
    with pytest.raises(ValueError):
        oc.final_check(frame, "1.6", {"a1"})


def test_ocpp_arguments():
    base = {"target": "10.0.0.5", "port": 9000, "operation": "handshake", "deadline_ms": 1000, "ws_path": "/ocpp",
            "ocpp_version": "1.6", "tls": False, "identity": "DM-TEST-0001", "tls_trust": "", "tls_server_name": "",
            "client_cert": "", "basic_auth": ""}
    oc.validate(json.dumps(base))
    for bad in ({"identity": "x"}, {"ws_path": "/a/../b"}, {"ws_path": "/ocpp/"}, {"ws_path": "/a//b"},
                {"ocpp_version": "2.1"}, {"operation": "remote_start"}, {"tls_trust": "/etc/passwd"},
                {"client_cert": "/etc/darkmoon-ot/certs/../x"}, {"tls_trust": "/etc/darkmoon-ot/certs/t.pem"},
                {"operation": "tls_compare"}, {"tls_server_name": "a b"}):
        with pytest.raises((ValueError, KeyError)):
            oc.validate(json.dumps({**base, **bad}))
    with pytest.raises(ValueError):
        oc.validate(json.dumps({**base, "operation": "boot", "identity": "bad id"}))


def test_basic_auth_header_only_for_the_test_identity():
    a = {"ws_path": "/ocpp", "identity": "DM-TEST-SP1", "port": 8082, "ocpp_version": "2.0.1", "basic_auth": "/x"}
    import base64 as b64
    good = oc.upgrade_request(a, "10.0.0.5", "k", b64.b64encode(b"DM-TEST-SP1:pw").decode())
    oc.check_upgrade(good, a)
    other = oc.upgrade_request(a, "10.0.0.5", "k", b64.b64encode(b"CP-REAL-0001:pw").decode())
    with pytest.raises(ValueError):
        oc.check_upgrade(other, a)
    with pytest.raises(ValueError):
        oc.check_upgrade(good, {**a, "basic_auth": ""})


# ── EV lot D: local EVSE web API — secret-looking JSON fields reported by status, never by value ─────────────────
http_w = load("ot-http")


def test_http_secret_fields_status_only():
    doc = {"ocpp_authkey": "LabOcppKey-5519", "mqtt_pass": "_DUMMY_PASSWORD", "www_password": "", "ocpp_auth_auto": True,
           "mqtt": {"token": "abc123xyz"}, "ssid": "lab"}
    f = {x["field"]: x["status"] for x in http_w.secret_fields(doc)}
    assert f == {"ocpp_authkey": "returned_in_clear (value withheld)", "mqtt_pass": "placeholder",
                 "www_password": "empty", "mqtt.token": "returned_in_clear (value withheld)"}
    w = json.dumps(http_w.withhold(doc))
    assert "LabOcppKey-5519" not in w and "abc123xyz" not in w and '"ssid": "lab"' in w and "_DUMMY_PASSWORD" in w
