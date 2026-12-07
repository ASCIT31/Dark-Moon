"""ot-offline pcap: passive dissection of industrial captures (Python stdlib only).

Every capture is built here with struct (no scapy, no fixture file): one read and one write / command per
industrial protocol, pcap / pcapng / VLAN / SLL / SocketCAN / 802.15.4 link layers, and the negative cases
(empty, wrong magic, incoherent lengths, truncation, fuzz, 50 MB of zeros). Credentials must never reach the output.
"""

import importlib.machinery
import importlib.util
import io
import json
import random
import struct
import time
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parents[2] / "ot" / "bin" / "ot-offline"
_loader = importlib.machinery.SourceFileLoader("ot_offline_pcap_t", str(BIN))
off = importlib.util.module_from_spec(importlib.util.spec_from_loader(_loader.name, _loader))
_loader.exec_module(off)

CLIENT, PLC = "10.0.0.5", "10.0.0.10"


# ── capture builders ─────────────────────────────────────────────────────────────────────────────────────────
def ip4(a):
    return bytes(int(x) for x in a.split("."))


def ipv4(src, dst, proto, l4, frag=0):
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, frag, 64, proto, 0, ip4(src), ip4(dst)) + l4


def ipv6(src_last, dst_last, nh, l4):
    s = b"\xfd" + b"\0" * 14 + bytes([src_last])
    d = b"\xfd" + b"\0" * 14 + bytes([dst_last])
    return struct.pack(">IHBB", 0x60000000, len(l4), nh, 64) + s + d + l4


def tcp(sport, dport, payload=b""):
    return struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, 0x18, 65535, 0, 0) + payload


def udp(sport, dport, payload=b""):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def eth(ip, vlans=(), ethertype=0x0800):
    tags = b"".join(struct.pack(">HH", 0x8100, v) for v in vlans)
    f = b"\x02" * 6 + b"\x04" * 6 + tags + struct.pack(">H", ethertype) + ip
    return f + b"\0" * max(0, 60 - len(f))          # Ethernet padding must be ignored


def t(src, sport, dst, dport, payload):
    return eth(ipv4(src, dst, 6, tcp(sport, dport, payload)))


def u(src, sport, dst, dport, payload):
    return eth(ipv4(src, dst, 17, udp(sport, dport, payload)))


def pcap(frames, linktype=1, ns=False, be=False):
    e = ">" if be else "<"
    out = struct.pack(e + "IHHiIII", 0xA1B23C4D if ns else 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)
    for i, f in enumerate(frames):
        out += struct.pack(e + "IIII", 1_800_000_000 + i, (i * 1000) if not ns else i * 1_000_000, len(f), len(f)) + f
    return out


def pcapng(frames, linktype=1, simple_last=True):
    def blk(btype, body):
        body += b"\0" * ((4 - len(body) % 4) % 4)
        n = len(body) + 12
        return struct.pack("<II", btype, n) + body + struct.pack("<I", n)
    out = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    opt = struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0)            # if_tsresol = 10^-9
    out += blk(1, struct.pack("<HHI", linktype, 0, 65535) + opt)
    for i, f in enumerate(frames):
        if simple_last and i == len(frames) - 1:
            out += blk(3, struct.pack("<I", len(f)) + f)
        else:
            ts = (1_800_000_000 + i) * 1_000_000_000
            out += blk(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(f), len(f)) + f)
    return out


def run(data):
    r = off.analyse("pcap", data)
    json.dumps(r)                                   # always serialisable
    return r


def codes(r):
    return {o["id"].split(".")[1] for o in r["observations"]}


def obs(r, code):
    return [o for o in r["observations"] if o["id"].split(".")[1] == code]


# ── protocol payloads ────────────────────────────────────────────────────────────────────────────────────────
def mbap(tid, unit, pdu):
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def tpkt(cotp_s7):
    return struct.pack(">BBH", 3, 0, 4 + len(cotp_s7)) + cotp_s7


def s7job(fn, extra=b""):
    param = bytes([fn]) + extra
    return tpkt(b"\x02\xf0\x80" + struct.pack(">BBHHHH", 0x32, 1, 0, 1, len(param), 0) + param)


def enip(cmd, body=b"", session=0):
    return struct.pack("<HHII8sI", cmd, len(body), session, 0, b"\0" * 8, 0) + body


def cpf(*items):
    return struct.pack("<IHH", 0, 0, len(items)) + b"".join(struct.pack("<HH", ty, len(d)) + d for ty, d in items)


def cip(svc, cls, inst=1, data=b""):
    path = bytes([0x20, cls, 0x24, inst])
    return bytes([svc, len(path) // 2]) + path + data


def bacnet(apdu, broadcast=False):
    npdu = b"\x01\x04" + apdu
    return struct.pack(">BBH", 0x81, 0x0B if broadcast else 0x0A, 4 + len(npdu)) + npdu


def dnp3(fc, master=True):
    user = bytes([0xC0, 0xC0, fc]) + b"\x0c\x01\x28\x01\x00\x00\x00"       # transport FIR|FIN, app ctrl, fc, objects
    hdr = b"\x05\x64" + bytes([5 + len(user), 0xC4 if master else 0x44]) + struct.pack("<HH", 10, 1) + b"\0\0"
    return hdr + user + b"\0\0"


def iec_i(typ, cot, ca=7, value=b"\x01"):
    asdu = bytes([typ, 1, cot, 0]) + struct.pack("<H", ca) + b"\x01\x00\x00" + value
    return bytes([0x68, 4 + len(asdu)]) + b"\0\0\0\0" + asdu


def iec_u(code):
    return bytes([0x68, 4, code, 0, 0, 0])


def ua_str(s):
    return struct.pack("<i", len(s)) + s


def opcua_opn(policy):
    body = struct.pack("<I", 0) + ua_str(policy) + struct.pack("<i", -1) + struct.pack("<i", -1) + b"\0" * 16
    return b"OPNF" + struct.pack("<I", 8 + len(body)) + body


def mqtt_str(s):
    return struct.pack(">H", len(s)) + s


def mqtt(ptype, var, flags=0):
    rl, enc = len(var), b""
    while True:
        b, rl = rl % 128, rl // 128
        enc += bytes([b | (0x80 if rl else 0)])
        if not rl:
            break
    return bytes([(ptype << 4) | flags]) + enc + var


def mqtt_connect(client_id, user=None, password=None):
    flags = 0x02 | (0x80 if user else 0) | (0x40 if password else 0)
    var = mqtt_str(b"MQTT") + bytes([4, flags]) + struct.pack(">H", 60) + mqtt_str(client_id)
    if user:
        var += mqtt_str(user)
    if password:
        var += mqtt_str(password)
    return mqtt(1, var)


# ── industrial protocols ─────────────────────────────────────────────────────────────────────────────────────
def test_modbus_read_write_and_multiple_pdus_per_segment():
    seg = mbap(1, 1, b"\x03\x00\x00\x00\x0a") + mbap(2, 1, b"\x06\x00\x10\x00\x2a")     # two PDUs, one segment
    r = run(pcap([t(CLIENT, 40000, PLC, 502, seg),
                  t(CLIENT, 40000, PLC, 502, mbap(3, 9, b"\x10\x00\x00\x00\x02\x04\x00\x01\x00\x02")),
                  t(PLC, 502, CLIENT, 40000, mbap(1, 1, b"\x03\x14" + b"\0" * 20)),
                  t(PLC, 502, CLIENT, 40000, mbap(4, 1, b"\x83\x02"))]))
    assert r["ok"] and r["analysis_level"] == "decoded"
    ops = r["summary"]["protocols"]["modbus"]["operations"]
    assert ops["read_holding_registers"] == 1 and ops["write_single_register"] == 1
    assert ops["write_multiple_registers"] == 1 and ops["exception:read_holding_registers"] == 1
    [w] = obs(r, "modbus-unauthenticated-write")
    assert w["severity_hint"] == "high"
    ev = w["evidence"]
    assert ev["client"] == CLIENT and ev["server"] == PLC and ev["unit_ids"] == [1, 9]
    assert ev["function_codes"] == {"write_single_register": 1, "write_multiple_registers": 1} and ev["count"] == 2
    assert r["summary"]["conversations"][0]["packets"] == 4
    # observations sorted by severity
    order = [off.core.SEVERITIES.index(o["severity_hint"]) for o in r["observations"]]
    assert order == sorted(order)


def test_modbus_read_only_raises_no_write_observation():
    r = run(pcap([t(CLIENT, 40000, PLC, 502, mbap(1, 1, b"\x04\x00\x00\x00\x01"))]))
    assert "modbus-unauthenticated-write" not in codes(r)
    assert r["summary"]["protocols"]["modbus"]["operations"] == {"read_input_registers": 1}


def test_s7comm_read_write_stop_download_plus():
    plus = tpkt(b"\x02\xf0\x80" + b"\x72\x01\x00\x10" + b"\0" * 12)
    r = run(pcap([t(CLIENT, 40001, PLC, 102, s7job(0x04, b"\x01")), t(CLIENT, 40001, PLC, 102, s7job(0x05, b"\x01")),
                  t(CLIENT, 40001, PLC, 102, s7job(0x29, b"\0" * 5 + b"\x09P_PROGRAM")),
                  t(CLIENT, 40001, PLC, 102, s7job(0x28, b"\0" * 7 + b"\x09P_PROGRAM")),
                  t(CLIENT, 40001, PLC, 102, s7job(0x1A)), t(CLIENT, 40002, PLC, 102, plus)]))
    ops = r["summary"]["protocols"]["s7comm"]["operations"]
    assert ops["read_var"] == 1 and ops["write_var"] == 1 and ops["plc_stop"] == 1 and ops["s7comm_plus"] == 1
    c = codes(r)
    assert {"s7-plc-stop", "s7-write", "s7-plc-control", "s7-download", "s7comm-plus"} <= c
    assert obs(r, "s7-plc-stop")[0]["severity_hint"] == "critical"
    assert obs(r, "s7-plc-control")[0]["evidence"]["pi_services"] == {"P_PROGRAM": 1}


def test_enip_cip_identity_and_writes():
    ident = struct.pack("<H", 1) + b"\0" * 16 + struct.pack("<HHHBBHI", 1, 14, 55, 20, 11, 0, 0xDEADBEEF) + b"\x0b1756-L71/B"
    list_resp = enip(0x63, struct.pack("<H", 1) + struct.pack("<HH", 0x0C, len(ident)) + ident)
    write_tag = bytes([0x4D, 4, 0x91, 5]) + b"Motor\0" + b"\xc1\x00\x01\x00\x01"
    ucs = cip(0x52, 0x06, 1, b"\x0a\xf0" + struct.pack("<H", len(write_tag)) + write_tag)
    r = run(pcap([u(CLIENT, 50000, "10.0.0.255", 44818, enip(0x63)), u(PLC, 44818, CLIENT, 50000, list_resp),
                  t(CLIENT, 40003, PLC, 44818, enip(0x65, b"\x01\x00\x00\x00")),
                  t(CLIENT, 40003, PLC, 44818, enip(0x6F, cpf((0, b""), (0xB2, cip(0x0E, 0x01))), 7)),
                  t(CLIENT, 40003, PLC, 44818, enip(0x6F, cpf((0, b""), (0xB2, cip(0x10, 0xF5))), 7)),
                  t(CLIENT, 40003, PLC, 44818, enip(0x6F, cpf((0, b""), (0xB2, ucs)), 7)),
                  t(CLIENT, 40003, PLC, 44818, enip(0x6F, cpf((0, b""), (0xB2, cip(0x05, 0x01))), 7)),
                  u(CLIENT, 2222, PLC, 2222, b"\x02\x00" + b"\0" * 20)]))
    ops = r["summary"]["protocols"]["enip"]["operations"]
    assert ops["RegisterSession"] == 1 and ops["cip:Get_Attribute_Single"] == 1
    assert ops["cip:Set_Attribute_Single"] == 1 and ops["cip:Unconnected_Send"] == 1 and ops["cip:Write_Tag"] == 1
    [w] = obs(r, "cip-write")
    assert w["evidence"]["services"] == {"Set_Attribute_Single": 1, "Write_Tag": 1} and w["evidence"]["tags"] == ["Motor"]
    assert obs(r, "cip-reset-stop")[0]["evidence"]["services"] == {"Reset": 1}
    [ident] = r["summary"]["enip_identities"]
    assert ident["product_name"] == "1756-L71/B" and ident["vendor_id"] == 1 and ident["revision"] == "20.11"
    assert r["summary"]["protocols"]["enip-io"]["operations"] == {"implicit_io": 1}


def test_bacnet_discovery_read_write_reinitialize():
    iam = b"\x10\x00\xc4" + struct.pack(">I", (8 << 22) | 1234) + b"\x22\x05\xc4\x91\x00\x21\x0f"
    rp = b"\x00\x05\x01\x0c\x0c\x00\x00\x00\x01\x19\x55"
    wp = b"\x00\x05\x02\x0f\x0c\x00\x00\x00\x01\x19\x55\x3e\x44\x42\x28\x00\x00\x3f"
    reinit = b"\x00\x05\x03\x14\x09\x00"
    ack = b"\x20\x02\x0f"
    r = run(pcap([u(CLIENT, 47808, "10.0.0.255", 47808, bacnet(b"\x10\x08", True)),
                  u(PLC, 47808, "10.0.0.255", 47808, bacnet(iam, True)),
                  u(CLIENT, 47808, PLC, 47808, bacnet(rp)), u(CLIENT, 47808, PLC, 47808, bacnet(wp)),
                  u(PLC, 47808, CLIENT, 47808, bacnet(ack)), u(CLIENT, 47808, PLC, 47808, bacnet(reinit))]))
    ops = r["summary"]["protocols"]["bacnet"]["operations"]
    assert ops["Who-Is"] == 1 and ops["I-Am"] == 1 and ops["ReadProperty"] == 1 and ops["WriteProperty"] == 1
    assert r["summary"]["bacnet_devices"] == [{"host": PLC, "device_instance": 1234}]
    [w] = obs(r, "bacnet-writeproperty")
    assert w["severity_hint"] == "high" and w["evidence"]["acknowledged"] == 1 and w["evidence"]["client"] == CLIENT
    assert "bacnet-reinitializedevice" in codes(r)


def test_dnp3_read_operate_restart_without_secure_authentication():
    r = run(pcap([t(CLIENT, 40004, PLC, 20000, dnp3(1)), t(CLIENT, 40004, PLC, 20000, dnp3(5) + dnp3(3)),
                  t(PLC, 20000, CLIENT, 40004, dnp3(129, master=False)), t(CLIENT, 40004, PLC, 20000, dnp3(13))]))
    ops = r["summary"]["protocols"]["dnp3"]["operations"]
    assert ops == {"read": 1, "direct_operate": 1, "select": 1, "response": 1, "cold_restart": 1}
    [c] = obs(r, "dnp3-control-no-sa")
    assert c["severity_hint"] == "high" and c["evidence"]["secure_authentication"] is False
    assert c["evidence"]["link_addresses"] == [1, 10]
    assert "dnp3-restart" in codes(r)


def test_dnp3_with_secure_authentication_is_not_flagged_as_missing_it():
    r = run(pcap([t(CLIENT, 40004, PLC, 20000, dnp3(0x20)), t(CLIENT, 40004, PLC, 20000, dnp3(4))]))
    assert "dnp3-control-no-sa" not in codes(r) and obs(r, "dnp3-control")[0]["severity_hint"] == "medium"


def test_iec104_interrogation_and_commands():
    r = run(pcap([t(CLIENT, 40005, PLC, 2404, iec_u(0x07)), t(CLIENT, 40005, PLC, 2404, iec_i(100, 6, value=b"\x14")),
                  t(PLC, 2404, CLIENT, 40005, iec_i(1, 20) + iec_i(1, 20)),
                  t(CLIENT, 40005, PLC, 2404, iec_i(45, 6) + iec_i(58, 6, value=b"\x01" + b"\0" * 7)),
                  t(CLIENT, 40005, PLC, 2404, iec_i(105, 6))]))
    ops = r["summary"]["protocols"]["iec104"]["operations"]
    assert ops["STARTDT_act"] == 1 and ops["C_IC_NA_1:act"] == 1 and ops["monitoring_data"] == 2
    [c] = obs(r, "iec104-command")
    assert c["evidence"]["commands"] == {"C_SC_NA_1": 1, "C_SC_TA_1": 1} and c["evidence"]["common_addresses"] == [7]
    assert {"iec104-interrogation", "iec104-reset-process"} <= codes(r)


def test_opcua_security_policy_none_vs_secure():
    hel = b"HELF" + struct.pack("<I", 8 + 20 + 4 + 22) + struct.pack("<5I", 0, 65536, 65536, 0, 0) + ua_str(b"opc.tcp://plc:4840/ua")
    r = run(pcap([t(CLIENT, 40006, PLC, 4840, hel),
                  t(CLIENT, 40006, PLC, 4840, opcua_opn(b"http://opcfoundation.org/UA/SecurityPolicy#None")),
                  t(CLIENT, 40007, "10.0.0.11", 4840, opcua_opn(b"http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256")),
                  t(CLIENT, 40006, PLC, 4840, b"MSGF" + struct.pack("<I", 24) + b"\0" * 16)]))
    [n] = obs(r, "opcua-policy-none")
    assert n["severity_hint"] == "high" and n["evidence"]["server"] == PLC
    assert n["evidence"]["endpoints"] == ["opc.tcp://plc:4840/ua"]
    assert len(r["summary"]["opcua_security_policies"]) == 2
    assert r["summary"]["protocols"]["opcua"]["operations"] == {"HEL": 1, "OPN": 2, "MSG": 1}


def test_mqtt_credentials_never_printed_and_sparkplug():
    secret = b"S3cr3t-Hunter2!"
    pub = mqtt(3, mqtt_str(b"spBv1.0/plant/NCMD/edge1") + b"\x01\x02")
    r = run(pcap([t(CLIENT, 40008, PLC, 1883, mqtt_connect(b"edge-01", b"operator", secret)),
                  t(PLC, 1883, CLIENT, 40008, mqtt(2, b"\x00\x00")),
                  t(CLIENT, 40008, PLC, 1883, pub + mqtt(3, mqtt_str(b"spBv1.0/plant/NDATA/edge1") + b"\x00")),
                  t("10.0.0.6", 40009, PLC, 1883, mqtt_connect(b"anon-1")),
                  t(PLC, 1883, "10.0.0.6", 40009, mqtt(2, b"\x00\x00")),
                  t("10.0.0.6", 40009, PLC, 1883, mqtt(8, b"\x00\x01" + mqtt_str(b"#") + b"\x00", 2))]))
    out = json.dumps(r)
    assert secret.decode() not in out and "operator" not in out
    [c] = obs(r, "mqtt-cleartext-credentials")
    assert c["evidence"]["connects"] == [{"client_id": "edge-01", "username": "op…", "password_length": len(secret)}]
    assert obs(r, "mqtt-anonymous")[0]["evidence"]["client_ids"] == ["anon-1"]
    assert obs(r, "sparkplug-commands")[0]["evidence"]["message_types"] == {"NCMD": 1, "NDATA": 1}
    assert "mqtt-wildcard-subscribe" in codes(r)


def test_http_basic_auth_value_and_query_never_printed():
    req = (b"GET /cgi-bin/config?password=hunter2 HTTP/1.1\r\nHost: plc\r\n"
           b"Authorization: Basic YWRtaW46aHVudGVyMg==\r\n\r\n")
    r = run(pcap([t(CLIENT, 40010, PLC, 80, req), t(PLC, 80, CLIENT, 40010, b"HTTP/1.1 200 OK\r\n\r\n"),
                  t(CLIENT, 40011, PLC, 8080, b"POST /api HTTP/1.0\r\nAuthorization: Bearer abc.def.ghi\r\n\r\n")]))
    out = json.dumps(r)
    for leaked in ("YWRtaW46aHVudGVyMg", "hunter2", "admin", "abc.def.ghi"):
        assert leaked not in out
    [b] = obs(r, "http-basic-cleartext")
    assert b["evidence"]["paths"] == ["/cgi-bin/config"] and b["severity_hint"] == "high"
    assert obs(r, "http-token-cleartext")[0]["evidence"]["schemes"] == {"bearer": 1}


def test_knx_group_write_and_coap_methods():
    cemi = b"\x11\x00\xbc\xe0\x11\x01\x09\x01\x01\x00\x81"                  # L_Data.req GroupValueWrite
    tun = b"\x06\x10\x04\x20" + struct.pack(">H", 10 + len(cemi)) + b"\x04\x01\x00\x00" + cemi
    coap_put = b"\x40\x03\x12\x34" + b"\xb5light" + b"\x01\x31" + b"\xff1"
    coap_get = b"\x40\x01\x12\x35" + b"\xbb.well-known\x04core"
    r = run(pcap([u(CLIENT, 50001, PLC, 3671, tun), u(CLIENT, 50002, PLC, 5683, coap_put),
                  u(CLIENT, 50002, PLC, 5683, coap_get)]))
    assert obs(r, "knx-group-write")[0]["severity_hint"] == "high"
    assert r["summary"]["protocols"]["coap"]["operations"] == {"PUT": 1, "GET": 1}
    assert obs(r, "coap-write-no-dtls")[0]["evidence"]["paths"] == ["PUT /light/1"]
    assert "coap-discovery" in codes(r)


# ── link layers and file formats ─────────────────────────────────────────────────────────────────────────────
WRITE = mbap(1, 1, b"\x06\x00\x01\x00\x01")


@pytest.mark.parametrize("builder", [
    lambda: pcap([t(CLIENT, 1, PLC, 502, WRITE)], ns=True),
    lambda: pcap([t(CLIENT, 1, PLC, 502, WRITE)], be=True),
    lambda: pcapng([t(CLIENT, 1, PLC, 502, WRITE), t(CLIENT, 1, PLC, 502, WRITE)]),
    lambda: pcap([eth(ipv4(CLIENT, PLC, 6, tcp(1, 502, WRITE)), vlans=(10, 20))]),
    lambda: pcap([ipv4(CLIENT, PLC, 6, tcp(1, 502, WRITE))], linktype=101),
    lambda: pcap([ipv4(CLIENT, PLC, 6, tcp(1, 502, WRITE))], linktype=228),
    lambda: pcap([struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 8, 0x0800) + ipv4(CLIENT, PLC, 6, tcp(1, 502, WRITE))],
                 linktype=113),
    lambda: pcap([struct.pack(">HHIHBB8s", 0x0800, 0, 2, 1, 0, 6, b"\x02" * 8) + ipv4(CLIENT, PLC, 6, tcp(1, 502, WRITE))],
                 linktype=276),
])
def test_link_layers_and_formats_reach_the_dissector(builder):
    r = run(builder())
    assert r["ok"] and "modbus-unauthenticated-write" in codes(r), r["errors"]


def test_pcapng_resolution_and_vlan_counted():
    r = run(pcapng([eth(ipv4(CLIENT, PLC, 6, tcp(1, 502, WRITE)), vlans=(5,)), t(CLIENT, 1, PLC, 502, WRITE)]))
    assert r["summary"]["format"] == "pcapng" and r["summary"]["first_ts"] == pytest.approx(1_800_000_000)
    assert r["summary"]["ethertypes"]["802.1Q VLAN"] == 1 and r["summary"]["packets"] == 2


def test_ipv6_transport():
    r = run(pcap([eth(ipv6(5, 10, 6, tcp(1, 502, WRITE)), ethertype=0x86DD)]))
    assert obs(r, "modbus-unauthenticated-write")[0]["evidence"]["server"] == "fd00::a"


def can_frame(can_id, data, ext=False):
    cid = can_id | (0x80000000 if ext else 0)
    return struct.pack(">IBBH", cid, len(data), 0, 0) + data


def test_socketcan_uds_sensitive_services_and_static_seed():
    frames = []
    for _ in range(2):
        frames += [can_frame(0x7E0, b"\x02\x27\x01" + b"\0" * 5), can_frame(0x7E8, b"\x06\x67\x01\x11\x22\x33\x44\0"),
                   can_frame(0x7E0, b"\x06\x27\x02\xaa\xbb\xcc\xdd\0"), can_frame(0x7E8, b"\x03\x7f\x27\x35" + b"\0" * 4)]
    frames += [can_frame(0x7E0, b"\x05\x2e\xf1\x90\x41\x42\0\0"), can_frame(0x7E8, b"\x03\x6e\xf1\x90" + b"\0" * 4),
               can_frame(0x7E0, b"\x02\x10\x02" + b"\0" * 5), can_frame(0x7E0, b"\x02\x11\x01" + b"\0" * 5),
               can_frame(0x123, b"\x01\x02"), can_frame(0x18DAF110, b"\x03\x31\x01\x02" + b"\0" * 4, ext=True)]
    r = run(pcap(frames, linktype=227))
    can = r["summary"]["can"]
    assert can["frames"] == len(frames) and can["uds"]["requests"]["SecurityAccess"] == 4
    assert can["uds"]["security_access"] == {"requestSeed": 2, "sendKey": 2, "invalidKey": 2}
    c = codes(r)
    assert {"uds-securityaccess", "uds-writedatabyidentifier", "uds-ecureset", "uds-routinecontrol",
            "uds-static-seed", "uds-programming-session"} <= c
    assert "aabbccdd" not in json.dumps(r).lower()             # sendKey bytes never printed


def test_ieee802154_security_bit():
    data_plain = struct.pack("<H", 0x8841) + b"\x01" + b"\0" * 10
    data_sec = struct.pack("<H", 0x8849) + b"\x02" + b"\0" * 10
    beacon = struct.pack("<H", 0x8000) + b"\x03" + b"\0" * 5
    r = run(pcap([data_plain, data_plain, data_sec, beacon], linktype=195))
    assert r["summary"]["ieee802154"]["data"] == 3 and r["summary"]["ieee802154"]["data_secured"] == 1
    [o] = obs(r, "ieee802154-unsecured-data")
    assert o["evidence"]["unsecured"] == 2 and o["evidence"]["unsecured_share"] == pytest.approx(0.667, abs=1e-3)
    assert run(pcap([data_plain], linktype=230))["summary"]["ieee802154"]["data"] == 1


def test_sll_can_host_order():
    sll2 = struct.pack(">HHIHBB8s", 0x000C, 0, 3, 280, 0, 0, b"\0" * 8)
    frame = struct.pack("<IBBH", 0x7E0, 8, 0, 0) + b"\x02\x11\x01" + b"\0" * 5
    r = run(pcap([sll2 + frame], linktype=276))
    assert r["summary"]["can"]["uds"]["requests"] == {"ECUReset": 1}


# ── caps ─────────────────────────────────────────────────────────────────────────────────────────────────────
def test_conversation_and_observation_caps():
    frames = [t(f"10.1.{i // 250}.{i % 250 + 1}", 40000, PLC, 502, WRITE) for i in range(260)]
    r = run(pcap(frames))
    assert len(r["summary"]["conversations"]) == 50 and r["summary"]["conversations_total"] == 260
    assert len(r["observations"]) == 200 and r["truncated"] is True


# ── negative cases ───────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("data", [b"", b"\xd4\xc3", b"NOTAPCAPFILE" * 10, b"\0" * 1024, b"\x0a\x0d\x0d\x0a\0\0\0\0junk"])
def test_refused_inputs(data):
    r = run(data)
    assert r["ok"] is False and r["analysis_level"] == "unsupported" and r["errors"]


def test_incoherent_and_truncated_records_stop_cleanly():
    good = pcap([t(CLIENT, 1, PLC, 502, WRITE)])
    huge = good + struct.pack("<IIII", 0, 0, 0x7FFFFFFF, 0x7FFFFFFF) + b"x" * 10
    r = run(huge)
    assert r["ok"] and r["truncated"] and any("incoherent" in e for e in r["errors"]) and r["summary"]["packets"] == 1
    r = run(good[:-5])
    assert r["ok"] and r["truncated"] and any("truncated packet" in e for e in r["errors"])
    r = run(good + b"\x01\x02")
    assert r["ok"] and any("truncated record header" in e for e in r["errors"])
    ng = pcapng([t(CLIENT, 1, PLC, 502, WRITE)] * 2)
    bad = ng[:-4] + struct.pack("<I", 9999)                       # trailer length mismatch
    r = run(bad)
    assert r["ok"] and r["truncated"] and r["summary"]["packets"] == 1


def test_malformed_packets_are_counted_not_fatal():
    bad_ip = eth(b"\x45\x00\x00\x05" + b"\0" * 16)               # total length < header
    bad_mbap = t(CLIENT, 1, PLC, 502, b"\0\0\0\x07\0\xff\x01\x02")  # protocol id 7
    trunc_tcp = eth(ipv4(CLIENT, PLC, 6, b"\x01\x02"))
    r = run(pcap([bad_ip, bad_mbap, trunc_tcp, b"\x01", t(CLIENT, 1, PLC, 502, WRITE)]))
    assert r["ok"] and r["summary"]["malformed_packets"] == 3 and r["summary"]["packets"] == 5
    assert "modbus-unauthenticated-write" in codes(r)


def test_fuzz_never_raises():
    rnd = random.Random(1234)
    base = pcap([t(CLIENT, 1, PLC, 502, WRITE), t(CLIENT, 2, PLC, 102, s7job(0x05)),
                 u(CLIENT, 47808, PLC, 47808, bacnet(b"\x00\x05\x02\x0f\x0c")), t(CLIENT, 3, PLC, 1883, mqtt_connect(b"x", b"u", b"p")),
                 t(CLIENT, 4, PLC, 20000, dnp3(5)), t(CLIENT, 5, PLC, 2404, iec_i(45, 6)), t(CLIENT, 6, PLC, 4840, opcua_opn(b"#None")),
                 t(CLIENT, 7, PLC, 44818, enip(0x6F, cpf((0, b""), (0xB2, cip(0x10, 1)))))])
    ng = pcapng([t(CLIENT, 1, PLC, 502, WRITE)] * 3)
    for i in range(200):
        src = bytearray(base if i % 2 else ng)
        for _ in range(rnd.randint(1, 20)):
            src[rnd.randrange(len(src))] = rnd.randrange(256)
        if i % 7 == 0:
            src = src[:rnd.randrange(len(src))]
        if i % 11 == 0:
            src = bytearray(src[:24]) + bytearray(rnd.randbytes(rnd.randint(0, 3000)))
        r = run(bytes(src))
        assert isinstance(r["ok"], bool) and isinstance(r["observations"], list)


def test_fifty_megabytes_of_zeros_is_fast():
    zeros = b"\0" * (50 * 1024 * 1024)
    t0 = time.monotonic()
    r = run(zeros)
    assert r["ok"] is False
    r = run(io.BytesIO(pcap([]) + zeros))                       # valid header, then 50 MB of empty records
    assert time.monotonic() - t0 < 10
    assert r["ok"] and r["truncated"] and r["summary"]["packets"] == off.pcap_builtin.MAX_PACKETS


def test_linear_time_on_many_packets():
    frames = [t(CLIENT, 40000 + i % 100, PLC, 502, WRITE) for i in range(20000)]
    data = pcap(frames)
    t0 = time.monotonic()
    r = run(data)
    assert time.monotonic() - t0 < 10 and r["summary"]["packets"] == 20000
