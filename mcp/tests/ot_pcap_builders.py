"""Capture builders shared by the ot-offline pcap tests (stdlib struct only, deterministic).

Run as a script to write every capture of CAPTURES into a directory (used to record the tshark fixtures):
    python3 ot_pcap_builders.py <dir>
"""

import json
import struct
import sys
from pathlib import Path


def ip4(a):
    return bytes(int(x) for x in a.split("."))


def ipv4(src, dst, proto, l4):
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, ip4(src), ip4(dst)) + l4


def tcp(sport, dport, seq, payload, flags=0x18):
    return struct.pack(">HHIIBBHHH", sport, dport, seq, 1, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def eth(payload, ethertype=0x0800, src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02"):
    f = dst + src + struct.pack(">H", ethertype) + payload
    return f + b"\0" * max(0, 60 - len(f))


class Flow:
    """A TCP conversation with coherent sequence numbers (tshark reassembles by sequence)."""

    def __init__(self, cli, cport, srv, sport):
        self.cli, self.cport, self.srv, self.sport = cli, cport, srv, sport
        self.cseq, self.sseq = 1000, 5000

    def c2s(self, payload):
        f = eth(ipv4(self.cli, self.srv, 6, tcp(self.cport, self.sport, self.cseq, payload)))
        self.cseq += len(payload)
        return f

    def s2c(self, payload):
        f = eth(ipv4(self.srv, self.cli, 6, tcp(self.sport, self.cport, self.sseq, payload)))
        self.sseq += len(payload)
        return f


def u(src, sport, dst, dport, payload):
    return eth(ipv4(src, dst, 17, udp(sport, dport, payload)))


def pcap(frames, linktype=1):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype)]
    for i, f in enumerate(frames):
        out.append(struct.pack("<IIII", 1_800_000_000 + i, (i * 1000) % 1_000_000, len(f), len(f)) + f)
    return b"".join(out)


# ── OCPP-J over ws:// ───────────────────────────────────────────────────────────────────────────────────────
def wsframe(text, mask):
    data = text.encode()
    key = b"\x11\x22\x33\x44"
    hdr = bytes([0x81])
    ln = len(data)
    hdr += bytes([(0x80 if mask else 0) | ln]) if ln < 126 else bytes([(0x80 if mask else 0) | 126]) + \
        struct.pack(">H", ln)
    return hdr + key + bytes(x ^ key[i & 3] for i, x in enumerate(data)) if mask else hdr + data


OCPP_MESSAGES = [
    (True, [2, "1", "BootNotification", {"chargePointVendor": "ACME", "chargePointModel": "X1",
                                         "firmwareVersion": "1.2.3"}]),
    (False, [3, "1", {"status": "Accepted", "currentTime": "2026-01-01T00:00:00Z", "interval": 300}]),
    (False, [2, "a1", "ChangeConfiguration", {"key": "AuthorizationKey", "value": "0123456789abcdef0123"}]),
    (True, [3, "a1", {"status": "Accepted"}]),
    (False, [2, "a2", "ChangeConfiguration", {"key": "SecurityProfile", "value": "1"}]),
    (True, [3, "a2", {"status": "Accepted"}]),
    (True, [2, "2", "Authorize", {"idTag": "04A1B2C3D4E5F6"}]),
    (False, [2, "a3", "RemoteStartTransaction", {"idTag": "04A1B2C3D4E5F6", "connectorId": 1}]),
    (True, [3, "a3", {"status": "Accepted"}]),
    (False, [2, "a4", "UpdateFirmware", {"location": "http://user:pw@fw.example.com/fw.bin?tok=1",
                                         "retrieveDate": "2026-01-01T00:00:00Z"}]),
    (False, [2, "a5", "Reset", {"type": "Hard"}]),
    (True, [4, "a5", "NotImplemented", "", {}]),
]
OCPP_SECRETS = ("0123456789abcdef0123", "04A1B2C3D4E5F6", "user:pw", "tok=1", "c2VjcmV0cGFzc3dvcmQ",
                "secretpassword")


def ocpp_capture():
    f = Flow("10.1.0.5", 40000, "10.1.0.1", 9000)
    req = (b"GET /ocpp/CP001 HTTP/1.1\r\nHost: csms\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
           b"Sec-WebSocket-Protocol: ocpp1.6\r\nAuthorization: Basic Q1AwMDE6c2VjcmV0cGFzc3dvcmQ=\r\n\r\n")
    resp = (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: ocpp1.6\r\n\r\n")
    frames = [f.c2s(req), f.s2c(resp)]
    for from_cp, m in OCPP_MESSAGES:
        w = wsframe(json.dumps(m), mask=from_cp)
        frames.append(f.c2s(w) if from_cp else f.s2c(w))
    return pcap(frames)


# ── DoIP + UDS ──────────────────────────────────────────────────────────────────────────────────────────────
def doip(typ, body):
    return struct.pack(">BBHI", 2, 0xFD, typ, len(body)) + body


def doip_capture():
    f = Flow("10.2.0.5", 50000, "10.2.0.1", 13400)
    diag = lambda sa, ta, uds: doip(0x8001, struct.pack(">HH", sa, ta) + uds)  # noqa: E731
    return pcap([
        f.c2s(doip(0x0005, struct.pack(">HB4s", 0x0E80, 0, b"\0" * 4))),
        f.s2c(doip(0x0006, struct.pack(">HHB4s", 0x0E80, 0x1000, 0x10, b"\0" * 4))),
        f.c2s(diag(0x0E80, 0x1000, bytes([0x27, 0x01]))),
        f.s2c(diag(0x1000, 0x0E80, bytes([0x67, 0x01, 0xAA, 0xBB, 0xCC, 0xDD]))),
        f.c2s(diag(0x0E80, 0x1000, bytes([0x2E, 0xF1, 0x90, 1, 2]))),
        f.s2c(diag(0x1000, 0x0E80, bytes([0x7F, 0x2E, 0x33]))),
        f.c2s(diag(0x0E80, 0x1000, bytes([0x11, 0x01]))),
    ])


# ── SocketCAN: UDS, J1939 DM14, CANopen NMT / SDO ───────────────────────────────────────────────────────────
def canframe(cid, data, ext=False):
    raw = cid | (0x80000000 if ext else 0)
    return struct.pack(">IBBBB", raw, len(data), 0, 0, 0) + data + b"\0" * (8 - len(data))


def can_capture():
    fr = [canframe(0x7E0, bytes([2, 0x10, 0x02])), canframe(0x7E8, bytes([6, 0x50, 0x02, 0, 0x32, 1, 0xF4])),
          canframe(0x7E0, bytes([2, 0x27, 0x01])), canframe(0x7E8, bytes([6, 0x67, 0x01, 0x12, 0x34, 0x56, 0x78])),
          canframe(0x7E0, bytes([2, 0x27, 0x01])), canframe(0x7E8, bytes([6, 0x67, 0x01, 0x12, 0x34, 0x56, 0x78])),
          canframe(0x7E0, bytes([3, 0x2E, 0xF1, 0x90])),
          canframe(0x18FEF100, bytes(8), True), canframe(0x18D90012, bytes([0x10, 0x13, 0, 0, 0, 0, 0, 0]), True),
          canframe(0x18EA00F9, bytes([0xD3, 0xFE, 0x00]), True),
          canframe(0x000, bytes([0x02, 0x05])), canframe(0x605, bytes([0x23, 0x00, 0x10, 0x00, 1, 2, 3, 4]))]
    return pcap(fr, linktype=227)


# ── Modbus with a SunSpec map read and a write into model 123 ───────────────────────────────────────────────
def regstr(s, n):
    b = s.encode().ljust(2 * n, b"\0")
    return [struct.unpack(">H", b[2 * i:2 * i + 2])[0] for i in range(n)]


def sunspec_regs():
    regs = [0x5375, 0x6E53, 1, 66] + regstr("ACME Solar", 16) + regstr("Inverter-10K", 16) + regstr("", 8) \
        + regstr("4.2.1", 8) + regstr("SN123456", 16) + [1, 0x8000]
    for mid, ln in ((103, 50), (123, 24)):
        regs += [mid, ln] + [0] * ln
    return regs + [0xFFFF, 0]


def mbap(tid, pdu, unit=1):
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def sunspec_capture():
    regs = sunspec_regs()
    f = Flow("10.3.0.5", 51000, "10.3.0.20", 502)
    frames, tid = [], 1
    for start in range(0, len(regs), 100):
        chunk = regs[start:start + 100]
        frames.append(f.c2s(mbap(tid, struct.pack(">BHH", 3, 40000 + start, len(chunk)))))
        frames.append(f.s2c(mbap(tid, struct.pack(">BB", 3, 2 * len(chunk)) +
                                 b"".join(struct.pack(">H", v) for v in chunk))))
        tid += 1
    model123 = 40000 + 4 + 66 + 2 + 50 + 2                  # first point of model 123
    frames.append(f.c2s(mbap(tid, struct.pack(">BHHB", 16, model123 + 3, 1, 2) + b"\x00\x32")))
    frames.append(f.s2c(mbap(tid, struct.pack(">BHH", 16, model123 + 3, 1))))
    return pcap(frames)


# ── IEC 61850 GOOSE (layer 2, BER) ──────────────────────────────────────────────────────────────────────────
def ber(tag, value):
    ln = len(value)
    return bytes([tag]) + (bytes([ln]) if ln < 128 else bytes([0x81, ln])) + value


def goose_frame(st, sq, simulation=False):
    pdu = (ber(0x80, b"PROT1LD0/LLN0$GO$GCB1") + ber(0x81, b"\x07\xd0") + ber(0x82, b"PROT1LD0/LLN0$DS1")
           + ber(0x83, b"PROT1_GOOSE1") + ber(0x84, b"\x60\x00\x00\x00\x00\x00\x00\x0a")
           + ber(0x85, bytes([st])) + ber(0x86, bytes([sq])) + ber(0x87, b"\xff" if simulation else b"\x00")
           + ber(0x88, b"\x01") + ber(0x89, b"\x00") + ber(0x8a, b"\x01") + ber(0xab, ber(0x83, b"\x01")))
    apdu = ber(0x61, pdu)
    body = struct.pack(">HHHH", 0x0001, 8 + len(apdu), 0, 0) + apdu
    return eth(body, 0x88B8, src=b"\x00\x0c\xcd\x00\x00\x01", dst=b"\x01\x0c\xcd\x01\x00\x01")


def goose_capture():
    return pcap([goose_frame(1, 0), goose_frame(1, 1), goose_frame(2, 0, simulation=True)])


# ── PROFINET DCP (Identify + response + Set NameOfStation) ──────────────────────────────────────────────────
def dcp(frame_id, sid, stype, blocks, xid=0x1234):
    return struct.pack(">HBBIHH", frame_id, sid, stype, xid, 1 if stype == 0 else 0, len(blocks)) + blocks


def dcp_block(opt, sub, data):
    b = struct.pack(">BBH", opt, sub, len(data)) + data
    return b + (b"\0" if len(data) & 1 else b"")


def profinet_capture():
    ctrl, dev = b"\x00\x0e\x8c\x00\x00\x01", b"\x00\x1b\x1b\x00\x00\x02"
    mc = b"\x01\x0e\xcf\x00\x00\x00"
    ident = dcp(0xFEFE, 5, 0, dcp_block(0xFF, 0xFF, b""))
    resp = dcp(0xFEFF, 5, 1, dcp_block(2, 2, b"\0\0" + b"plc-cell-01") + dcp_block(2, 3, b"\0\0\x00\x2a\x04\x01")
               + dcp_block(1, 2, b"\0\x01" + ip4("192.168.0.10") + ip4("255.255.255.0") + ip4("0.0.0.0")))
    setn = dcp(0xFEFD, 4, 0, dcp_block(2, 2, b"\0\x01" + b"rogue-name"))
    return pcap([eth(ident, 0x8892, src=ctrl, dst=mc), eth(resp, 0x8892, src=dev, dst=ctrl),
                 eth(setn, 0x8892, src=ctrl, dst=dev)])


# ── EtherCAT (FPRD + FoE write request in a mailbox FPWR) ───────────────────────────────────────────────────
def ecat_dgram(cmd, adp, ado, data, more=False):
    return struct.pack("<BBHHHH", cmd, 0, adp, ado, len(data) | (0x8000 if more else 0), 0) + data + b"\0\0"


def ethercat_capture():
    foe = struct.pack("<BBI", 2, 0, 0) + b"firmware.efw"
    mbx = struct.pack("<HHBB", len(foe), 0, 0, 0x14) + foe
    d = ecat_dgram(4, 0x1001, 0x0130, b"\0\0", more=True) + ecat_dgram(5, 0x1001, 0x1000, mbx)
    hdr = struct.pack("<H", len(d) | 0x1000)
    return pcap([eth(hdr + d, 0x88A4, dst=b"\xff" * 6)])


# ── SOME/IP-SD offer + DDS RTPS DATA ────────────────────────────────────────────────────────────────────────
def someip_capture():
    entry = struct.pack(">BBBBHHBBHI", 1, 0, 0, 0, 0x1234, 0x0001, 1, 0, 3, 0)
    sd = struct.pack(">B3xI", 0xC0, len(entry)) + entry + struct.pack(">I", 0)
    msg = struct.pack(">HHIHHBBBB", 0xFFFF, 0x8100, 8 + len(sd), 0, 1, 1, 1, 0x02, 0) + sd
    return pcap([u("10.4.0.5", 30490, "224.224.224.245", 30490, msg)])


def rtps_capture():
    hdr = b"RTPS" + b"\x02\x03" + b"\x01\x0f" + b"\x01" * 12
    payload = b"\x00\x01\x00\x00" + b"hello"
    data = struct.pack("<HHII", 0, 16, 0, 0x00000102) + struct.pack("<iI", 0, 1) + payload
    sm = struct.pack("<BBH", 0x15, 0x05, len(data)) + data
    return pcap([u("10.5.0.5", 40000, "239.255.0.1", 7400, hdr + sm)])


CAPTURES = {"ocpp": ocpp_capture, "doip": doip_capture, "can": can_capture, "sunspec": sunspec_capture,
            "goose": goose_capture, "profinet": profinet_capture, "ethercat": ethercat_capture,
            "someip": someip_capture, "rtps": rtps_capture}


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, fn in CAPTURES.items():
        (out / f"{name}.pcap").write_bytes(fn())
