"""W13 test helpers (not collected): ephemeral LOCAL lab devices on 127.0.0.1 and the ot-probe runner launcher.

Used by test_ot_probe_lab.py (MCP workflow end to end, host) and test_ot_probe_toolbox.py (Toolbox side only; also
run inside the Toolbox image with its Python). Standard library only.
"""
import base64
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OT_LIB = os.path.join(REPO, "ot", "lib")
# The sandbox prefix of mcp/src/tools/workflows/ot_probe.py (equality asserted in test_ot_probe.py).
SANDBOX_PREFIX = ["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--",
                  "env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "HOME=/nonexistent",
                  "prlimit", f"--as={512 * 1024 * 1024}", "--cpu=30", "--nofile=32", f"--fsize={1024 * 1024}",
                  "--nproc=64", "--", "timeout", "-k", "2", "25"]
# TEST-ONLY loopback switch: an in-process argument of runner.main; the ot-probe entry point never sets it.
RUNNER = ("import sys; sys.path.insert(0, %r); from darkmoon_ot_probe import runner; "
          "sys.exit(runner.main(sys.argv[1:], allow_loopback=True, local=frozenset()))" % OT_LIB)


def sandbox_available():
    """In the Toolbox image (root + setpriv/prlimit): run the runner exactly as the workflow does, as nobody."""
    return os.geteuid() == 0 and all(os.path.exists(p) for p in ("/usr/bin/setpriv", "/usr/bin/prlimit"))


def run_runner(protocol, args, scope=("127.0.0.1/32",), sandbox=None, ports=None):
    """``ports``: the operator's derogations as the MCP passes them; default = the lab's (random) port."""
    sandbox = sandbox_available() if sandbox is None else sandbox
    ports = {protocol: [args["port"]]} if ports is None else ports
    cmd = [sys.executable, "-I", "-B", "-c", RUNNER, protocol, json.dumps(args), json.dumps(list(scope)),
           json.dumps(ports)]
    if sandbox:
        cmd = SANDBOX_PREFIX + cmd
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip().startswith("{") else {"raw": p.stdout,
                                                                                          "stderr": p.stderr})


class Lab:
    """A one-shot simulated device on 127.0.0.1 (TCP or UDP): ``handler(conn_or_none, data, reply)``."""

    def __init__(self, handler, udp=False):
        self.received = []
        self.udp = udp
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        if not udp:
            self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(10)
        self.handler = handler
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            if self.udp:
                data, peer = self.sock.recvfrom(4096)
                self.received.append(data)
                for r in self.handler(data) or []:
                    self.sock.sendto(r, peer)
                return
            while True:
                conn, _ = self.sock.accept()
                conn.settimeout(5)
                with conn:
                    self.handler(conn, self)
        except (OSError, socket.timeout):
            pass

    def recv(self, conn, n=4096):
        data = conn.recv(n)
        if data:
            self.received.append(data)
        return data

    def close(self):
        self.sock.close()



# ── simulators ──
def modbus_handler(conn, lab):
    while True:
        hdr = conn.recv(7)
        if not hdr:
            return
        rest = conn.recv(struct.unpack(">H", hdr[4:6])[0] - 1)
        lab.received.append(hdr + rest)
        tid, unit, fc = hdr[:2], hdr[6], rest[0]
        if fc in (3, 4):
            qty = struct.unpack(">H", rest[3:5])[0]
            pdu = bytes([fc, qty * 2]) + b"".join(struct.pack(">H", 0x1000 + i) for i in range(qty))
        elif fc in (1, 2):
            qty = struct.unpack(">H", rest[3:5])[0]
            pdu = bytes([fc, (qty + 7) // 8]) + bytes([0b10100101] * ((qty + 7) // 8))
        elif fc == 43:
            objs = [(0, b"LabVendor"), (1, b"LAB-PLC-01"), (2, b"V1.0")]
            pdu = bytes([43, 14, 1, 1, 0, 0, len(objs)]) + b"".join(bytes([o, len(v)]) + v for o, v in objs)
        else:
            pdu = bytes([fc | 0x80, 1])
        conn.sendall(tid + struct.pack(">HHB", 0, len(pdu) + 1, unit) + pdu)


def enip_handler(conn, lab):
    req = lab.recv(conn, 24)
    name = b"LAB-ENIP-ADAPTER"
    ident = struct.pack("<HHHBBHI", 1, 12, 65, 2, 7, 0x0030, 0xDEADBEEF)
    item = struct.pack("<H", 1) + b"\0" * 16 + ident + bytes([len(name)]) + name + b"\x03"
    body = struct.pack("<H", 1) + struct.pack("<HH", 0x0C, len(item)) + item
    conn.sendall(struct.pack("<HHII8sI", 0x63, len(body), 0, 0, req[12:20], 0) + body)


def s7_handler(conn, lab):
    def tpkt(payload):
        return struct.pack(">BBH", 3, 0, len(payload) + 4) + payload
    while True:
        try:
            data = lab.recv(conn)
        except OSError:
            return
        if not data:
            return
        if data[5] == 0xE0:
            conn.sendall(tpkt(bytes([0x11, 0xD0, 0, 1, 0, 1, 0, 0xC0, 1, 0x0A, 0xC1, 2, 1, 0, 0xC2, 2, 1, 1])))
        elif data[8] == 1:   # setup communication
            conn.sendall(tpkt(bytes([2, 0xF0, 0x80, 0x32, 3, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0])
                              + bytes([0xF0, 0, 0, 1, 0, 1, 0, 0xF0])))
        else:                # SZL read
            szl = struct.unpack(">H", data[-4:-2])[0]
            rec = b"6ES7 214-1AG40-0XB0 " + b"\0" * 8
            raw = struct.pack(">HHHH", szl, 0, len(rec), 1) + rec
            s7 = bytes([0x32, 7, 0, 0, 1, 0, 0, 12]) + struct.pack(">H", len(raw) + 4) + b"\0" * 12 \
                + b"\xff\x09" + struct.pack(">H", len(raw)) + raw
            conn.sendall(tpkt(bytes([2, 0xF0, 0x80]) + s7))


def bacnet_handler(data):
    invoke = data[8]
    name = b"\x00LAB-BACNET-DEV"
    apdu = bytes([0x30, invoke, 0x0C, 0x0C]) + data[10:14] + bytes([0x19, 77, 0x3E, 0x75, len(name)]) + name + b"\x3f"
    npdu = b"\x01\x00" + apdu
    return [b"\x81\x0a" + struct.pack(">H", len(npdu) + 4) + npdu]


def knx_handler(data):
    dib = bytearray(54)
    dib[0], dib[1], dib[2], dib[4], dib[5] = 54, 1, 0x02, 0x11, 0x05
    dib[24:24 + 12] = b"LAB-KNX-IPGW"
    fam = bytes([6, 2, 2, 1, 3, 1])
    body = bytes(dib) + fam
    return [struct.pack(">BBHH", 6, 0x10, 0x0204, 6 + len(body)) + body]


def opcua_handler(conn, lab):
    lab.recv(conn)
    ack = struct.pack("<IIIII", 0, 65536, 65536, 0, 0)
    conn.sendall(b"ACKF" + struct.pack("<I", 8 + len(ack)) + ack)
    try:
        lab.recv(conn)
    except OSError:
        pass


def http_handler(conn, lab):
    lab.recv(conn)
    body = b"<html><title>LAB HMI Overview</title><p>password=hunter22</p></html>"
    conn.sendall(b"HTTP/1.1 200 OK\r\nServer: LabHMI/1.0\r\nContent-Type: text/html\r\nContent-Length: "
                 + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)


def ocpp_handler(conn, lab):
    req = lab.recv(conn)
    key = [ln.split(b":", 1)[1].strip() for ln in req.split(b"\r\n") if ln.lower().startswith(b"sec-websocket-key")][0]
    acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 b"Sec-WebSocket-Accept: " + acc + b"\r\nSec-WebSocket-Protocol: ocpp1.6\r\n\r\n")
    try:
        lab.recv(conn)
    except OSError:
        pass


