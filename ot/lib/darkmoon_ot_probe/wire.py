"""Socket-level guard around one wrapper run (Toolbox side), written independently of the wrappers.

While a wrapper runs, every socket of the process goes through this guard:

- only AF_INET / AF_INET6 stream or datagram sockets can be created;
- ``connect`` / ``sendto`` must target exactly the (ip, port) the policy checked;
- the number of application writes is capped by the catalogue (a bare connect writes nothing);
- every outgoing byte string is checked, BEFORE it reaches the kernel, by a per-protocol rule restated here from the
  protocol specifications (not by calling the wrapper's own ``final_check``): only the read / identification
  request of the selected operation passes; any write, command, session or other service is refused;
- both directions are recorded (first bytes, hex) for the evidence transcript.

A refused write raises ``ConnectionAbortedError`` (an OSError, which every wrapper already handles as a transport
error); the refusal reason is kept in ``refused``. The TLS handshake itself (http / ocpp over TLS) is done inside the
ssl module and is not inspected; the application bytes written through the TLS socket are.
"""

import socket
import ssl
import struct
import threading

MAX_RECORDS = 24
HEX_BYTES = 96
MAX_WRITE_BYTES = 8192

MODBUS_FC = {"read_coils": 1, "read_discrete_inputs": 2, "read_holding_registers": 3, "read_input_registers": 4,
             "read_device_identification": 43}
MODBUS_MAX_QTY = {1: 80, 2: 80, 3: 10, 4: 10}
S7_SETUP = bytes([0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0])
S7_SZL_PARAM = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00])
S7_SZL_IDS = (0x0011, 0x001C)
KNX_SERVICE = {"search": 0x0201, "description": 0x0203}
OPCUA_GETENDPOINTS = bytes([0x01, 0x00]) + struct.pack("<H", 428)
OPCUA_CLOSE = bytes([0x01, 0x00]) + struct.pack("<H", 452)
OPCUA_OPEN = bytes([0x01, 0x00]) + struct.pack("<H", 446)
OPCUA_POLICY_NONE = b"http://opcfoundation.org/UA/SecurityPolicy#None"


class WireRefused(ValueError):
    pass


def _http_get(data: bytes, upgrade: bool) -> None:
    head, sep, body = data.partition(b"\r\n\r\n")
    if sep != b"\r\n\r\n" or body:
        raise WireRefused("HTTP: exactly one request head, no body")
    lines = head.split(b"\r\n")
    first = lines[0].split(b" ")
    if len(first) != 3 or first[0] != b"GET" or not first[1].startswith(b"/") or first[2] != b"HTTP/1.1" \
            or b"?" in first[1]:
        raise WireRefused("HTTP: only « GET <plain path> HTTP/1.1 »")
    names = [ln.split(b":", 1)[0].strip().lower() for ln in lines[1:]]
    if b"content-length" in names or b"transfer-encoding" in names or b"cookie" in names:
        raise WireRefused("HTTP: no body, no cookie")
    if upgrade != (b"upgrade" in names):
        raise WireRefused("HTTP: WebSocket upgrade header mismatch")


def check_outgoing(protocol: str, operation: str, index: int, data: bytes) -> None:
    """Raise WireRefused unless ``data`` is the ``index``-th write the operation may emit."""
    if len(data) > MAX_WRITE_BYTES:
        raise WireRefused("write larger than any catalogued request")
    if protocol == "modbus":
        fc = MODBUS_FC.get(operation)
        if fc is None or len(data) < 8:
            raise WireRefused("Modbus: no request for this operation")
        _tid, proto, length = struct.unpack(">HHH", data[:6])
        if proto != 0 or length != len(data) - 6 or data[7] != fc:
            raise WireRefused(f"Modbus: function code {data[7]} refused (only {fc} for {operation})")
        if fc in MODBUS_MAX_QTY:
            if len(data) != 12:
                raise WireRefused("Modbus: read request length")
            qty = struct.unpack(">H", data[10:12])[0]
            if not 1 <= qty <= MODBUS_MAX_QTY[fc]:
                raise WireRefused("Modbus: read quantity out of bounds")
        elif data[7:] != bytes([43, 14, 1, 0]):
            raise WireRefused("Modbus: only the basic device identification read (MEI 14)")
        return
    if protocol == "s7":
        if len(data) < 7 or data[:2] != b"\x03\x00" or struct.unpack(">H", data[2:4])[0] != len(data):
            raise WireRefused("S7: TPKT header")
        if index == 0:
            if data[5] != 0xE0 or data[4] + 5 != len(data):
                raise WireRefused("S7: the first write must be a COTP connection request")
            return
        if data[4:7] != b"\x02\xF0\x80":
            raise WireRefused("S7: COTP data TPDU expected")
        s7 = data[7:]
        if len(s7) < 10 or s7[0] != 0x32:
            raise WireRefused("S7: protocol id")
        rosctr = s7[1]
        plen, dlen = struct.unpack(">HH", s7[6:10])
        param, payload = s7[10:10 + plen], s7[10 + plen:]
        if len(param) != plen or len(payload) != dlen:
            raise WireRefused("S7: lengths")
        if rosctr == 1 and param == S7_SETUP and not payload:
            return  # Setup Communication
        if rosctr == 7 and param == S7_SZL_PARAM and len(payload) == 8 and payload[:4] == b"\xff\x09\x00\x04" \
                and struct.unpack(">H", payload[4:6])[0] in S7_SZL_IDS and payload[6:8] == b"\x00\x00":
            return  # Read SZL (identification ids, index 0)
        raise WireRefused("S7: only Setup Communication and identification SZL reads (no read/write var, "
                          "start/stop, block transfer, password)")
    if protocol == "enip":
        if len(data) != 24:
            raise WireRefused("EtherNet/IP: only a bare 24-byte encapsulation header")
        cmd, length, session, status, _ctx, options = struct.unpack("<HHII8sI", data)
        if cmd != 0x0063 or length or session or status or options:
            raise WireRefused("EtherNet/IP: only ListIdentity (0x63) without session")
        return
    if protocol == "bacnet":
        if len(data) < 10 or data[0] != 0x81 or data[1] != 0x0A or struct.unpack(">H", data[2:4])[0] != len(data):
            raise WireRefused("BACnet: BVLC original-unicast-NPDU only")
        if data[4] != 0x01 or data[5] != 0x04:
            raise WireRefused("BACnet: NPDU without routing / network message only")
        apdu = data[6:]
        if apdu[0] != 0x00 or apdu[3] != 0x0C:
            raise WireRefused("BACnet: only a confirmed ReadProperty request (no write, DCC, reinitialise)")
        return
    if protocol == "knx":
        if len(data) != 14 or data[:2] != b"\x06\x10" or struct.unpack(">H", data[4:6])[0] != 14 \
                or struct.unpack(">H", data[2:4])[0] != KNX_SERVICE.get(operation):
            raise WireRefused("KNXnet/IP: only the SEARCH / DESCRIPTION request of the operation")
        return
    if protocol == "opcua":
        if len(data) < 8 or data[3:4] != b"F" or struct.unpack("<I", data[4:8])[0] != len(data):
            raise WireRefused("OPC UA: message header")
        mt = data[:3]
        if index == 0:
            if mt != b"HEL":
                raise WireRefused("OPC UA: the first write must be Hello")
            return
        if mt == b"OPN" and OPCUA_POLICY_NONE in data and OPCUA_OPEN in data:
            return
        if mt == b"MSG" and data[24:28] == OPCUA_GETENDPOINTS:
            return
        if mt == b"CLO" and data[24:28] == OPCUA_CLOSE:
            return
        raise WireRefused("OPC UA: only Hello, OpenSecureChannel(None), GetEndpoints, CloseSecureChannel "
                          "(no session, read, write, call)")
    if protocol == "http":
        _http_get(data, upgrade=False)
        return
    if protocol == "ocpp":
        if index == 0:
            _http_get(data, upgrade=True)
            return
        if len(data) >= 2 and data[0] == 0x88 and data[1] & 0x80 and (data[1] & 0x7F) <= 125:
            return  # a masked WebSocket close frame
        raise WireRefused("OCPP: after the upgrade only a close frame; no OCPP message is ever sent")
    raise WireRefused(f"no write rule for protocol {protocol!r}")


class WireGuard:
    """Context manager patching the socket classes of THIS process for the duration of one wrapper run."""

    def __init__(self, protocol, operation, target, port, max_writes):
        self.protocol, self.operation = protocol, operation
        self.dest = (str(target), int(port))
        self.max_writes = int(max_writes)
        self.writes = 0
        self.refused = None
        self.records = []
        self.bytes_out = 0
        self.bytes_in = 0
        self._saved = []
        self._depth = threading.local()

    # ── helpers ───────────────────────────────────────────────────────────────────────────────────────────────
    def _refuse(self, reason):
        if self.refused is None:
            self.refused = reason
        raise ConnectionAbortedError(f"wire guard: {reason}")

    def _record(self, direction, data):
        n = len(data)
        if direction == "out":
            self.bytes_out += n
        else:
            self.bytes_in += n
        if len(self.records) < MAX_RECORDS:
            self.records.append({"dir": direction, "bytes": n, "hex": bytes(data[:HEX_BYTES]).hex(),
                                 "truncated": n > HEX_BYTES})

    def _dest_ok(self, address):
        try:
            host, port = address[0], address[1]
        except (TypeError, IndexError):
            self._refuse("unexpected socket address")
        if (str(host), int(port)) != self.dest:
            self._refuse(f"destination {host}:{port} is not the checked target")

    def _outgoing(self, data):
        data = bytes(data)
        if self.writes >= self.max_writes:
            self._refuse(f"more than {self.max_writes} write(s) for {self.protocol}.{self.operation}")
        try:
            check_outgoing(self.protocol, self.operation, self.writes, data)
        except WireRefused as exc:
            self._refuse(str(exc))
        self.writes += 1
        self._record("out", data)

    def _inner(self):
        return getattr(self._depth, "n", 0) > 0

    def _wrap_in(self, fn):
        guard = self

        def recv(sock, *a, **k):
            outer = not guard._inner()
            guard._depth.n = getattr(guard._depth, "n", 0) + 1
            try:
                got = fn(sock, *a, **k)
            finally:
                guard._depth.n -= 1
            if outer:
                data = got[0] if isinstance(got, tuple) else got
                if isinstance(data, (bytes, bytearray)):
                    guard._record("in", data)
            return got
        return recv

    def _patch(self, cls, name, new):
        self._saved.append((cls, name, cls.__dict__.get(name), name in cls.__dict__))
        setattr(cls, name, new)

    # ── context manager ─────────────────────────────────────────────────────────────────────────────────────
    def __enter__(self):
        guard = self
        S, T = socket.socket, ssl.SSLSocket
        o_init, o_connect, o_connect_ex = S.__init__, S.connect, S.connect_ex
        o_send, o_sendall, o_sendto = S.send, S.sendall, S.sendto
        o_tsend = T.send

        def init(sock, family=-1, type=-1, proto=-1, fileno=None):
            o_init(sock, family, type, proto, fileno)
            if sock.family not in (socket.AF_INET, socket.AF_INET6) or \
                    (sock.type & 0xF) not in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                sock.close()
                guard._refuse("only IPv4 / IPv6 stream or datagram sockets")

        def connect(sock, address):
            guard._dest_ok(address)
            return o_connect(sock, address)

        def connect_ex(sock, address):
            guard._dest_ok(address)
            return o_connect_ex(sock, address)

        def send(sock, data, *a):
            guard._outgoing(data)
            return o_send(sock, data, *a)

        def sendall(sock, data, *a):
            guard._outgoing(data)
            return o_sendall(sock, data, *a)

        def sendto(sock, data, *a):
            guard._dest_ok(a[-1] if a else None)
            guard._outgoing(data)
            return o_sendto(sock, data, *a)

        def tsend(sock, data, *a):  # TLS application data (SSLSocket.sendall loops on send)
            guard._outgoing(data)
            return o_tsend(sock, data, *a)

        self._patch(S, "__init__", init)
        self._patch(S, "connect", connect)
        self._patch(S, "connect_ex", connect_ex)
        self._patch(S, "send", send)
        self._patch(S, "sendall", sendall)
        self._patch(S, "sendto", sendto)
        self._patch(T, "send", tsend)
        for cls, name in ((S, "recv"), (S, "recvfrom"), (T, "recv"), (T, "read")):
            self._patch(cls, name, self._wrap_in(getattr(cls, name)))
        return self

    def __exit__(self, *exc):
        for cls, name, old, had in reversed(self._saved):
            if had:
                setattr(cls, name, old)
            else:
                delattr(cls, name)
        self._saved.clear()
        return False

    def transcript(self):
        return {"writes": self.writes, "max_writes": self.max_writes, "bytes_out": self.bytes_out,
                "bytes_in": self.bytes_in, "records": self.records, "guard_refused": self.refused}
