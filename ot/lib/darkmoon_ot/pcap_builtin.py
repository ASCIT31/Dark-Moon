"""pcap engine "builtin" (Python stdlib): pcap / pcapng readers, link / IP / transport layers and the
industrial dissectors. Fallback when tshark is absent or fails; it also covers the whole capture
when tshark reads only the first packets (budget)."""
import ipaddress
import re
import struct
from collections import Counter

from .core import _mask, _top, _txt, Refused
from .canbus import CanStats
from .ocpp import ocpp_frames_in_text, OcppStats
from .sunspec import sunspec_chain, SUNSPEC_CONTROLS, SUNSPEC_MARK, sunspec_observations
from .pcap_rules import OBSERVE


MAX_PACKETS = 500_000
MAX_CONVERSATIONS_LISTED = 50
MAX_CONVERSATIONS_TRACKED = 20_000


# ════════════════════════════════════════════════ pcap ════════════════════════════════════════════════════════
LINKTYPES = {1: "ETHERNET", 101: "RAW", 228: "IPV4", 229: "IPV6", 113: "LINUX_SLL", 276: "LINUX_SLL2",
             227: "CAN_SOCKETCAN", 195: "IEEE802_15_4_WITHFCS", 230: "IEEE802_15_4_NOFCS"}
IP_PROTOS = {1: "icmp", 58: "icmpv6", 2: "igmp", 132: "sctp", 50: "esp"}
ETHERTYPES = {0x0806: "ARP", 0x88B8: "IEC 61850 GOOSE", 0x88BA: "IEC 61850 SV", 0x8892: "PROFINET",
              0x88A4: "EtherCAT", 0x88CC: "LLDP", 0x88F7: "PTP", 0x88E5: "MACsec", 0x888E: "EAPOL",
              0x88E3: "MRP", 0x891D: "TTEthernet", 0x22F0: "AVTP"}
MAX_CAPLEN = 1024 * 1024
MAX_BLOCK = 16 * 1024 * 1024


def iter_pcap(fh, head, rep):
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    else:
        e = ">"
    ns = head[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    rest = fh.read(20)
    if len(rest) < 20:
        raise Refused("truncated pcap global header")
    _vmaj, _vmin, _tz, _sig, snap, net = struct.unpack(e + "HHiIII", rest)
    lt = net & 0xFFFF
    div = 1e9 if ns else 1e6
    off = 24
    while True:
        h = fh.read(16)
        if not h:
            return
        if len(h) < 16:
            rep.error(f"truncated record header at offset {off}")
            rep.truncated = True
            return
        ts_s, ts_f, incl, orig = struct.unpack(e + "IIII", h)
        if incl > MAX_CAPLEN or (snap and incl > max(snap, 262144)):
            rep.error(f"incoherent captured length {incl} at offset {off}")
            rep.truncated = True
            return
        data = fh.read(incl)
        if len(data) < incl:
            rep.error(f"truncated packet at offset {off} ({len(data)}/{incl} bytes)")
            rep.truncated = True
            return
        off += 16 + incl
        yield ts_s + ts_f / div, lt, data


def _pcapng_options(body, e):
    i, opts = 0, {}
    while i + 4 <= len(body) and len(opts) < 64:
        code, ln = struct.unpack(e + "HH", body[i:i + 4])
        if code == 0:
            break
        opts.setdefault(code, body[i + 4:i + 4 + ln])
        i += 4 + ln + ((4 - ln % 4) % 4)
    return opts


def iter_pcapng(fh, head, rep):
    e, ifaces, off, first = None, [], 0, head
    while True:
        h = first if first is not None else fh.read(8)
        first = None
        if not h:
            return
        if len(h) < 8:
            rep.error(f"truncated block header at offset {off}")
            rep.truncated = True
            return
        if h[:4] == b"\x0a\x0d\x0d\x0a":
            bom = fh.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                e = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                e = ">"
            else:
                if off == 0:
                    raise Refused("pcapng section header without a valid byte-order magic")
                rep.error(f"invalid byte-order magic at offset {off}")
                rep.truncated = True
                return
            btype, total = 0x0A0D0D0A, struct.unpack(e + "I", h[4:8])[0]
            ifaces, consumed = [], 12
        else:
            if e is None:
                raise Refused("pcapng without a section header block")
            btype, total = struct.unpack(e + "II", h)
            consumed = 8
        if total < 12 or total % 4 or total > MAX_BLOCK or total < consumed + 4:
            rep.error(f"incoherent block length {total} at offset {off}")
            rep.truncated = True
            return
        rest = fh.read(total - consumed)
        if len(rest) < total - consumed:
            rep.error(f"truncated block at offset {off}")
            rep.truncated = True
            return
        body, trailer = rest[:-4], struct.unpack(e + "I", rest[-4:])[0]
        if trailer != total:
            rep.error(f"block trailer length mismatch at offset {off}")
            rep.truncated = True
            return
        off += total
        if btype == 1 and len(body) >= 8:
            lt, _r, _snap = struct.unpack(e + "HHI", body[:8])
            res = 1e-6
            v = _pcapng_options(body[8:], e).get(9)
            if v:
                r = v[0]
                res = 2.0 ** -(r & 0x7F) if r & 0x80 else 10.0 ** -min(r, 18)
            ifaces.append((lt, res))
        elif btype in (6, 2) and len(body) >= 20:
            if btype == 6:
                iface, th, tl, cap, _orig = struct.unpack(e + "IIIII", body[:20])
            else:
                iface, _drops, th, tl, cap, _orig = struct.unpack(e + "HHIIII", body[:20])
            if iface >= len(ifaces) or cap > len(body) - 20:
                rep.error(f"packet block with unknown interface or incoherent length at offset {off - total}")
                continue
            lt, res = ifaces[iface]
            yield ((th << 32) | tl) * res, lt, body[20:20 + cap]
        elif btype == 3 and len(body) >= 4:
            if not ifaces:
                continue
            orig = struct.unpack(e + "I", body[:4])[0]
            yield None, ifaces[0][0], body[4:4 + min(orig, len(body) - 4)]


class Conv:
    __slots__ = ("proto", "transport", "client", "server", "port", "packets", "first", "last", "ops", "x")

    def __init__(self, proto, transport, client, server, port):
        self.proto, self.transport, self.client, self.server, self.port = proto, transport, client, server, port
        self.packets, self.first, self.last, self.ops, self.x = 0, None, None, Counter(), {}

    def op(self, name, n=1):
        if name in self.ops or len(self.ops) < 64:
            self.ops[name] += n

    def setadd(self, key, val, cap=32):
        s = self.x.setdefault(key, set())
        if len(s) < cap:
            s.add(val)

    def cnt(self, key, val, n=1, cap=64):
        c = self.x.setdefault(key, Counter())
        if val in c or len(c) < cap:
            c[val] += n

    def touch(self, ts):
        if ts is not None:
            self.first = ts if self.first is None else self.first
            self.last = ts

    def count_once(self, seen):
        """One packet counts once per conversation, whichever dissectors / field handlers it reaches."""
        if id(self) not in seen:
            seen.add(id(self))
            self.packets += 1
            return True
        return False

    def ev(self, **kw):
        d = {"protocol": self.proto, "client": self.client, "server": self.server,
             "port": f"{self.transport}/{self.port}"}
        d.update(kw)
        return d


class Ctx:
    __slots__ = ("an", "transport", "src", "sport", "dst", "dport", "payload", "ts", "req", "seen")

    def conv(self, proto, client_is_src=None):
        cs = self.req if client_is_src is None else client_is_src
        if cs:
            c = self.an.conv(proto, self.transport, self.src, self.dst, self.dport, self.ts)
        else:
            c = self.an.conv(proto, self.transport, self.dst, self.src, self.sport, self.ts)
        c.count_once(self.seen)
        return c


def _ip4s(b):
    return f"{b[0]}.{b[1]}.{b[2]}.{b[3]}"


def _u16(b, i, e=">"):
    return struct.unpack(e + "H", b[i:i + 2])[0]


# ── Modbus/TCP ────────────────────────────────────────────────────────────────────────────────────────────────
MB_FC = {1: "read_coils", 2: "read_discrete_inputs", 3: "read_holding_registers", 4: "read_input_registers",
         5: "write_single_coil", 6: "write_single_register", 7: "read_exception_status", 8: "diagnostics",
         11: "get_comm_event_counter", 12: "get_comm_event_log", 15: "write_multiple_coils",
         16: "write_multiple_registers", 17: "report_server_id", 20: "read_file_record", 21: "write_file_record",
         22: "mask_write_register", 23: "read_write_multiple_registers", 24: "read_fifo_queue",
         43: "encapsulated_interface_transport"}
MB_WRITES = {5, 6, 15, 16, 21, 22, 23}


def d_modbus(ctx):
    c = ctx.conv("modbus")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 8 and n < 64:
        _tid, pid, ln = struct.unpack(">HHH", p[off:off + 6])
        if pid != 0 or ln < 2 or ln > 254:
            c.cnt("anomalies", "invalid MBAP header")
            break
        unit, fc = p[off + 6], p[off + 7]
        pdu = p[off + 7:off + 6 + ln]
        if fc & 0x80:
            c.op("exception:" + MB_FC.get(fc & 0x7F, f"fc{fc & 0x7F}"))
            if len(pdu) >= 2:
                c.cnt("exception_codes", pdu[1])
        elif ctx.req:
            c.op(MB_FC.get(fc, f"fc{fc}"))
            c.setadd("unit_ids", unit)
            if fc in (3, 4) and len(pdu) >= 5:
                pend = c.x.setdefault("mb_pending", {})
                if len(pend) < 4096:
                    pend[_tid] = _u16(pdu, 1)
            if fc in (6, 16) and len(pdu) >= 3:
                ctx.an.modbus_write(c.server, unit, _u16(pdu, 1), 1 if fc == 6 else
                                    (_u16(pdu, 3) if len(pdu) >= 5 else 1))
            if fc in MB_WRITES:
                c.cnt("writes", MB_FC[fc])
            elif fc == 8 and len(pdu) >= 3:
                c.cnt("diagnostics", _u16(pdu, 1))
            elif fc == 43 and len(pdu) >= 2 and pdu[1] == 14:
                c.cnt("device_identification", 1)
        else:
            c.cnt("responses", MB_FC.get(fc, f"fc{fc}"))
            if fc in (3, 4) and len(pdu) >= 2:
                start = c.x.get("mb_pending", {}).pop(_tid, None)
                cnt = min(pdu[1], len(pdu) - 2) // 2
                if start is not None and cnt:
                    ctx.an.modbus_registers(c.server, unit, start,
                                            [_u16(pdu, 2 + 2 * k) for k in range(cnt)])
        off += 6 + ln
        n += 1


# ── S7comm ────────────────────────────────────────────────────────────────────────────────────────────────────
S7_FN = {0x00: "cpu_services", 0x04: "read_var", 0x05: "write_var", 0x1A: "request_download",
         0x1B: "download_block", 0x1C: "download_ended", 0x1D: "start_upload", 0x1E: "upload", 0x1F: "end_upload",
         0x28: "plc_control", 0x29: "plc_stop", 0xF0: "setup_communication"}
S7_UD_GROUP = {1: "programmer_commands", 2: "cyclic_data", 3: "block_functions", 4: "cpu_functions",
               5: "security", 6: "pbc_bsend", 7: "time_functions", 0xF: "nc_programming"}
_PI = re.compile(rb"P_PROGRAM|_INSE|_DELE|_GARB|_MODU|_N_[A-Z_]{1,16}")


def d_s7(ctx):
    c = ctx.conv("s7comm")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 7 and n < 32:
        if p[off] != 3:
            c.cnt("anomalies", "not TPKT")
            break
        tl = _u16(p, off + 2)
        if tl < 7:
            break
        t = p[off + 4:off + tl]
        if len(t) < 2:
            break
        li, typ = t[0], t[1] & 0xF0
        if typ == 0xE0:
            c.op("cotp_connect_request")
        elif typ == 0xD0:
            c.op("cotp_connect_confirm")
        elif typ == 0xF0:
            s = t[1 + li:]
            if s[:1] == b"\x72":
                c.op("s7comm_plus")
            elif s[:1] == b"\x32" and len(s) >= 10:
                rosctr, plen = s[1], _u16(s, 6)
                hdr = 12 if rosctr in (2, 3) else 10
                par = s[hdr:hdr + plen]
                if rosctr == 1 and par:
                    name = S7_FN.get(par[0], f"function_0x{par[0]:02X}")
                    c.op(name)
                    if par[0] == 0x28:
                        m = _PI.search(par)
                        if m:
                            c.cnt("pi_services", m.group(0).decode())
                elif rosctr == 3 and par:
                    c.op("ack:" + S7_FN.get(par[0], f"function_0x{par[0]:02X}"))
                    if len(s) >= 12 and (s[10] or s[11]):
                        c.cnt("errors", f"0x{s[10]:02X}{s[11]:02X}")
                elif rosctr == 7 and len(par) >= 7:
                    tg = par[5]
                    grp = S7_UD_GROUP.get(tg & 0x0F, f"group_{tg & 0x0F}")
                    if (tg >> 4) == 4:
                        c.op("userdata:" + grp)
                        if (tg & 0x0F) == 5 and par[6] == 1:
                            c.cnt("password", 1)
                elif rosctr == 2:
                    c.op("ack")
        off += tl
        n += 1


# ── EtherNet/IP + CIP ─────────────────────────────────────────────────────────────────────────────────────────
ENIP_CMD = {0x0000: "NOP", 0x0004: "ListServices", 0x0063: "ListIdentity", 0x0064: "ListInterfaces",
            0x0065: "RegisterSession", 0x0066: "UnRegisterSession", 0x006F: "SendRRData", 0x0070: "SendUnitData",
            0x0072: "IndicateStatus", 0x0073: "Cancel"}
CIP_SVC = {0x01: "Get_Attributes_All", 0x02: "Set_Attributes_All", 0x03: "Get_Attribute_List",
           0x04: "Set_Attribute_List", 0x05: "Reset", 0x06: "Start", 0x07: "Stop", 0x08: "Create", 0x09: "Delete",
           0x0A: "Multiple_Service_Packet", 0x0D: "Apply_Attributes", 0x0E: "Get_Attribute_Single",
           0x10: "Set_Attribute_Single", 0x11: "Find_Next_Object_Instance", 0x15: "Restore", 0x16: "Save",
           0x18: "Get_Member", 0x19: "Set_Member", 0x4B: "Execute_PCCC", 0x4C: "Read_Tag", 0x4D: "Write_Tag",
           0x4E: "Read_Modify_Write_Tag", 0x52: "Read_Tag_Fragmented", 0x53: "Write_Tag_Fragmented"}
CIP_CM = {0x54: "Forward_Open", 0x5B: "Large_Forward_Open", 0x4E: "Forward_Close", 0x52: "Unconnected_Send"}
CIP_WRITES = {"Set_Attributes_All", "Set_Attribute_List", "Set_Attribute_Single", "Set_Member", "Write_Tag",
              "Write_Tag_Fragmented", "Read_Modify_Write_Tag", "Create", "Delete", "Apply_Attributes", "Restore"}
CIP_DISRUPT = {"Reset", "Stop", "Start"}


def _cip(c, msg, depth=0):
    if len(msg) < 2 or depth > 2:
        return
    svc = msg[0]
    if svc & 0x80:
        if len(msg) >= 3 and msg[2]:
            c.cnt("cip_errors", f"0x{msg[2]:02X}")
        return
    words = msg[1]
    path = msg[2:2 + 2 * words]
    cls, tag, i = None, None, 0
    while i < len(path):
        seg = path[i]
        if seg == 0x20 and i + 1 < len(path):
            cls, i = path[i + 1], i + 2
        elif seg == 0x21 and i + 3 < len(path):
            cls, i = _u16(path, i + 2, "<"), i + 4
        elif seg == 0x91 and i + 1 < len(path):
            ln = path[i + 1]
            tag = tag or _txt(path[i + 2:i + 2 + ln], 64)
            i += 2 + ln + (ln & 1)
        elif seg in (0x24, 0x30, 0x28, 0x29, 0x2C):
            i += 2
        elif seg in (0x25, 0x31):
            i += 4
        else:
            break
    if cls == 0x06 and svc in CIP_CM:
        name = CIP_CM[svc]
    else:
        name = CIP_SVC.get(svc, f"service_0x{svc:02X}")
    c.op("cip:" + name)
    if tag and name in ("Read_Tag", "Write_Tag", "Read_Tag_Fragmented", "Write_Tag_Fragmented", "Read_Modify_Write_Tag"):
        c.setadd("tags", tag, 32)
    if name in CIP_WRITES:
        c.cnt("writes", name)
    if name in CIP_DISRUPT:
        c.cnt("disruptive", name)
    data = msg[2 + 2 * words:]
    if name == "Unconnected_Send" and len(data) >= 4:
        size = _u16(data, 2, "<")
        _cip(c, data[4:4 + size], depth + 1)
    elif name == "Multiple_Service_Packet" and len(data) >= 2:
        cnt = min(_u16(data, 0, "<"), 32)
        offs = [_u16(data, 2 + 2 * k, "<") for k in range(cnt) if 4 + 2 * k <= len(data)]
        for k, o in enumerate(offs):
            end = offs[k + 1] if k + 1 < len(offs) else len(data)
            _cip(c, data[o:end], depth + 1)


def _enip_identity(c, an, item):
    if len(item) < 33:
        return
    vendor, dtype, pcode = struct.unpack("<HHH", item[18:24])
    rev = f"{item[24]}.{item[25]}"
    serial = struct.unpack("<I", item[28:32])[0]
    nl = item[32]
    ident = {"host": c.server, "vendor_id": vendor, "device_type": dtype, "product_code": pcode, "revision": rev,
             "serial": f"0x{serial:08X}", "product_name": _txt(item[33:33 + nl], 64)}
    if len(an.identities) < 50 and ident not in an.identities:
        an.identities.append(ident)


def d_enip(ctx):
    if ctx.transport == "udp" and 2222 in (ctx.sport, ctx.dport):
        ctx.conv("enip-io").op("implicit_io")
        return
    c = ctx.conv("enip")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 24 and n < 32:
        cmd, ln = struct.unpack("<HH", p[off:off + 4])
        if cmd not in ENIP_CMD:
            c.cnt("anomalies", "unknown encapsulation command")
            break
        body = p[off + 24:off + 24 + ln]
        if ctx.req:
            c.op(ENIP_CMD[cmd])
        if cmd in (0x6F, 0x70, 0x63, 0x04, 0x64) and len(body) >= (8 if cmd in (0x6F, 0x70) else 2):
            i = 6 if cmd in (0x6F, 0x70) else 0
            count = min(_u16(body, i, "<"), 16)
            i += 2
            for _ in range(count):
                if i + 4 > len(body):
                    break
                ityp, ilen = struct.unpack("<HH", body[i:i + 4])
                item = body[i + 4:i + 4 + ilen]
                if ityp == 0xB2 and ctx.req:
                    _cip(c, item)
                elif ityp == 0xB1 and ctx.req and len(item) > 2:
                    _cip(c, item[2:])
                elif ityp in (0xB1, 0xB2) and not ctx.req:
                    m = item[2:] if ityp == 0xB1 else item
                    if len(m) >= 3 and m[0] & 0x80 and m[2]:
                        c.cnt("cip_errors", f"0x{m[2]:02X}")
                elif ityp == 0x0C and not ctx.req:
                    _enip_identity(c, ctx.an, item)
                i += 4 + ilen
        off += 24 + ln
        n += 1


# ── BACnet/IP ─────────────────────────────────────────────────────────────────────────────────────────────────
BAC_CONF = {0: "AcknowledgeAlarm", 1: "ConfirmedCOVNotification", 2: "ConfirmedEventNotification",
            5: "SubscribeCOV", 6: "AtomicReadFile", 7: "AtomicWriteFile", 8: "AddListElement",
            9: "RemoveListElement", 10: "CreateObject", 11: "DeleteObject", 12: "ReadProperty",
            14: "ReadPropertyMultiple", 15: "WriteProperty", 16: "WritePropertyMultiple",
            17: "DeviceCommunicationControl", 18: "ConfirmedPrivateTransfer", 19: "ConfirmedTextMessage",
            20: "ReinitializeDevice", 26: "ReadRange", 28: "SubscribeCOVProperty"}
BAC_UNCONF = {0: "I-Am", 1: "I-Have", 2: "UnconfirmedCOVNotification", 3: "UnconfirmedEventNotification",
              4: "UnconfirmedPrivateTransfer", 5: "UnconfirmedTextMessage", 6: "TimeSynchronization", 7: "Who-Has",
              8: "Who-Is", 9: "UTCTimeSynchronization", 10: "WriteGroup"}


def d_bacnet(ctx):
    p = ctx.payload
    if len(p) < 6 or p[0] != 0x81:
        return
    fn, blen = p[1], _u16(p, 2)
    i = {0x0A: 4, 0x0B: 4, 0x04: 10, 0x09: 4}.get(fn)
    if i is None:
        ctx.conv("bacnet", True).op(f"bvlc_0x{fn:02X}")
        return
    n = p[i:min(blen, len(p))]
    if len(n) < 2 or n[0] != 1:
        return
    ctrl, j = n[1], 2
    if ctrl & 0x20:
        if j + 3 > len(n):
            return
        j += 3 + n[j + 2]
    if ctrl & 0x08:
        if j + 3 > len(n):
            return
        j += 3 + n[j + 2]
    if ctrl & 0x20:
        j += 1
    if ctrl & 0x80:
        ctx.conv("bacnet", True).op("network_layer_message")
        return
    a = n[j:]
    if not a:
        return
    t = a[0] >> 4
    if t == 0 and len(a) >= 4:
        k = 5 if a[0] & 0x08 else 3
        if len(a) > k:
            c = ctx.conv("bacnet", True)
            svc = BAC_CONF.get(a[k], f"confirmed_{a[k]}")
            c.op(svc)
    elif t == 1 and len(a) >= 2:
        svc = BAC_UNCONF.get(a[1], f"unconfirmed_{a[1]}")
        c = ctx.conv("bacnet", True)
        c.op(svc)
        if svc == "I-Am" and len(a) >= 7 and a[2] == 0xC4:
            oid = struct.unpack(">I", a[3:7])[0]
            if len(ctx.an.bacnet_devices) < 200:
                ctx.an.bacnet_devices.add((ctx.src, oid & 0x3FFFFF))
    elif t in (2, 3, 5) and len(a) >= 3:
        k = 2 if t != 3 else (4 if a[0] & 0x08 else 2)
        if len(a) > k:
            c = ctx.conv("bacnet", False)
            c.cnt("responses", {2: "SimpleACK", 3: "ComplexACK", 5: "Error"}[t] + ":" +
                  BAC_CONF.get(a[k], str(a[k])))
    elif t in (6, 7):
        ctx.conv("bacnet", False).cnt("responses", "Reject" if t == 6 else "Abort")


# ── DNP3 ──────────────────────────────────────────────────────────────────────────────────────────────────────
DNP_FC = {0: "confirm", 1: "read", 2: "write", 3: "select", 4: "operate", 5: "direct_operate",
          6: "direct_operate_no_ack", 7: "immediate_freeze", 8: "immediate_freeze_no_ack", 9: "freeze_clear",
          10: "freeze_clear_no_ack", 13: "cold_restart", 14: "warm_restart", 15: "initialize_data",
          16: "initialize_application", 17: "start_application", 18: "stop_application", 20: "enable_unsolicited",
          21: "disable_unsolicited", 22: "assign_class", 23: "delay_measure", 24: "record_current_time",
          25: "open_file", 26: "close_file", 27: "delete_file", 28: "get_file_info", 29: "authenticate_file",
          30: "abort_file", 32: "authenticate_request", 33: "authenticate_request_no_ack", 129: "response",
          130: "unsolicited_response", 131: "authenticate_response"}


def d_dnp3(ctx):
    c = ctx.conv("dnp3")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 10 and n < 32:
        if p[off] != 0x05 or p[off + 1] != 0x64:
            c.cnt("anomalies", "bad link start")
            break
        ln = p[off + 2]
        if ln < 5:
            break
        dst, src = struct.unpack("<HH", p[off + 4:off + 8])
        c.setadd("link_addresses", src)
        c.setadd("link_addresses", dst)
        ud = ln - 5
        if ud >= 3:
            blk = p[off + 10:off + 10 + min(16, ud)]
            if len(blk) >= 3 and blk[0] & 0x40:
                fc = blk[2]
                c.op(DNP_FC.get(fc, f"fc_{fc}"))
        off += 10 + ud + 2 * ((ud + 15) // 16)
        n += 1


# ── IEC 60870-5-104 ───────────────────────────────────────────────────────────────────────────────────────────
IEC_CMD = {45: "C_SC_NA_1", 46: "C_DC_NA_1", 47: "C_RC_NA_1", 48: "C_SE_NA_1", 49: "C_SE_NB_1", 50: "C_SE_NC_1",
           51: "C_BO_NA_1", 58: "C_SC_TA_1", 59: "C_DC_TA_1", 60: "C_RC_TA_1", 61: "C_SE_TA_1", 62: "C_SE_TB_1",
           63: "C_SE_TC_1", 64: "C_BO_TA_1"}
IEC_SYS = {100: "C_IC_NA_1", 101: "C_CI_NA_1", 102: "C_RD_NA_1", 103: "C_CS_NA_1", 104: "C_TS_NA_1",
           105: "C_RP_NA_1", 106: "C_CD_NA_1", 107: "C_TS_TA_1", 110: "P_ME_NA_1", 111: "P_ME_NB_1",
           112: "P_ME_NC_1", 113: "P_AC_NA_1", 120: "F_FR_NA_1", 122: "F_SC_NA_1", 125: "F_SG_NA_1"}
IEC_U = {0x07: "STARTDT_act", 0x0B: "STARTDT_con", 0x13: "STOPDT_act", 0x23: "STOPDT_con", 0x43: "TESTFR_act",
         0x83: "TESTFR_con"}


def d_iec104(ctx):
    c = ctx.conv("iec104")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 6 and n < 64:
        if p[off] != 0x68:
            c.cnt("anomalies", "bad start byte")
            break
        ln = p[off + 1]
        if ln < 4:
            break
        c1 = p[off + 2]
        if c1 & 1 == 0:
            a = p[off + 6:off + 2 + ln]
            if len(a) >= 3:
                typ, cot = a[0], a[2] & 0x3F
                if typ in IEC_CMD or typ in IEC_SYS:
                    name = IEC_CMD.get(typ) or IEC_SYS[typ]
                    c.op(name + (":act" if cot == 6 else ":deact" if cot == 8 else f":cot{cot}"))
                    if typ in IEC_CMD and cot == 6:
                        c.cnt("commands", name)
                    if len(a) >= 6:
                        c.setadd("common_addresses", _u16(a, 4, "<"))
                elif 81 <= typ <= 91:
                    c.op("secure_auth_asdu")
                elif typ < 45:
                    c.op("monitoring_data")
                else:
                    c.op(f"type_{typ}")
        elif c1 & 3 == 1:
            c.op("S_frame")
        else:
            c.op(IEC_U.get(c1, "U_frame"))
        off += 2 + ln
        n += 1


# ── OPC UA binary ─────────────────────────────────────────────────────────────────────────────────────────────
def _ua_str(b, i):
    if i + 4 > len(b):
        return None, len(b)
    n = struct.unpack("<i", b[i:i + 4])[0]
    if n < 0:
        return None, i + 4
    return b[i + 4:i + 4 + min(n, 1024)], i + 4 + n


def d_opcua(ctx):
    c = ctx.conv("opcua")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 8 and n < 32:
        mt, ct = p[off:off + 3], p[off + 3:off + 4]
        size = struct.unpack("<I", p[off + 4:off + 8])[0]
        if mt not in (b"HEL", b"ACK", b"OPN", b"MSG", b"CLO", b"ERR", b"RHE") or ct not in (b"F", b"C", b"A") \
                or size < 8 or size > MAX_BLOCK:
            c.cnt("anomalies", "bad message header")
            break
        body = p[off + 8:off + size]
        c.op(mt.decode())
        if mt == b"OPN" and len(body) >= 8:
            uri, j = _ua_str(body, 4)
            if uri is not None:
                c.cnt("security_policies", _txt(uri, 120))
            cert, _ = _ua_str(body, j)
            c.cnt("sender_certificate", "present" if cert else "absent")
        elif mt == b"HEL" and len(body) >= 24:
            url, _ = _ua_str(body, 20)
            if url:
                c.setadd("endpoints", _txt(url, 120), 10)
        elif mt == b"ERR" and len(body) >= 4:
            c.cnt("errors", f"0x{struct.unpack('<I', body[:4])[0]:08X}")
        off += size
        n += 1


# ── MQTT ──────────────────────────────────────────────────────────────────────────────────────────────────────
def _mq_str(b, i):
    if i + 2 > len(b):
        raise ValueError("short")
    n = _u16(b, i)
    if i + 2 + n > len(b):
        raise ValueError("short")
    return b[i + 2:i + 2 + n], i + 2 + n


def _varint(b, i):
    v, mul = 0, 1
    for k in range(4):
        if i + k >= len(b):
            raise ValueError("short varint")
        x = b[i + k]
        v += (x & 0x7F) * mul
        if not x & 0x80:
            return v, i + k + 1
        mul *= 128
    raise ValueError("varint too long")


def _mqtt_connect(c, v):
    name, i = _mq_str(v, 0)
    level, flags = v[i], v[i + 1]
    i += 4
    if level == 5:
        pl, i = _varint(v, i)
        i += pl
    cid, i = _mq_str(v, i)
    if flags & 0x04:
        if level == 5:
            pl, i = _varint(v, i)
            i += pl
        _wt, i = _mq_str(v, i)
        _wp, i = _mq_str(v, i)
    info = {"protocol": _txt(name, 8), "level": level, "client_id": _txt(cid, 64), "username": None,
            "password_length": None}
    if flags & 0x80:
        user, i = _mq_str(v, i)
        info["username"] = _mask(user)
    if flags & 0x40:
        pw, i = _mq_str(v, i)
        info["password_length"] = len(pw)             # never the value
    mqtt_connect_record(c, info, flags & 0xC0)


def mqtt_connect_record(c, info, credentials):
    """CONNECT facts (username masked, password by length only) -> conversation keys read by o_mqtt."""
    lst = c.x.setdefault("connects", [])
    if len(lst) < 10:
        lst.append(info)
    c.cnt("auth", "credentials" if credentials else "anonymous")


def mqtt_publish(an, c, tp):
    c.cnt("topics", tp, cap=200)
    if tp in an.mqtt_topics or len(an.mqtt_topics) < 500:
        an.mqtt_topics[tp] += 1
    if tp.startswith("spBv1.0/"):
        parts = tp.split("/")
        c.cnt("sparkplug", parts[2] if len(parts) > 2 else "?")


def d_mqtt(ctx):
    c = ctx.conv("mqtt")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 2 and n < 64:
        t = p[off] >> 4
        try:
            rl, i = _varint(p, off + 1)
        except ValueError:
            break
        v = p[i:i + rl]
        if t == 0 or (len(v) < rl and t != 3):
            if t == 0:
                c.cnt("anomalies", "reserved packet type")
            if len(v) < rl and t in (1, 8):
                c.cnt("anomalies", "packet split across segments (not reassembled)")
            break
        try:
            if t == 1:
                c.op("CONNECT")
                _mqtt_connect(c, v)
            elif t == 2:
                c.op("CONNACK")
                if len(v) >= 2:
                    c.cnt("connack", v[1])
            elif t == 3:
                c.op("PUBLISH")
                topic, _ = _mq_str(v, 0)
                mqtt_publish(ctx.an, c, _txt(topic, 120))
            elif t == 8:
                c.op("SUBSCRIBE")
                j = 2
                while j < len(v):
                    f, j = _mq_str(v, j)
                    j += 1
                    c.cnt("subscriptions", _txt(f, 120))
            else:
                c.op({4: "PUBACK", 5: "PUBREC", 6: "PUBREL", 7: "PUBCOMP", 9: "SUBACK", 10: "UNSUBSCRIBE",
                      11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT", 15: "AUTH"}[t])
        except (ValueError, IndexError):
            c.cnt("anomalies", "malformed packet")
        off = i + rl
        n += 1


# ── HTTP ──────────────────────────────────────────────────────────────────────────────────────────────────────
_HTTP_REQ = re.compile(rb"(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) (\S{1,2048}) HTTP/1\.[01]\r?\n")
_HTTP_RESP = re.compile(rb"HTTP/1\.[01] (\d{3})")


def d_http(ctx):
    p = ctx.payload[:16384]
    m = _HTTP_REQ.match(p)
    if m:
        c = ctx.conv("http")
        c.op(m.group(1).decode())
        path = m.group(2).split(b"?", 1)
        c.cnt("paths", _txt(path[0], 120), cap=100)
        if len(path) > 1:
            c.cnt("query_strings", 1)
        end = p.find(b"\r\n\r\n")
        head = p[m.end():end if end >= 0 else len(p)]
        for line in head.split(b"\n")[:100]:
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"authorization":
                scheme = v.strip().split(b" ", 1)[0][:20]
                c.cnt("authorization", _txt(scheme, 20).lower() or "?")
        return
    m = _HTTP_RESP.match(p)
    if m:
        ctx.conv("http").cnt("status", m.group(1).decode())


# ── KNXnet/IP ─────────────────────────────────────────────────────────────────────────────────────────────────
KNX_SVC = {0x0201: "SEARCH_REQUEST", 0x0202: "SEARCH_RESPONSE", 0x0203: "DESCRIPTION_REQUEST",
           0x0204: "DESCRIPTION_RESPONSE", 0x0205: "CONNECT_REQUEST", 0x0206: "CONNECT_RESPONSE",
           0x0207: "CONNECTIONSTATE_REQUEST", 0x0208: "CONNECTIONSTATE_RESPONSE", 0x0209: "DISCONNECT_REQUEST",
           0x020A: "DISCONNECT_RESPONSE", 0x020B: "SEARCH_REQUEST_EXT", 0x020C: "SEARCH_RESPONSE_EXT",
           0x0310: "DEVICE_CONFIGURATION_REQUEST", 0x0311: "DEVICE_CONFIGURATION_ACK", 0x0420: "TUNNELING_REQUEST",
           0x0421: "TUNNELING_ACK", 0x0530: "ROUTING_INDICATION", 0x0531: "ROUTING_LOST_MESSAGE",
           0x0950: "SECURE_WRAPPER", 0x0951: "SESSION_REQUEST", 0x0952: "SESSION_RESPONSE",
           0x0953: "SESSION_AUTHENTICATE", 0x0954: "SESSION_STATUS", 0x0955: "TIMER_NOTIFY"}


def d_knx(ctx):
    p = ctx.payload
    if len(p) < 6 or p[0] != 0x06 or p[1] not in (0x10, 0x20):
        return
    st = _u16(p, 2)
    c = ctx.conv("knxnetip")
    c.op(KNX_SVC.get(st, f"service_0x{st:04X}"))
    cemi = None
    if st == 0x0420 and len(p) >= 10:
        cemi = p[6 + p[6]:]
    elif st == 0x0530:
        cemi = p[6:]
    if cemi and len(cemi) >= 2 and cemi[0] in (0x11, 0x29, 0x2E):
        j = 2 + cemi[1]
        if j + 9 <= len(cemi):                      # ctrl1 ctrl2 src(2) dst(2) len tpci apci
            apci = ((cemi[j + 7] & 0x03) << 8 | cemi[j + 8]) & 0x3C0
            name = {0x000: "GroupValueRead", 0x040: "GroupValueResponse", 0x080: "GroupValueWrite"}.get(apci)
            if name:
                c.op(name)


# ── CoAP ──────────────────────────────────────────────────────────────────────────────────────────────────────
COAP_M = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH", 7: "iPATCH"}


def d_coap(ctx):
    p = ctx.payload
    if len(p) < 4 or p[0] >> 6 != 1:
        return
    tkl, code = p[0] & 0x0F, p[1]
    if tkl > 8:
        return
    cls, det = code >> 5, code & 0x1F
    if cls == 0 and det in COAP_M:
        c = ctx.conv("coap")
        c.op(COAP_M[det])
        i, opt, segs, query = 4 + tkl, 0, [], False
        while i < len(p) and p[i] != 0xFF and len(segs) < 16:
            dl, ol = p[i] >> 4, p[i] & 0x0F
            i += 1
            if dl == 13:
                dl, i = p[i] + 13 if i < len(p) else 0, i + 1
            elif dl == 14:
                dl, i = (_u16(p, i) + 269) if i + 2 <= len(p) else 0, i + 2
            if ol == 13:
                ol, i = p[i] + 13 if i < len(p) else 0, i + 1
            elif ol == 14:
                ol, i = (_u16(p, i) + 269) if i + 2 <= len(p) else 0, i + 2
            if dl == 15 or ol == 15:
                break
            opt += dl
            if opt == 11:
                segs.append(_txt(p[i:i + ol], 40))
            elif opt == 15:
                query = True
            i += ol
        path = "/" + "/".join(segs)
        c.cnt("paths", f"{COAP_M[det]} {path}", cap=100)
        if query:
            c.cnt("query_strings", 1)
    elif cls in (2, 4, 5):
        ctx.conv("coap").cnt("responses", f"{cls}.{det:02d}")


# ── DoIP (ISO 13400-2) ───────────────────────────────────────────────────────────────────────────────────────
DOIP_TYPES = {0x0000: "generic_nack", 0x0001: "vehicle_identification_request", 0x0002: "vehicle_id_request_eid",
              0x0003: "vehicle_id_request_vin", 0x0004: "vehicle_announcement", 0x0005: "routing_activation_request",
              0x0006: "routing_activation_response", 0x0007: "alive_check_request", 0x0008: "alive_check_response",
              0x4001: "entity_status_request", 0x4002: "entity_status_response",
              0x4003: "power_mode_request", 0x4004: "power_mode_response", 0x8001: "diagnostic_message",
              0x8002: "diagnostic_ack", 0x8003: "diagnostic_nack"}

DOIP_ACTIVATION = {0: "default", 1: "WWH-OBD", 0xE0: "central_security"}


def doip_message(an, c, typ, body, req):
    name = DOIP_TYPES.get(typ, f"type_0x{typ:04X}")
    c.op(name)
    if typ == 0x0005 and len(body) >= 3:
        c.cnt("activation_types", DOIP_ACTIVATION.get(body[2], f"0x{body[2]:02X}"))
    elif typ == 0x0006 and len(body) >= 5:
        c.cnt("activation_responses", f"0x{body[4]:02X}")
    elif typ == 0x0004 and len(body) >= 17:
        c.cnt("announcements", 1)
    elif typ == 0x8001 and len(body) >= 5:
        sa, ta = _u16(body, 0), _u16(body, 2)
        c.setadd("logical_addresses", f"0x{sa:04X}")
        c.setadd("logical_addresses", f"0x{ta:04X}")
        an.doip_uds.uds_payload(f"doip:0x{ta:04X}" if req else f"doip:0x{sa:04X}", body[4:], True)


def d_doip(ctx):
    c = ctx.conv("doip")
    p, off, n = ctx.payload, 0, 0
    while len(p) - off >= 8 and n < 32:
        ver, inv, typ, ln = struct.unpack(">BBHI", p[off:off + 8])
        if ver ^ inv != 0xFF:
            c.cnt("anomalies", "bad protocol version")
            break
        doip_message(ctx.an, c, typ, p[off + 8:off + 8 + min(ln, 65536)], ctx.req)
        off += 8 + ln
        n += 1


# ── PROFINET DCP (layer 2) ───────────────────────────────────────────────────────────────────────────────────
DCP_SVC = {3: "Get", 4: "Set", 5: "Identify", 6: "Hello"}


def dcp_block_walk(an, c, blocks, service, src_mac):
    i, k, dev = 0, 0, {}
    while i + 4 <= len(blocks) and k < 32:
        opt, sub, ln = blocks[i], blocks[i + 1], _u16(blocks, i + 2)
        data = blocks[i + 4:i + 4 + ln]
        if service in ("Identify", "Get") and len(data) >= 2:
            val = data[2:]                                 # BlockInfo first in responses
            if (opt, sub) == (2, 2):
                dev["name_of_station"] = _txt(val, 64)
            elif (opt, sub) == (2, 1):
                dev["type_of_station"] = _txt(val, 64)
            elif (opt, sub) == (2, 3) and len(val) >= 4:
                dev["vendor_id"], dev["device_id"] = f"0x{_u16(val, 0):04X}", f"0x{_u16(val, 2):04X}"
            elif (opt, sub) == (1, 2) and len(val) >= 4:
                dev["ip"] = _ip4s(val[:4])
        elif service == "Set":
            c.cnt("set_options", {(2, 2): "name_of_station", (1, 2): "ip_parameters", (5, 6): "reset_to_factory",
                                  (5, 5): "factory_reset", (5, 4): "response", (5, 1): "start_transaction",
                                  (5, 2): "end_transaction", (5, 3): "signal"}.get((opt, sub), f"{opt}.{sub}"))
        i += 4 + ln + (ln & 1)
        k += 1
    if dev and len(an.pn_devices) < 100:
        dev["mac"] = src_mac
        if dev not in an.pn_devices:
            an.pn_devices.append(dev)


def d_pn_dcp(an, b, src_mac, dst_mac, ts):
    if len(b) < 12:
        return
    fid = _u16(b, 0)
    if fid not in (0xFEFC, 0xFEFD, 0xFEFE, 0xFEFF):
        an.ethertypes["PROFINET"] += 1
        return
    sid, stype = b[2], b[3]
    svc = DCP_SVC.get(sid, f"service_{sid}")
    req = stype == 0
    c = an.conv("pn_dcp", "eth", src_mac if req else dst_mac, dst_mac if req else src_mac, 0, ts)
    c.packets += 1
    c.op(svc + (":request" if req else ":response"))
    ln = _u16(b, 10)
    dcp_block_walk(an, c, b[12:12 + ln], svc if not req or svc == "Set" else "", src_mac)


# ── EtherCAT (layer 2) ───────────────────────────────────────────────────────────────────────────────────────
ECAT_CMD = {0: "NOP", 1: "APRD", 2: "APWR", 3: "APRW", 4: "FPRD", 5: "FPWR", 6: "FPRW", 7: "BRD", 8: "BWR",
            9: "BRW", 10: "LRD", 11: "LWR", 12: "LRW", 13: "ARMW", 14: "FRMW"}
ECAT_FOE = {1: "read_request", 2: "write_request", 3: "data", 4: "ack", 5: "error", 6: "busy"}
ECAT_MBX = {0: "error", 1: "AoE", 2: "EoE", 3: "CoE", 4: "FoE", 5: "SoE", 15: "VoE"}


def d_ecat(an, b, src_mac, dst_mac, ts):
    if len(b) < 2:
        return
    hdr = struct.unpack("<H", b[:2])[0]
    if (hdr >> 12) != 1:
        return
    c = an.conv("ethercat", "eth", src_mac, dst_mac, 0, ts)
    c.packets += 1
    i, k = 2, 0
    while i + 10 <= len(b) and k < 64:
        cmd, ado = b[i], _u16(b, i + 4, "<")
        lf = _u16(b, i + 6, "<")
        ln = lf & 0x7FF
        name = ECAT_CMD.get(cmd, f"cmd_{cmd}")
        c.op(name)
        data = b[i + 10:i + 10 + ln]
        if name in ("FPWR", "FPRD", "APWR") and 0x1000 <= ado < 0x2000 and len(data) >= 6:
            mtype = ECAT_MBX.get(data[5] & 0x0F)
            if mtype and any(data[6:]):
                c.cnt("mailbox", f"{name}:{mtype}")
                if mtype == "FoE" and len(data) >= 7:
                    c.cnt("foe", ECAT_FOE.get(data[6], f"op_{data[6]}"))
        i += 12 + ln
        k += 1
        if not lf & 0x8000:
            break


# ── WebSocket + OCPP-J (plain ws://) ─────────────────────────────────────────────────────────────────────────
_WS_PROTO = re.compile(rb"(?im)^sec-websocket-protocol:[ \t]*([^\r\n]{1,200})")
WS_OPCODES = {1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong", 0: "continuation"}
_WS_UPGRADE = re.compile(rb"(?im)^upgrade:[ \t]*websocket")


def ws_frames(p, cap=64):
    """Yield (opcode, masked, payload bytes) of the complete WebSocket frames at the start of a segment."""
    off, n = 0, 0
    while len(p) - off >= 2 and n < cap:
        b0, b1 = p[off], p[off + 1]
        op, masked, ln, i = b0 & 0x0F, bool(b1 & 0x80), b1 & 0x7F, off + 2
        if ln == 126:
            if i + 2 > len(p):
                return
            ln, i = _u16(p, i), i + 2
        elif ln == 127:
            if i + 8 > len(p):
                return
            ln, i = struct.unpack(">Q", p[i:i + 8])[0], i + 8
        key = b""
        if masked:
            key, i = p[i:i + 4], i + 4
        if ln > MAX_CAPLEN or i + ln > len(p) or len(key) != (4 if masked else 0):
            return                                          # split across segments (not reassembled)
        data = p[i:i + ln]
        if masked:
            data = bytes(x ^ key[k & 3] for k, x in enumerate(data))
        yield op, masked, data
        off, n = i + ln, n + 1


def ocpp_ws_text(an, c, text):
    st = c.x.get("ocpp")
    if st is None:
        st = c.x["ocpp"] = OcppStats()
    for v in ocpp_frames_in_text(text):
        st.frame(v)


# ── dispatch tables ───────────────────────────────────────────────────────────────────────────────────────────
TCP_PORTS = {502: "modbus", 102: "s7comm", 44818: "enip", 20000: "dnp3", 2404: "iec104", 4840: "opcua",
             1883: "mqtt", 80: "http", 8080: "http", 13400: "doip"}
UDP_PORTS = {47808: "bacnet", 44818: "enip", 2222: "enip", 3671: "knxnetip", 5683: "coap", 20000: "dnp3",
             13400: "doip"}
DISSECT = {"modbus": d_modbus, "s7comm": d_s7, "enip": d_enip, "dnp3": d_dnp3, "iec104": d_iec104,
           "opcua": d_opcua, "mqtt": d_mqtt, "http": d_http, "bacnet": d_bacnet, "knxnetip": d_knx, "coap": d_coap,
           "doip": d_doip}
INDUSTRIAL = {"modbus", "s7comm", "enip", "enip-io", "dnp3", "iec104", "opcua", "bacnet", "knxnetip", "mqtt", "coap",
              "doip", "pn_dcp", "ethercat", "ocpp", "goose", "sv", "mms", "pn_io", "someip", "dlms", "j1939",
              "canopen", "zigbee", "ble", "lorawan", "rtps"}


class PcapAnalyser:
    def __init__(self, rep):
        self.rep = rep
        self.packets = self.bytes = self.malformed = self.fragments = 0
        self.first = self.last = None
        self.linktypes, self.ethertypes, self.transports, self.unclassified = Counter(), Counter(), Counter(), Counter()
        self.convs = {}
        self.conv_overflow = 0
        self.can = CanStats()
        self.wpan = Counter()
        self.identities = []
        self.bacnet_devices = set()
        self.mqtt_topics = Counter()
        self.unsupported_lt = Counter()
        self.doip_uds = CanStats()
        self.pn_devices = []
        self.sunspec_regs = {}            # (server, unit) -> {address: value}
        self.sunspec_writes = {}          # (server, unit) -> [(address, count)]
        self.ws_flows = {}                # (client, server, port) -> Conv of an OCPP WebSocket
        self.macs = ("", "")
        self.engine = "builtin"

    # ── Modbus register capture (SunSpec map reconstruction)
    def modbus_registers(self, server, unit, start, regs):
        m = self.sunspec_regs.get((server, unit))
        if m is None:
            if len(self.sunspec_regs) >= 256:
                return
            m = self.sunspec_regs[(server, unit)] = {}
        for k, v in enumerate(regs[:125]):
            if len(m) < 65536:
                m[(start + k) & 0xFFFF] = v

    def modbus_write(self, server, unit, start, count):
        w = self.sunspec_writes.setdefault((server, unit), []) if len(self.sunspec_writes) < 256 else None
        if w is not None and len(w) < 512:
            w.append((start, max(1, min(count, 125))))

    def sunspec_finish(self, rep):
        out = []
        for (server, unit), m in sorted(self.sunspec_regs.items(), key=lambda kv: str(kv[0])):
            base = next((a for a in sorted(m) if m.get(a) == SUNSPEC_MARK[0] and m.get(a + 1) == SUNSPEC_MARK[1]),
                        None)
            if base is None:
                continue
            regs = [m.get(a) for a in range(base, min(base + 20000, 65536))]
            models, common, complete = sunspec_chain(regs, 2)
            if not models:
                continue
            writes = []
            for addr, cnt in self.sunspec_writes.get((server, unit), []):
                for mm in models:
                    a0 = base + mm["register_offset"]
                    if mm["id"] in SUNSPEC_CONTROLS and a0 <= addr + cnt - 1 and addr <= a0 + mm["length"] - 1:
                        writes.append({"address": addr, "registers": cnt, "model": mm["id"], "name": mm["name"]})
            out.append({"server": server, "unit_id": unit, "base_address": base, "chain_complete": complete,
                        "models": [{"id": x["id"], "name": x["name"]} for x in models][:60], "common": common})
            sunspec_observations(rep, models, common, {"protocol": "modbus", "server": server, "unit_id": unit,
                                                       "source": "registers read in the capture"}, writes)
        return out

    def conv(self, proto, transport, client, server, port, ts):
        k = (proto, transport, client, server, port)
        c = self.convs.get(k)
        if c is None:
            if len(self.convs) >= MAX_CONVERSATIONS_TRACKED:
                self.conv_overflow += 1
                k = (proto, transport, "*", "*", port)
                c = self.convs.get(k)
            if c is None:
                c = self.convs[k] = Conv(proto, transport, k[2], k[3], port)
        c.touch(ts)
        return c

    def stamp(self, ts):
        if ts is not None:
            self.first = ts if self.first is None else min(self.first, ts)
            self.last = ts if self.last is None else max(self.last, ts)

    # ── link layer
    def packet(self, ts, lt, data):
        self.packets += 1
        self.bytes += len(data)
        self.stamp(ts)
        self.linktypes[LINKTYPES.get(lt, f"linktype_{lt}")] += 1
        if lt == 1:
            if len(data) < 14:
                raise ValueError("short ethernet")
            self.macs = (":".join(f"{x:02x}" for x in data[6:12]), ":".join(f"{x:02x}" for x in data[0:6]))
            self.ethertype(_u16(data, 12), data[14:], ts)
        elif lt == 101:
            v = data[0] >> 4 if data else 0
            if v == 4:
                self.ip4(data, ts)
            elif v == 6:
                self.ip6(data, ts)
            else:
                raise ValueError("raw packet is neither IPv4 nor IPv6")
        elif lt == 228:
            self.ip4(data, ts)
        elif lt == 229:
            self.ip6(data, ts)
        elif lt == 113:
            if len(data) < 16:
                raise ValueError("short SLL")
            self.ethertype(_u16(data, 14), data[16:], ts, le_can=True)
        elif lt == 276:
            if len(data) < 20:
                raise ValueError("short SLL2")
            self.ethertype(_u16(data, 0), data[20:], ts, le_can=True)
        elif lt == 227:
            self.socketcan(data, ts, ">")
        elif lt in (195, 230):
            self.ieee802154(data)
        else:
            self.unsupported_lt[lt] += 1

    def ethertype(self, et, b, ts, le_can=False, depth=0):
        if et in (0x8100, 0x88A8, 0x9100) and depth < 3:
            if len(b) < 4:
                raise ValueError("short VLAN tag")
            self.ethertypes["802.1Q VLAN"] += 1
            return self.ethertype(_u16(b, 2), b[4:], ts, le_can, depth + 1)
        if et == 0x0800:
            self.ip4(b, ts)
        elif et == 0x86DD:
            self.ip6(b, ts)
        elif et in (0x000C, 0x000D) and le_can:
            self.socketcan(b, ts, "<")
        elif et == 0x8892:
            self.ethertypes["PROFINET"] += 1
            d_pn_dcp(self, b, self.macs[0], self.macs[1], ts)
        elif et == 0x88A4:
            self.ethertypes["EtherCAT"] += 1
            d_ecat(self, b, self.macs[0], self.macs[1], ts)
        elif len(self.ethertypes) < 256 or ETHERTYPES.get(et, f"0x{et:04X}") in self.ethertypes:
            self.ethertypes[ETHERTYPES.get(et, f"0x{et:04X}")] += 1

    def ip4(self, b, ts):
        if len(b) < 20 or b[0] >> 4 != 4:
            raise ValueError("bad IPv4")
        ihl = (b[0] & 0x0F) * 4
        tot = _u16(b, 2)
        if ihl < 20 or tot < ihl:
            raise ValueError("bad IPv4 lengths")
        if _u16(b, 6) & 0x1FFF:
            self.fragments += 1
            return
        self.transport(b[9], _ip4s(b[12:16]), _ip4s(b[16:20]), b[ihl:min(tot, len(b))], ts)

    def ip6(self, b, ts):
        if len(b) < 40 or b[0] >> 4 != 6:
            raise ValueError("bad IPv6")
        plen, nh = _u16(b, 4), b[6]
        src = ipaddress.IPv6Address(bytes(b[8:24])).compressed
        dst = ipaddress.IPv6Address(bytes(b[24:40])).compressed
        p = b[40:40 + plen]
        for _ in range(8):
            if nh in (0, 43, 60) and len(p) >= 8:
                nh, p = p[0], p[(p[1] + 1) * 8:]
            elif nh == 51 and len(p) >= 8:
                nh, p = p[0], p[(p[1] + 2) * 4:]
            elif nh == 44 and len(p) >= 8:
                if _u16(p, 2) & 0xFFF8:
                    self.fragments += 1
                    return
                nh, p = p[0], p[8:]
            else:
                break
        self.transport(nh, src, dst, p, ts)

    def transport(self, proto, src, dst, p, ts):
        if proto == 6:
            if len(p) < 20:
                raise ValueError("short TCP")
            off = (p[12] >> 4) * 4
            if off < 20:
                raise ValueError("bad TCP offset")
            self.transports["tcp"] += 1
            self.app("tcp", src, _u16(p, 0), dst, _u16(p, 2), p[off:], ts, TCP_PORTS)
        elif proto == 17:
            if len(p) < 8:
                raise ValueError("short UDP")
            ul = _u16(p, 4)
            self.transports["udp"] += 1
            self.app("udp", src, _u16(p, 0), dst, _u16(p, 2), p[8:ul] if ul >= 8 else p[8:], ts, UDP_PORTS)
        else:
            self.transports[IP_PROTOS.get(proto, f"ip_{proto}")] += 1

    def websocket(self, src, sport, dst, dport, payload, ts):
        """OCPP-J over plain WebSocket on any TCP port: the HTTP Upgrade announcing an ocpp* subprotocol registers
        the flow; later segments of the flow are WebSocket frames (client frames are masked). True = consumed."""
        c = self.ws_flows.get((src, dst, dport)) or self.ws_flows.get((dst, src, sport))
        if c is None:
            if payload[:4] != b"GET " or not _WS_UPGRADE.search(payload[:8192]):
                return False
            m = _WS_PROTO.search(payload[:8192])
            protos = [x.strip().decode("latin-1")[:20] for x in m.group(1).split(b",")] if m else []
            ocpp = [x for x in protos if x.lower().startswith("ocpp")]
            if not ocpp or len(self.ws_flows) >= 4096:
                return False
            c = self.conv("ocpp", "tcp", src, dst, dport, ts)
            c.packets += 1
            for x in ocpp:
                c.setadd("subprotocols", x, 8)
            c.op("websocket_upgrade")
            self.ws_flows[(src, dst, dport)] = c
            return False                                   # the HTTP request is still counted by the http dissector
        c.touch(ts)
        c.packets += 1
        if payload[:9] in (b"HTTP/1.1 ", b"HTTP/1.0 "):
            c.op("handshake_response:" + _txt(payload[9:12], 3))
            m = _WS_PROTO.search(payload[:8192])
            if m:
                c.setadd("negotiated", _txt(m.group(1), 20), 4)
            return True
        for op, masked, data in ws_frames(payload):
            c.op(WS_OPCODES.get(op, f"op_{op}"))
            if op == 1:
                ocpp_ws_text(self, c, data.decode("utf-8", "replace"))
        return True

    def app(self, transport, src, sport, dst, dport, payload, ts, table):
        if transport == "tcp" and payload and (self.ws_flows or payload[:4] == b"GET "):
            if self.websocket(src, sport, dst, dport, payload, ts):
                return
        if dport in table:
            proto, req = table[dport], True
        elif sport in table:
            proto, req = table[sport], False
        else:
            if payload:
                k = f"{transport}/{min(sport, dport)}"
                if k in self.unclassified or len(self.unclassified) < 2000:
                    self.unclassified[k] += 1
            return
        if not payload:
            return
        ctx = Ctx()
        ctx.an, ctx.transport, ctx.src, ctx.sport, ctx.dst, ctx.dport = self, transport, src, sport, dst, dport
        ctx.payload, ctx.ts, ctx.req, ctx.seen = payload, ts, req, set()
        DISSECT[proto](ctx)

    def socketcan(self, b, ts, e):
        if len(b) < 8:
            raise ValueError("short SocketCAN")
        raw = struct.unpack(e + "I", b[:4])[0]
        ln, fdf = b[4], b[5]
        ext, rtr, err = bool(raw & 0x80000000), bool(raw & 0x40000000), bool(raw & 0x20000000)
        cid = raw & (0x1FFFFFFF if ext else 0x7FF)
        self.can.frame(ts, cid, ext, b[8:8 + min(ln, 64)], None, rtr, err, ln > 8 or bool(fdf & 0x04))

    def ieee802154(self, b):
        if len(b) < 3:
            raise ValueError("short 802.15.4")
        fc = struct.unpack("<H", b[:2])[0]
        t = {0: "beacon", 1: "data", 2: "ack", 3: "mac_command", 5: "multipurpose", 6: "fragment"}.get(fc & 7, "other")
        self.wpan[t] += 1
        if fc & 0x08:
            self.wpan["security_enabled"] += 1
            if t == "data":
                self.wpan["data_secured"] += 1
        self.wpan["frame_version_" + str((fc >> 12) & 3)] += 1

    # ── result
    def finish(self):
        rep = self.rep
        by_proto = {}
        for c in self.convs.values():
            by_proto.setdefault(c.proto, []).append(c)
        protocols = {}
        for proto, cs in sorted(by_proto.items()):
            ops = Counter()
            for c in cs:
                ops.update(c.ops)
            protocols[proto] = {"conversations": len(cs), "packets": sum(c.packets for c in cs),
                                "operations": _top(ops, 40)}
            if proto in OBSERVE:
                OBSERVE[proto](rep, cs)
        conv_list = sorted(self.convs.values(), key=lambda c: (-c.packets, c.proto, c.client, c.server))
        listed = []
        for c in conv_list[:MAX_CONVERSATIONS_LISTED]:
            listed.append({"protocol": c.proto, "transport": c.transport, "client": c.client, "server": c.server,
                           "port": c.port, "packets": c.packets, "first_ts": c.first, "last_ts": c.last,
                           "operations": _top(c.ops, 20)})
        if self.can.frames:
            self.can.observations(rep)
        if self.doip_uds.uds_req or self.doip_uds.uds_pos or self.doip_uds.uds_neg:
            self.doip_uds.observations(rep)
        sunspec = self.sunspec_finish(rep)
        if self.wpan:
            data = self.wpan.get("data", 0)
            unsec = data - self.wpan.get("data_secured", 0)
            if unsec:
                rep.observe("ieee802154-unsecured-data", "medium", "IEEE 802.15.4 data frames without MAC security",
                            "Security Enabled bit clear: payloads (Zigbee / 6LoWPAN / Thread) are protected only if "
                            "an upper layer (NWK / APS / DTLS) does it.",
                            {"data_frames": data, "unsecured": unsec, "unsecured_share": round(unsec / data, 3)})
        goose = self.ethertypes.get("IEC 61850 GOOSE", 0) + self.ethertypes.get("IEC 61850 SV", 0)
        if goose:
            rep.observe("iec61850-l2", "info", "IEC 61850 GOOSE / Sampled Values frames",
                        "Layer-2 multicast protection messages; only identified (IEC 62351-6 authentication not "
                        "verified).", {"frames": goose})
        if self.unsupported_lt:
            rep.error("unsupported link types: " + ", ".join(str(k) for k in self.unsupported_lt))
        if self.conv_overflow:
            rep.error(f"conversation table full: {self.conv_overflow} packet(s) aggregated under '*'")
        dissected = INDUSTRIAL & set(by_proto) or self.can.frames or self.wpan
        rep.level = "decoded" if dissected or by_proto else "metadata"
        s = {"packets": self.packets, "captured_bytes": self.bytes, "first_ts": self.first, "last_ts": self.last,
             "duration_s": round(self.last - self.first, 6) if self.first is not None else None,
             "linktypes": dict(self.linktypes), "malformed_packets": self.malformed,
             "ip_fragments_skipped": self.fragments, "transports": dict(self.transports),
             "ethertypes": _top(self.ethertypes, 20), "protocols": protocols,
             "conversations_total": len(self.convs), "conversations": listed,
             "unclassified_ports": _top(self.unclassified, 15),
             "limits": ("header-level dissection per TCP segment / UDP datagram, no TCP reassembly (a PDU split "
                        "across segments is missed, retransmissions are counted twice); passive evidence of what "
                        "the capture window shows: « not observed » is not « absent »")}
        if self.can.frames:
            s["can"] = self.can.summary()
        if self.wpan:
            s["ieee802154"] = dict(self.wpan)
        if self.identities:
            s["enip_identities"] = self.identities
        if self.bacnet_devices:
            s["bacnet_devices"] = [{"host": h, "device_instance": d} for h, d in sorted(self.bacnet_devices)][:50]
        if self.mqtt_topics:
            s["mqtt_topics"] = _top(self.mqtt_topics, 30)
        if self.doip_uds.uds_req or self.doip_uds.uds_pos or self.doip_uds.uds_neg:
            s["doip_uds"] = self.doip_uds.summary().get("uds", {})
        if self.pn_devices:
            s["profinet_devices"] = self.pn_devices[:50]
        if sunspec:
            s["sunspec"] = sunspec
        ocpp = [c for c in self.convs.values() if c.proto == "ocpp" and c.x.get("ocpp")]
        if ocpp:
            s["ocpp"] = [dict(c.ev(subprotocols=sorted(c.x.get("subprotocols", ()))), **c.x["ocpp"].summary())
                         for c in ocpp[:10]]
        s["engine"] = self.engine
        for proto, cs in by_proto.items():
            if proto == "opcua":
                s["opcua_security_policies"] = _top(sum((Counter(c.x.get("security_policies", {})) for c in cs),
                                                        Counter()), 10)
            if proto == "http":
                s["http_paths"] = _top(sum((Counter(c.x.get("paths", {})) for c in cs), Counter()), 20)
        rep.summary = s


def analyse_pcap(rep, fh):
    head = fh.read(4)
    if len(head) < 4:
        raise Refused("empty or too short for a capture file")
    an = PcapAnalyser(rep)
    if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        fmt, it = "pcap", iter_pcap(fh, head, rep)
    elif head == b"\x0a\x0d\x0d\x0a":
        rest = fh.read(4)
        fmt, it = "pcapng", iter_pcapng(fh, head + rest, rep)
    else:
        raise Refused("not a pcap / pcapng file (bad magic)")
    for ts, lt, data in it:
        if an.packets >= MAX_PACKETS:
            rep.truncated = True
            rep.error(f"packet cap reached ({MAX_PACKETS}): the rest of the capture is not analysed")
            break
        try:
            an.packet(ts, lt, data)
        except (ValueError, IndexError, struct.error, KeyError, TypeError):
            an.malformed += 1
    an.finish()
    rep.summary = {"format": fmt, **rep.summary}
