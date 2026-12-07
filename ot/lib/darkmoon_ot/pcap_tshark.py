"""pcap engine "tshark" (wrapped): argv-only subprocess, closed field list, EK rows -> the same
conversation model as the built-in dissectors; tshark-only protocols and summaries."""
import hashlib
import json
import os
import re
import struct
from collections import Counter

from .core import _mask, _txt, Refused, Report
from .ocpp import _OCPP_FRAME
from .pcap_builtin import (_PI, BAC_CONF, BAC_UNCONF, CIP_CM, CIP_DISRUPT, CIP_SVC, CIP_WRITES, COAP_M, DCP_SVC,
    DNP_FC, DOIP_ACTIVATION, DOIP_TYPES, ECAT_CMD, ECAT_FOE, ECAT_MBX, ENIP_CMD, ETHERTYPES, IEC_CMD, IEC_SYS,
    IP_PROTOS, iter_pcap, iter_pcapng, KNX_SVC, MAX_PACKETS, MB_FC, MB_WRITES, mqtt_connect_record, mqtt_publish,
    ocpp_ws_text, PcapAnalyser, S7_FN, S7_UD_GROUP, WS_OPCODES)


# ════════════════════════════════════════════════ pcap engine: tshark (wrapped) ═══════════════════════════════
# When tshark (Wireshark) is installed, it dissects the capture (maintained dissectors, TCP reassembly, CRC / FCS
# checks) and ot-offline keeps what it owns: the closed list of fields read, the rules -> observations / severity,
# and the masking of secrets. tshark runs with an argv list (never a shell), -n (no name resolution), an empty
# environment (no personal Lua / plugins / preferences: HOME=/nonexistent), a packet cap and a deadline. Only the
# fields below are requested (-T ek -e ...): a field that could carry a secret (MQTT username, HTTP Authorization,
# OCPP payloads) is reduced here to a scheme / length / mask and never echoed raw. Without tshark, or when it fails,
# the built-in stdlib dissector (pcap_builtin) is used (summary.engine says which one ran).
TSHARK_PATHS = ("/usr/bin/tshark", "/usr/local/bin/tshark")
TSHARK_TIMEOUT = 100            # wall clock; the built-in engine still fits in the ot_assess 180 s sandbox after it
TSHARK_PACKET_BUDGET = 120_000  # ~3 000 packets/s with the full field list: beyond, tshark reads only the first
                                # packets and the built-in engine covers the whole capture (results merged)
TSHARK_ONLY = ("goose-", "mms-", "pnio-", "someip-", "dlms-", "ble-", "lorawan-", "zigbee-", "rtps-")
TSHARK_ONLY_SUMMARY = ("goose_publishers", "zigbee", "ble", "ble_device_names", "lorawan", "rtps")
TSHARK_LINE_CAP = 4 * 1024 * 1024
TSHARK_FIELDS = (
    "frame.time_epoch", "frame.len", "frame.protocols", "eth.src", "eth.dst", "eth.type", "ip.src", "ip.dst",
    "ip.proto", "ipv6.src", "ipv6.dst", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "data.data",
    # Modbus/TCP
    "mbtcp.trans_id", "mbtcp.unit_id", "modbus.func_code", "modbus.exception_code", "modbus.reference_num",
    "modbus.word_cnt", "modbus.regval_uint16", "modbus.diagnostic_code", "modbus.mei",
    # S7comm / COTP
    "cotp.type", "s7comm.header.rosctr", "s7comm.param.func", "s7comm.header.errcls", "s7comm.header.errcod",
    "s7comm.param.userdata.type", "s7comm.param.userdata.funcgroup", "s7comm.param.userdata.subfunc",
    "s7comm.param.pistart.servicename",
    # EtherNet/IP + CIP
    "enip.command", "cip.sc", "cip.class", "cip.symbol", "cip.genstat", "enip.lir.vendor", "enip.lir.devtype",
    "enip.lir.prodcode", "enip.lir.revision", "enip.lir.serial", "enip.lir.name",
    # BACnet
    "bvlc.function", "bacnet.control_net", "bacapp.type", "bacapp.confirmed_service", "bacapp.unconfirmed_service",
    "bacapp.instance_number", "bacapp.objectType",
    # DNP3 / IEC 104
    "dnp3.al.func", "dnp3.src", "dnp3.dst", "iec60870_104.type", "iec60870_104.utype", "iec60870_asdu.typeid",
    "iec60870_asdu.causetx", "iec60870_asdu.addr",
    # OPC UA
    "opcua.transport.type", "opcua.transport.endpoint", "opcua.transport.error", "opcua.security.spu",
    "opcua.SecurityPolicyUri",
    "opcua.MessageSecurityMode", "opcua.UserTokenType",
    # MQTT (password: length only, never the value field)
    "mqtt.msgtype", "mqtt.ver", "mqtt.clientid", "mqtt.username", "mqtt.passwd_len", "mqtt.conflag.uname",
    "mqtt.conflag.passwd", "mqtt.conack.val", "mqtt.topic",
    # HTTP / WebSocket (Authorization: scheme only; WebSocket text: OCPP-J frames, values masked by OcppStats)
    "http.request.method", "http.request.uri.path", "http.request.uri.query", "http.response.code",
    "http.authorization", "http.sec_websocket_protocol", "websocket.opcode", "websocket.mask",
    "websocket.payload.text",
    # KNXnet/IP, CoAP
    "knxip.service", "cemi.ac", "coap.code", "coap.opt.uri_path_recon", "coap.opt.uri_path", "coap.opt.uri_query",
    # SocketCAN (payload via data.data, CAN heuristics disabled)
    "can.id", "can.flags.xtd", "can.flags.rtr", "can.flags.err", "can.len",
    # DoIP + UDS
    "doip.type", "doip.activation_type", "doip.response_code", "doip.source_address", "doip.target_address",
    "uds.sid", "uds.reply", "uds.err.sid", "uds.err.code",
    # SOME/IP
    "someip.serviceid", "someip.methodid", "someip.messagetype", "someipsd.entry.type", "someipsd.entry.serviceid",
    # IEC 61850 GOOSE / SV / MMS
    "goose.appid", "goose.gocbRef", "goose.datSet", "goose.goID", "goose.stNum", "goose.sqNum", "goose.simulation",
    "goose.ndsCom", "goose.confRev", "sv.appid", "sv.svID", "mms.confirmedServiceRequest",
    "mms.confirmedServiceResponse", "mms.domainId", "acse.mechanism_name",
    # PROFINET (DCP, IO), EtherCAT
    "pn_dcp.service_id", "pn_dcp.service_type", "pn_dcp.option", "pn_dcp.suboption_device_nameofstation",
    "pn_dcp.suboption_vendor_id", "pn_dcp.suboption_device_id", "pn_dcp.suboption_ip_ip", "dcerpc.opnum",
    "ecat.cmd", "ecat_mailbox.type", "ecat_mailbox.foe_opmode",
    # IEEE 802.15.4 / Zigbee / 6LoWPAN / Thread
    "wpan.frame_type", "wpan.security", "wpan.version", "wpan.fcs_ok", "zbee_nwk.frame_type", "zbee_nwk.security",
    "mle.sec_suite",
    # Bluetooth LE (keys never requested)
    "btle.advertising_header.pdu_type", "btcommon.eir_ad.entry.device_name", "btatt.opcode", "btsmp.opcode",
    "btsmp.sc_flag", "btsmp.mitm_flag", "btsmp.bonding_flags",
    # LoRaWAN
    "lorawan.msgtype", "lorawan.fhdr.devaddr", "lorawan.fhdr.fcnt", "lorawan.join_request.devnonce",
    "lorawan.join_request.deveui",
    # DLMS/COSEM
    "dlms.apdu",
    # DDS / RTPS (ROS 2)
    "rtps.sm.id",
)
# out-of-scope dissectors with a heavy CVE history, disabled to narrow the parsing surface
TSHARK_DISABLED = ("kafka", "openflow", "iscsi", "usb", "usbll", "rpcordma", "nfs", "smb", "smb2", "rpc_netlogon",
                   "kerberos", "ldap", "sip", "sdp", "rtp", "rtcp", "h225", "h245", "gsm_map", "gtp", "diameter",
                   "radius", "ospf", "bgp", "pgsql", "mysql", "tds", "autosar-nm", "xcp", "signal_pdu", "ipdum")
TSHARK_OPTIONS = ("tcp.try_heuristic_first:TRUE", "wpan.802154_fcs_ok:FALSE", "tcp.desegment_tcp_streams:TRUE",
                  "someip.ports.udp:30490-30510", "someip.ports.tcp:30490-30510")
TSHARK_HEURISTICS = ()           # SOME/IP heuristics steal S7 / IEC 104 segments with try_heuristic_first
TS_LINK = {"eth": "ETHERNET", "sll": "LINUX_SLL", "can": "CAN_SOCKETCAN", "canfd": "CAN_SOCKETCAN",
           "wpan": "IEEE802_15_4", "raw": "RAW", "ip": "RAW", "ipv6": "RAW", "nordic_ble": "BLUETOOTH_LE",
           "btle_rf": "BLUETOOTH_LE", "btle": "BLUETOOTH_LE", "loratap": "LORATAP", "wpan-tap": "IEEE802_15_4_TAP"}
MMS_SVC = {0: "status", 1: "getNameList", 2: "identify", 3: "rename", 4: "read", 5: "write",
           6: "getVariableAccessAttributes", 7: "defineNamedVariable", 11: "defineNamedVariableList",
           12: "getNamedVariableListAttributes", 13: "deleteNamedVariableList", 19: "takeControl",
           20: "relinquishControl", 26: "initiateDownloadSequence", 27: "downloadSegment",
           28: "terminateDownloadSequence", 29: "initiateUploadSequence", 30: "uploadSegment",
           31: "terminateUploadSequence", 32: "requestDomainDownload", 33: "requestDomainUpload",
           34: "loadDomainContent", 35: "storeDomainContent", 36: "deleteDomain", 37: "getDomainAttributes",
           38: "createProgramInvocation", 39: "deleteProgramInvocation", 40: "start", 41: "stop", 42: "resume",
           43: "reset", 44: "kill", 45: "getProgramInvocationAttributes", 46: "obtainFile", 72: "fileOpen",
           73: "fileRead", 74: "fileClose", 75: "fileRename", 76: "fileDelete", 77: "fileDirectory"}
PNIO_OP = {0: "Connect", 1: "Release", 2: "Read", 3: "Write", 4: "Control", 5: "ReadImplicit"}
SOMEIP_MT = {0x00: "REQUEST", 0x01: "REQUEST_NO_RETURN", 0x02: "NOTIFICATION", 0x80: "RESPONSE", 0x81: "ERROR",
             0x20: "TP_REQUEST", 0x21: "TP_REQUEST_NO_RETURN", 0x22: "TP_NOTIFICATION", 0xA0: "TP_RESPONSE",
             0xA1: "TP_ERROR"}
DLMS_APDU = {0x60: "AARQ", 0x61: "AARE", 0x62: "RLRQ", 0x63: "RLRE", 0xC0: "get-request", 0xC1: "set-request",
             0xC2: "event-notification", 0xC3: "action-request", 0xC4: "get-response", 0xC5: "set-response",
             0xC7: "action-response", 0xD8: "exception-response", 0x0E: "confirmed-service-error",
             0xC8: "glo-get-request", 0xC9: "glo-set-request", 0xCB: "glo-action-request", 0xCC: "glo-get-response",
             0xD0: "ded-get-request", 0xD1: "ded-set-request", 0xD3: "ded-action-request",
             0xDB: "general-glo-ciphering", 0xDC: "general-ded-ciphering", 0xDD: "general-ciphering",
             0xDF: "general-signing", 0x21: "glo-initiate-request", 0x28: "glo-initiate-response"}
LORA_MT = {"0": "JoinRequest", "1": "JoinAccept", "2": "UnconfirmedDataUp", "3": "UnconfirmedDataDown",
           "4": "ConfirmedDataUp", "5": "ConfirmedDataDown", "6": "RejoinRequest", "7": "Proprietary"}
RTPS_SEC = {0x30: "SEC_BODY", 0x31: "SEC_PREFIX", 0x32: "SEC_POSTFIX", 0x33: "SRTPS_PREFIX", 0x34: "SRTPS_POSTFIX"}


def _ti(v):
    """tshark EK value -> int (decimal or 0x hex), None when not an integer."""
    if isinstance(v, bool):
        return int(v)
    try:
        return int(str(v).strip(), 0)
    except (TypeError, ValueError):
        try:
            return int(float(str(v)))
        except (TypeError, ValueError):
            return None


def _tb(v):
    return str(v).strip().lower() in ("1", "true", "yes")


class _Row:
    __slots__ = ("L", "transport", "src", "sport", "dst", "dport", "ts", "seen", "smac", "dmac", "pset")

    def g(self, f):
        return self.L.get(f, ())

    def g1(self, f):
        v = self.L.get(f)
        return v[0] if v else None

    def ints(self, f):
        return [x for x in (_ti(v) for v in self.L.get(f, ())[:256]) if x is not None]

    def i1(self, f):
        v = self.ints(f)
        return v[0] if v else None


class TsharkAnalyser(PcapAnalyser):
    def __init__(self, rep):
        super().__init__(rep)
        self.engine = "tshark"
        self.zigbee = Counter()
        self.ble = Counter()
        self.ble_names = set()
        self.lora = Counter()
        self.lora_fcnt = {}
        self.lora_nonces = {}
        self.lora_devaddrs = set()
        self.rtps = Counter()
        self.goose_pubs = {}

    # conversation helper (same model as the built-in dissectors: one packet counts once per conversation)
    def tconv(self, r, proto, ports, client_is_src=None):
        if client_is_src is None:
            if r.dport in ports:
                client_is_src = True
            elif r.sport in ports:
                client_is_src = False
            else:
                client_is_src = (r.sport or 0) >= (r.dport or 0)
        if client_is_src:
            c = self.conv(proto, r.transport, r.src, r.dst, r.dport, r.ts)
        else:
            c = self.conv(proto, r.transport, r.dst, r.src, r.sport, r.ts)
        c.count_once(r.seen)
        return c, client_is_src

    def l2conv(self, r, proto, client, server, port=0):
        c = self.conv(proto, "eth", client, server, port, r.ts)
        c.count_once(r.seen)
        return c

    def row(self, L):
        r = _Row()
        r.L = L
        self.packets += 1
        ts = r.g1("frame.time_epoch")
        try:
            r.ts = float(ts) if ts is not None else None
        except ValueError:
            r.ts = None
        self.bytes += _ti(r.g1("frame.len")) or 0
        self.stamp(r.ts)
        protos = str(r.g1("frame.protocols") or "").split(":")[:64]
        r.pset = set(protos)
        self.linktypes[TS_LINK.get(protos[0], _txt(protos[0], 24) or "unknown")] += 1
        if "_ws.malformed" in r.pset:
            self.malformed += 1
        if "vlan" in r.pset:
            self.ethertypes["802.1Q VLAN"] += 1
        ets = r.ints("eth.type")
        if ets and ets[-1] not in (0x0800, 0x86DD, 0x8100, 0x88A8):
            name = ETHERTYPES.get(ets[-1], f"0x{ets[-1]:04X}")
            if len(self.ethertypes) < 256 or name in self.ethertypes:
                self.ethertypes[name] += 1
        r.smac, r.dmac = _txt(r.g1("eth.src") or "", 17), _txt(r.g1("eth.dst") or "", 17)
        r.src = r.g1("ip.src") or r.g1("ipv6.src")
        r.dst = r.g1("ip.dst") or r.g1("ipv6.dst")
        r.src, r.dst = _txt(r.src or "", 45), _txt(r.dst or "", 45)
        r.seen = set()
        if "tcp" in r.pset:
            r.transport, r.sport, r.dport = "tcp", _ti(r.g1("tcp.srcport")), _ti(r.g1("tcp.dstport"))
            self.transports["tcp"] += 1
        elif "udp" in r.pset:
            r.transport, r.sport, r.dport = "udp", _ti(r.g1("udp.srcport")), _ti(r.g1("udp.dstport"))
            self.transports["udp"] += 1
        else:
            r.transport, r.sport, r.dport = None, None, None
            p = _ti(r.g1("ip.proto"))
            if p is not None:
                self.transports[IP_PROTOS.get(p, f"ip_{p}")] += 1
            elif "icmpv6" in r.pset:
                self.transports["icmpv6"] += 1
        handled = False
        for key, fn in TS_HANDLERS:
            if key in r.pset:
                fn(self, r)
                handled = True
        if r.transport and not handled and "data" in r.pset and r.sport is not None and r.dport is not None:
            k = f"{r.transport}/{min(r.sport, r.dport)}"
            if k in self.unclassified or len(self.unclassified) < 2000:
                self.unclassified[k] += 1

    def finish(self):
        super().finish()
        rep, s = self.rep, self.rep.summary
        self.t_finish(rep, s)
        s["engine"] = "tshark"
        s["limits"] = ("dissection by tshark (TCP reassembly, CRC / FCS validation, maintained dissectors), fields read "
                       "from a closed list; passive evidence of the capture window: « not observed » is not "
                       "« absent »; 802.15.4 frames are dissected even with a bad FCS (counted in ieee802154.fcs_bad)")

    # ── protocol-specific summaries / observations that only the tshark engine can produce
    def t_finish(self, rep, s):
        if self.zigbee:
            s["zigbee"] = dict(self.zigbee)
            unsec = self.zigbee.get("nwk_data", 0) - self.zigbee.get("nwk_data_secured", 0)
            if unsec > 0:
                rep.observe("zigbee-nwk-unsecured", "medium", "Zigbee NWK data frames without NWK security",
                            "Network-layer security (network key) is off for these frames: payloads and commands are "
                            "readable and injectable over the air.", {"nwk_data": self.zigbee["nwk_data"],
                                                                      "unsecured": unsec})
        if self.ble:
            s["ble"] = dict(self.ble)
            if self.ble_names:
                s["ble_device_names"] = sorted(self.ble_names)[:30]
            if self.ble.get("pairing_legacy"):
                rep.observe("ble-legacy-pairing", "medium", "Bluetooth LE legacy pairing (no LE Secure Connections)",
                            "Pairing request / response without the SC flag: the TK / STK exchange of LE legacy pairing "
                            "is recoverable from a sniffed pairing (crackle).",
                            {"pairing_pdus": self.ble.get("pairing", 0), "legacy": self.ble["pairing_legacy"]})
            if self.ble.get("pairing_no_mitm"):
                rep.observe("ble-pairing-no-mitm", "medium", "Bluetooth LE pairing without MITM protection",
                            "MITM flag cleared: Just Works pairing, no authentication of the peer.",
                            {"pairing_pdus": self.ble.get("pairing", 0), "no_mitm": self.ble["pairing_no_mitm"]})
            if self.ble.get("att_write"):
                rep.observe("ble-gatt-writes", "low", "Bluetooth LE GATT writes observed",
                            "Characteristic writes (commands / configuration) on the link.",
                            {"writes": self.ble["att_write"]})
        if self.lora:
            s["lorawan"] = dict(self.lora, devaddrs=len(self.lora_devaddrs))
            resets = sum(1 for v in self.lora_fcnt.values() if v[1])
            if resets:
                rep.observe("lorawan-fcnt-reset", "medium", "LoRaWAN frame counter went backwards",
                            "An uplink frame counter decreased for the same DevAddr: ABP device reset (replay window "
                            "reopened) or replayed frames.", {"devaddrs": resets})
            reuse = sum(1 for v in self.lora_nonces.values() if v[1])
            if reuse:
                rep.observe("lorawan-devnonce-reuse", "medium", "LoRaWAN join DevNonce reused",
                            "The same DevNonce was sent twice by a device: join replay is possible if the network "
                            "server does not track nonces.", {"devices": reuse})
        if self.rtps:
            s["rtps"] = dict(self.rtps)
            if self.rtps.get("data") and not self.rtps.get("secured"):
                rep.observe("rtps-unsecured", "medium", "DDS / RTPS data without DDS-Security submessages",
                            "No SEC_* / SRTPS submessage: ROS 2 / DDS samples are neither signed nor encrypted "
                            "(SROS2 not enforced on these topics).", {"data_submessages": self.rtps["data"]})
        if self.goose_pubs:
            s["goose_publishers"] = [dict(v, gocb_ref=k) for k, v in list(self.goose_pubs.items())[:50]]
        if self.wpan.get("fcs_bad"):
            rep.error(f"{self.wpan['fcs_bad']} IEEE 802.15.4 frame(s) with a bad FCS dissected anyway")


# ── tshark field handlers (same conversation model / keys as the built-in dissectors) ─────────────────────────
def t_modbus(an, r):
    c, req = an.tconv(r, "modbus", (502,))
    fcs, excs, units, tids = r.ints("modbus.func_code"), r.ints("modbus.exception_code"), r.ints("mbtcp.unit_id"), \
        r.ints("mbtcp.trans_id")
    refs, cnts = r.ints("modbus.reference_num"), r.ints("modbus.word_cnt")
    for k, fc in enumerate(fcs[:64]):
        unit = units[k] if k < len(units) else (units[0] if units else None)
        tid = tids[k] if k < len(tids) else None
        base = fc & 0x7F
        if fc & 0x80 or (excs and not req):
            c.op("exception:" + MB_FC.get(base, f"fc{base}"))
            for e in excs[:4]:
                c.cnt("exception_codes", e)
            continue
        if req:
            c.op(MB_FC.get(fc, f"fc{fc}"))
            if unit is not None:
                c.setadd("unit_ids", unit)
            ref = refs[k] if k < len(refs) else (refs[0] if refs else None)
            if fc in (3, 4) and ref is not None and tid is not None:
                pend = c.x.setdefault("mb_pending", {})
                if len(pend) < 4096:
                    pend[tid] = ref
            if fc in (6, 16) and ref is not None:
                an.modbus_write(c.server, unit, ref, 1 if fc == 6 else (cnts[0] if cnts else 1))
            if fc in MB_WRITES:
                c.cnt("writes", MB_FC[fc])
            elif fc == 8:
                for d in r.ints("modbus.diagnostic_code")[:4]:
                    c.cnt("diagnostics", d)
            elif fc == 43 and 14 in r.ints("modbus.mei"):
                c.cnt("device_identification", 1)
        else:
            c.cnt("responses", MB_FC.get(fc, f"fc{fc}"))
            if fc in (3, 4):
                regs = r.ints("modbus.regval_uint16")
                start = c.x.get("mb_pending", {}).pop(tid, None) if tid is not None else None
                if start is None and refs:
                    start = refs[0]
                if regs and start is not None:
                    an.modbus_registers(c.server, unit, start, regs[:125])


def _cotp_ops(c, r):
    for t in r.ints("cotp.type")[:8]:
        if t == 0x0E:
            c.op("cotp_connect_request")
        elif t == 0x0D:
            c.op("cotp_connect_confirm")


def t_cotp(an, r):
    if "s7comm" in r.pset or "mms" in r.pset or "pres" in r.pset or "ses" in r.pset:
        return None                                       # handled by t_s7 / t_mms
    if 102 not in (r.sport, r.dport):
        return
    c, req = an.tconv(r, "s7comm", (102,))
    _cotp_ops(c, r)
    d = str(r.g1("data.data") or "")
    if d.replace(":", "")[:2].lower() == "72":
        c.op("s7comm_plus")


def t_s7(an, r):
    c, req = an.tconv(r, "s7comm", (102,))
    _cotp_ops(c, r)
    ros, funcs = r.ints("s7comm.header.rosctr"), r.ints("s7comm.param.func")
    ecls, ecod = r.ints("s7comm.header.errcls"), r.ints("s7comm.header.errcod")
    for k, ro in enumerate(ros[:32]):
        fn = funcs[k] if k < len(funcs) else (funcs[0] if funcs else None)
        if ro == 1 and fn is not None:
            c.op(S7_FN.get(fn, f"function_0x{fn:02X}"))
            if fn == 0x28:
                for sv in r.g("s7comm.param.pistart.servicename")[:4]:
                    m = _PI.search(str(sv).encode("latin-1", "replace"))
                    if m:
                        c.cnt("pi_services", m.group(0).decode())
        elif ro == 3 and fn is not None:
            c.op("ack:" + S7_FN.get(fn, f"function_0x{fn:02X}"))
            e1 = ecls[k] if k < len(ecls) else 0
            e2 = ecod[k] if k < len(ecod) else 0
            if e1 or e2:
                c.cnt("errors", f"0x{e1:02X}{e2:02X}")
        elif ro == 7:
            typ, grp, sub = r.i1("s7comm.param.userdata.type"), r.i1("s7comm.param.userdata.funcgroup"), \
                r.i1("s7comm.param.userdata.subfunc")
            if typ in (1, 4) and grp is not None:           # tshark 4.x reports a request as 1
                c.op("userdata:" + S7_UD_GROUP.get(grp, f"group_{grp}"))
                if grp == 5 and sub == 1:
                    c.cnt("password", 1)
        elif ro == 2:
            c.op("ack")


def t_enip(an, r):
    if r.transport == "udp" and 2222 in (r.sport, r.dport):
        an.tconv(r, "enip-io", (2222,))[0].op("implicit_io")
        return
    c, req = an.tconv(r, "enip", (44818,))
    if req:
        for cmd in r.ints("enip.command")[:32]:
            if cmd in ENIP_CMD:
                c.op(ENIP_CMD[cmd])
            else:
                c.cnt("anomalies", "unknown encapsulation command")
        classes = r.ints("cip.class")
        for k, svc in enumerate(r.ints("cip.sc")[:64]):
            cls = classes[k] if k < len(classes) else None
            name = CIP_CM[svc] if (svc in CIP_CM and (cls == 0x06 or 0x06 in classes)) else \
                CIP_SVC.get(svc, f"service_0x{svc:02X}")
            c.op("cip:" + name)
            if name in CIP_WRITES:
                c.cnt("writes", name)
            if name in CIP_DISRUPT:
                c.cnt("disruptive", name)
        for tag in r.g("cip.symbol")[:8]:
            c.setadd("tags", _txt(tag, 64), 32)
    else:
        for st in r.ints("cip.genstat")[:16]:
            if st:
                c.cnt("cip_errors", f"0x{st:02X}")
        if r.g("enip.lir.vendor"):
            rev = r.g1("enip.lir.revision")
            ident = {"host": c.server, "vendor_id": r.i1("enip.lir.vendor"), "device_type": r.i1("enip.lir.devtype"),
                     "product_code": r.i1("enip.lir.prodcode"), "revision": _txt(rev or "", 16),
                     "serial": f"0x{(r.i1('enip.lir.serial') or 0):08X}", "product_name": _txt(r.g1("enip.lir.name")
                                                                                              or "", 64)}
            if len(an.identities) < 50 and ident not in an.identities:
                an.identities.append(ident)


def t_bacnet(an, r):
    fn = r.i1("bvlc.function")
    if fn is not None and fn not in (0x0A, 0x0B, 0x04, 0x09) and "bacnet" not in r.pset:
        an.tconv(r, "bacnet", (47808,), True)[0].op(f"bvlc_0x{fn:02X}")
        return
    if r.i1("bacnet.control_net") == 1:
        an.tconv(r, "bacnet", (47808,), True)[0].op("network_layer_message")
        return
    t = r.i1("bacapp.type")
    if t == 0:
        svc = r.i1("bacapp.confirmed_service")
        if svc is not None:
            an.tconv(r, "bacnet", (47808,), True)[0].op(BAC_CONF.get(svc, f"confirmed_{svc}"))
    elif t == 1:
        svc = r.i1("bacapp.unconfirmed_service")
        if svc is not None:
            name = BAC_UNCONF.get(svc, f"unconfirmed_{svc}")
            an.tconv(r, "bacnet", (47808,), True)[0].op(name)
            if name == "I-Am":
                inst = r.i1("bacapp.instance_number")
                if inst is not None and len(an.bacnet_devices) < 200:
                    an.bacnet_devices.add((r.src, inst & 0x3FFFFF))
    elif t in (2, 3, 5):
        svc = r.i1("bacapp.confirmed_service")
        an.tconv(r, "bacnet", (47808,), False)[0].cnt(
            "responses", {2: "SimpleACK", 3: "ComplexACK", 5: "Error"}[t] + ":" +
            (BAC_CONF.get(svc, str(svc)) if svc is not None else "?"))
    elif t in (6, 7):
        an.tconv(r, "bacnet", (47808,), False)[0].cnt("responses", "Reject" if t == 6 else "Abort")


def t_dnp3(an, r):
    c, _ = an.tconv(r, "dnp3", (20000,))
    for a in r.ints("dnp3.src")[:4] + r.ints("dnp3.dst")[:4]:
        c.setadd("link_addresses", a)
    for fc in r.ints("dnp3.al.func")[:32]:
        c.op(DNP_FC.get(fc, f"fc_{fc}"))


IEC_U_TS = {0x01: "STARTDT_act", 0x02: "STARTDT_con", 0x04: "STOPDT_act", 0x08: "STOPDT_con", 0x10: "TESTFR_act",
            0x20: "TESTFR_con"}


def t_iec104(an, r):
    c, _ = an.tconv(r, "iec104", (2404,))
    for t in r.ints("iec60870_104.type")[:64]:
        if t == 1:
            c.op("S_frame")
    for u in r.ints("iec60870_104.utype")[:64]:
        c.op(IEC_U_TS.get(u, "U_frame"))
    typs, cots, cas = r.ints("iec60870_asdu.typeid"), r.ints("iec60870_asdu.causetx"), r.ints("iec60870_asdu.addr")
    for k, typ in enumerate(typs[:64]):
        cot = cots[k] if k < len(cots) else 0
        if typ in IEC_CMD or typ in IEC_SYS:
            name = IEC_CMD.get(typ) or IEC_SYS[typ]
            c.op(name + (":act" if cot == 6 else ":deact" if cot == 8 else f":cot{cot}"))
            if typ in IEC_CMD and cot == 6:
                c.cnt("commands", name)
            if k < len(cas):
                c.setadd("common_addresses", cas[k])
        elif 81 <= typ <= 91:
            c.op("secure_auth_asdu")
        elif typ < 45:
            c.op("monitoring_data")
        else:
            c.op(f"type_{typ}")


def t_opcua(an, r):
    c, _ = an.tconv(r, "opcua", (4840,))
    types = [_txt(t, 3) for t in r.g("opcua.transport.type")[:32]]
    for t in types:
        c.op(t)
    pols = [_txt(p, 120) for p in r.g("opcua.SecurityPolicyUri")[:32] if p]
    if "OPN" in types:
        for p in r.g("opcua.security.spu")[:4]:
            c.cnt("security_policies", _txt(p, 120))
        for m in r.ints("opcua.MessageSecurityMode")[:1]:
            c.cnt("security_modes", {1: "None", 2: "Sign", 3: "SignAndEncrypt"}.get(m, str(m)))
    if "MSG" in types:
        for p in pols:
            c.cnt("advertised_policies", p)
        for t in r.ints("opcua.UserTokenType")[:32]:
            c.cnt("advertised_token_types", {0: "Anonymous", 1: "UserName", 2: "Certificate",
                                             3: "IssuedToken"}.get(t, str(t)))
    for ep in r.g("opcua.transport.endpoint")[:2]:
        c.setadd("endpoints", _txt(ep, 120), 10)
    for e in r.ints("opcua.transport.error")[:4]:
        c.cnt("errors", f"0x{e:08X}")


MQTT_T = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC", 6: "PUBREL", 7: "PUBCOMP",
          8: "SUBSCRIBE", 9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP",
          14: "DISCONNECT", 15: "AUTH"}


def t_mqtt(an, r):
    c, _ = an.tconv(r, "mqtt", (1883,))
    types = r.ints("mqtt.msgtype")[:64]
    for t in types:
        c.op(MQTT_T.get(t, f"type_{t}"))
    if 1 in types:
        uflag = any(_tb(v) for v in r.g("mqtt.conflag.uname"))
        pflag = any(_tb(v) for v in r.g("mqtt.conflag.passwd"))
        user = r.g1("mqtt.username")
        info = {"protocol": "MQTT", "level": r.i1("mqtt.ver"), "client_id": _txt(r.g1("mqtt.clientid") or "", 64),
                "username": _mask(user) if (uflag or user is not None) else None,
                "password_length": r.i1("mqtt.passwd_len") if pflag else None}
        mqtt_connect_record(c, info, uflag or pflag)
    for v in r.ints("mqtt.conack.val")[:4]:
        c.cnt("connack", v)
    topics = [_txt(t, 120) for t in r.g("mqtt.topic")[:64]]
    if 3 in types:
        for tp in topics:
            mqtt_publish(an, c, tp)
    elif 8 in types:
        for tp in topics:
            c.cnt("subscriptions", tp)


def t_http(an, r):
    method = r.g1("http.request.method")
    proto = r.g1("http.sec_websocket_protocol")
    if method:
        c, _ = an.tconv(r, "http", (), True)
        c.op(_txt(method, 10))
        path = r.g1("http.request.uri.path")
        c.cnt("paths", _txt(path or "?", 120), cap=100)
        if r.g("http.request.uri.query"):
            c.cnt("query_strings", 1)
        for a in r.g("http.authorization")[:4]:
            c.cnt("authorization", _txt(str(a).strip().split(" ", 1)[0], 20).lower() or "?")
        ocpp = [p.strip() for p in str(proto or "").split(",") if p.strip().lower().startswith("ocpp")]
        if ocpp and len(an.ws_flows) < 4096:
            oc, _ = an.tconv(r, "ocpp", (), True)
            for p in ocpp:
                oc.setadd("subprotocols", _txt(p, 20), 8)
            oc.op("websocket_upgrade")
            an.ws_flows[(r.src, r.dst, r.dport)] = oc
    else:
        code = r.g1("http.response.code")
        if code is not None:
            an.tconv(r, "http", (), False)[0].cnt("status", _txt(code, 3))
            oc = an.ws_flows.get((r.dst, r.src, r.sport))
            if oc is not None:
                oc.op("handshake_response:" + _txt(code, 3))
                if proto:
                    oc.setadd("negotiated", _txt(proto, 20), 4)


def t_websocket(an, r):
    oc = an.ws_flows.get((r.src, r.dst, r.dport)) or an.ws_flows.get((r.dst, r.src, r.sport))
    texts = [str(t) for t in r.g("websocket.payload.text")[:16]]
    if oc is None:
        if not any(_OCPP_FRAME.search(t[:64]) for t in texts) or len(an.ws_flows) >= 4096:
            return
        masked = any(_tb(m) for m in r.g("websocket.mask"))
        oc, _ = an.tconv(r, "ocpp", (), masked)             # the WebSocket client (charging station) masks
        oc.setadd("subprotocols", "unknown (handshake not captured)", 8)
        key = (r.src, r.dst, r.dport) if masked else (r.dst, r.src, r.sport)
        an.ws_flows[key] = oc
    elif oc.count_once(r.seen):
        oc.touch(r.ts)
    for op in r.ints("websocket.opcode")[:16]:
        oc.op(WS_OPCODES.get(op, f"op_{op}"))
    for t in texts:
        ocpp_ws_text(an, oc, t)


KNX_APCI = {0: "GroupValueRead", 1: "GroupValueResponse", 2: "GroupValueWrite"}


def t_knx(an, r):
    c, _ = an.tconv(r, "knxnetip", (3671,))
    for st in r.ints("knxip.service")[:8]:
        c.op(KNX_SVC.get(st, f"service_0x{st:04X}"))
    for ac in r.ints("cemi.ac")[:8]:
        name = KNX_APCI.get(ac if ac < 16 else (ac & 0x3C0) >> 6)
        if name:
            c.op(name)


def t_coap(an, r):
    code = r.i1("coap.code")
    if code is None:
        return
    cls, det = code >> 5, code & 0x1F
    if cls == 0 and det in COAP_M:
        c, _ = an.tconv(r, "coap", (5683,), True)
        c.op(COAP_M[det])
        path = r.g1("coap.opt.uri_path_recon")
        if path is None:
            segs = [_txt(s, 40) for s in r.g("coap.opt.uri_path")[:16]]
            path = "/" + "/".join(segs)
        c.cnt("paths", f"{COAP_M[det]} {_txt(path, 120)}", cap=100)
        if r.g("coap.opt.uri_query"):
            c.cnt("query_strings", 1)
    elif cls in (2, 4, 5):
        an.tconv(r, "coap", (5683,), False)[0].cnt("responses", f"{cls}.{det:02d}")


def t_can(an, r):
    cid = r.i1("can.id")
    if cid is None:
        return
    ext = any(_tb(v) for v in r.g("can.flags.xtd"))
    rtr = any(_tb(v) for v in r.g("can.flags.rtr"))
    err = any(_tb(v) for v in r.g("can.flags.err"))
    raw = str(r.g1("data.data") or "").replace(":", "")
    try:
        data = bytes.fromhex(raw[:256]) if raw else b""
    except ValueError:
        data = b""
    an.can.frame(r.ts, cid & 0x1FFFFFFF, ext, data, None, rtr, err, "canfd" in r.pset)


def t_wpan(an, r):
    t = r.i1("wpan.frame_type")
    name = {0: "beacon", 1: "data", 2: "ack", 3: "mac_command", 5: "multipurpose", 6: "fragment"}.get(t, "other")
    an.wpan[name] += 1
    if any(_tb(v) for v in r.g("wpan.security")):
        an.wpan["security_enabled"] += 1
        if name == "data":
            an.wpan["data_secured"] += 1
    v = r.i1("wpan.version")
    an.wpan["frame_version_" + str(v if v is not None else 0)] += 1
    if r.g("wpan.fcs_ok") and not any(_tb(x) for x in r.g("wpan.fcs_ok")):
        an.wpan["fcs_bad"] += 1
    if "6lowpan" in r.pset:
        an.wpan["6lowpan"] += 1
    if "zbee_nwk" in r.pset:
        an.zigbee["nwk_frames"] += 1
        if r.i1("zbee_nwk.frame_type") == 0:
            an.zigbee["nwk_data"] += 1
            if any(_tb(x) for x in r.g("zbee_nwk.security")):
                an.zigbee["nwk_data_secured"] += 1
    if "mle" in r.pset:
        an.zigbee["thread_mle"] += 1
        if r.i1("mle.sec_suite") == 255:
            an.zigbee["thread_mle_unsecured"] += 1


def t_doip(an, r):
    c, req = an.tconv(r, "doip", (13400,))
    types = r.ints("doip.type")
    for t in types[:16]:
        c.op(DOIP_TYPES.get(t, f"type_0x{t:04X}"))
    for a in r.ints("doip.activation_type")[:2]:
        c.cnt("activation_types", DOIP_ACTIVATION.get(a, f"0x{a:02X}"))
    for rc in r.ints("doip.response_code")[:2]:
        c.cnt("activation_responses", f"0x{rc:02X}")
    if 0x8001 in types:
        sa, ta = r.i1("doip.source_address"), r.i1("doip.target_address")
        for x in (sa, ta):
            if x is not None:
                c.setadd("logical_addresses", f"0x{x:04X}")
        es, ec = r.i1("uds.err.sid"), r.i1("uds.err.code")
        sid, reply = r.i1("uds.sid"), r.i1("uds.reply")
        if es is not None and ec is not None:
            p = bytes([0x7F, es & 0xFF, ec & 0xFF])
        elif sid is not None:
            p = bytes([(sid | (0x40 if reply else 0)) & 0xFF])
        else:
            p = b""
        ecu = f"doip:0x{(ta if req else sa) or 0:04X}"
        an.doip_uds.uds_payload(ecu, p, True)


def t_someip(an, r):
    c, req = an.tconv(r, "someip", (30490, 30501, 30509))
    svcs, mths, mts = r.ints("someip.serviceid"), r.ints("someip.methodid"), r.ints("someip.messagetype")
    for k, svc in enumerate(svcs[:16]):
        mt = mts[k] if k < len(mts) else None
        c.op(SOMEIP_MT.get(mt, f"type_{mt}"))
        c.setadd("services", f"0x{svc:04X}.0x{(mths[k] if k < len(mths) else 0):04X}", 64)
    for e in r.ints("someipsd.entry.type")[:16]:
        c.cnt("sd_entries", {0: "FindService", 1: "OfferService", 6: "Subscribe", 7: "SubscribeAck"}.get(e, str(e)))


def t_goose(an, r):
    appid = r.i1("goose.appid") or 0
    c = an.l2conv(r, "goose", r.smac, r.dmac, appid)
    ref = _txt(r.g1("goose.gocbRef") or "?", 120)
    c.op("goose")
    c.setadd("gocb_refs", ref, 64)
    if any(_tb(v) for v in r.g("goose.simulation")):
        c.cnt("simulation", 1)
    if any(_tb(v) for v in r.g("goose.ndsCom")):
        c.cnt("nds_com", 1)
    st = r.i1("goose.stNum")
    p = an.goose_pubs.get(ref)
    if p is None and len(an.goose_pubs) < 200:
        p = an.goose_pubs[ref] = {"publisher_mac": r.smac, "appid": f"0x{appid:04X}",
                                  "dataset": _txt(r.g1("goose.datSet") or "", 120),
                                  "go_id": _txt(r.g1("goose.goID") or "", 64), "conf_rev": r.i1("goose.confRev"),
                                  "frames": 0, "state_changes": 0, "_st": st}
    if p is not None:
        p["frames"] += 1
        if st is not None and p["_st"] is not None and st != p["_st"]:
            p["state_changes"] += 1
        p["_st"] = st


def t_sv(an, r):
    c = an.l2conv(r, "sv", r.smac, r.dmac, r.i1("sv.appid") or 0)
    c.op("sampled_values")
    for v in r.g("sv.svID")[:4]:
        c.setadd("sv_ids", _txt(v, 64), 32)


def t_mms(an, r):
    c, req = an.tconv(r, "mms", (102,))
    for s in r.ints("mms.confirmedServiceRequest")[:16]:
        c.op(MMS_SVC.get(s, f"service_{s}"))
    for s in r.ints("mms.confirmedServiceResponse")[:16]:
        c.cnt("responses", MMS_SVC.get(s, f"service_{s}"))
    for d in r.g("mms.domainId")[:8]:
        c.setadd("domains", _txt(d, 64), 32)
    if r.g("acse.mechanism_name"):
        c.cnt("acse_authentication", 1)
    if "acse" in r.pset:
        c.cnt("associations", 1)


def t_pn_dcp(an, r):
    sid, stype = r.i1("pn_dcp.service_id"), r.i1("pn_dcp.service_type")
    if sid is None:
        return
    req = stype == 0
    svc = DCP_SVC.get(sid, f"service_{sid}")
    c = an.l2conv(r, "pn_dcp", r.smac if req else r.dmac, r.dmac if req else r.smac)
    c.op(svc + (":request" if req else ":response"))
    if svc == "Set" and req:
        for o in r.ints("pn_dcp.option")[:16]:
            c.cnt("set_options", {1: "ip_parameters", 2: "device_properties", 5: "control"}.get(o, f"option_{o}"))
    if not req and svc in ("Identify", "Get"):
        dev = {"mac": r.smac}
        n = r.g1("pn_dcp.suboption_device_nameofstation")
        if n:
            dev["name_of_station"] = _txt(n, 64)
        v, d = r.i1("pn_dcp.suboption_vendor_id"), r.i1("pn_dcp.suboption_device_id")
        if v is not None:
            dev["vendor_id"] = f"0x{v:04X}"
        if d is not None:
            dev["device_id"] = f"0x{d:04X}"
        ip = r.g1("pn_dcp.suboption_ip_ip")
        if ip:
            dev["ip"] = _txt(ip, 45)
        if len(dev) > 1 and dev not in an.pn_devices and len(an.pn_devices) < 100:
            an.pn_devices.append(dev)


def t_pn_io(an, r):
    c, _ = an.tconv(r, "pn_io", (34964,))
    for op in r.ints("dcerpc.opnum")[:4]:
        c.op(PNIO_OP.get(op, f"opnum_{op}"))


def t_ecat(an, r):
    c = an.l2conv(r, "ethercat", r.smac, r.dmac)
    for cmd in r.ints("ecat.cmd")[:64]:
        c.op(ECAT_CMD.get(cmd, f"cmd_{cmd}"))
    for t in r.ints("ecat_mailbox.type")[:8]:
        c.cnt("mailbox", ECAT_MBX.get(t, str(t)))
    for op in r.ints("ecat_mailbox.foe_opmode")[:8]:
        c.cnt("foe", ECAT_FOE.get(op, f"op_{op}"))


def t_dlms(an, r):
    c, _ = an.tconv(r, "dlms", (4059,))
    for a in r.ints("dlms.apdu")[:8]:
        c.op(DLMS_APDU.get(a, f"apdu_0x{a:02X}"))


def t_ble(an, r):
    if "btle" in r.pset:
        an.ble["frames"] += 1
    for pt in r.ints("btle.advertising_header.pdu_type")[:2]:
        an.ble["adv_pdu_" + str(pt)] += 1
    for n in r.g("btcommon.eir_ad.entry.device_name")[:2]:
        if len(an.ble_names) < 100:
            an.ble_names.add(_txt(n, 40))
    for op in r.ints("btsmp.opcode")[:4]:
        if op in (1, 2):
            an.ble["pairing"] += 1
            if not any(_tb(v) for v in r.g("btsmp.sc_flag")):
                an.ble["pairing_legacy"] += 1
            if not any(_tb(v) for v in r.g("btsmp.mitm_flag")):
                an.ble["pairing_no_mitm"] += 1
    for op in r.ints("btatt.opcode")[:4]:
        if op in (0x12, 0x52, 0xD2, 0x16, 0x18):
            an.ble["att_write"] += 1


def t_lorawan(an, r):
    mt = _txt(r.g1("lorawan.msgtype") or "", 4)
    an.lora[LORA_MT.get(mt, "type_" + mt)] += 1
    addr = r.g1("lorawan.fhdr.devaddr")
    fcnt = r.i1("lorawan.fhdr.fcnt")
    if addr is not None and fcnt is not None and mt in ("2", "4"):
        a = _txt(addr, 16)
        if len(an.lora_devaddrs) < 10000:
            an.lora_devaddrs.add(a)
        prev = an.lora_fcnt.get(a)
        if prev is None:
            if len(an.lora_fcnt) < 10000:
                an.lora_fcnt[a] = [fcnt, False]
        else:
            if fcnt < prev[0]:
                prev[1] = True
            prev[0] = fcnt
    nonce = r.i1("lorawan.join_request.devnonce")
    eui = r.g1("lorawan.join_request.deveui")
    if nonce is not None and eui is not None:
        k = hashlib.sha256(str(eui).encode()).hexdigest()[:16]
        v = an.lora_nonces.get(k)
        if v is None:
            if len(an.lora_nonces) < 10000:
                an.lora_nonces[k] = [{nonce}, False]
        else:
            if nonce in v[0]:
                v[1] = True
            elif len(v[0]) < 4096:
                v[0].add(nonce)


def t_rtps(an, r):
    for sm in r.ints("rtps.sm.id")[:64]:
        if sm in RTPS_SEC:
            an.rtps["secured"] += 1
        elif sm in (0x15, 0x16):
            an.rtps["data"] += 1
        an.rtps["submessages"] += 1


TS_HANDLERS = (("mbtcp", t_modbus), ("s7comm", t_s7), ("cotp", t_cotp), ("enip", t_enip), ("bvlc", t_bacnet),
               ("dnp3", t_dnp3), ("iec60870_104", t_iec104), ("opcua", t_opcua), ("mqtt", t_mqtt),
               ("http", t_http), ("websocket", t_websocket), ("kip", t_knx), ("coap", t_coap), ("can", t_can),
               ("canfd", t_can), ("wpan", t_wpan), ("doip", t_doip), ("someip", t_someip), ("goose", t_goose),
               ("sv", t_sv), ("mms", t_mms), ("pn_dcp", t_pn_dcp), ("pn_io", t_pn_io), ("ecat", t_ecat),
               ("dlms", t_dlms), ("btle", t_ble), ("btsmp", lambda an, r: None if "btle" in r.pset else t_ble(an, r)),
               ("lorawan", t_lorawan), ("rtps", t_rtps))


def find_tshark():
    """tshark from PATH (the sandbox sets /usr/local/bin:/usr/bin:/bin) or /usr/bin/tshark; None when absent."""
    path_dirs = [d for d in os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin").split(":") if d.startswith("/")]
    for cand in tuple(os.path.join(d, "tshark") for d in path_dirs[:16]) + TSHARK_PATHS:
        if cand and os.path.isabs(cand) and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return os.path.realpath(cand)
    return None


def tshark_argv(tshark, path, fields=TSHARK_FIELDS, options=TSHARK_OPTIONS, heuristics=TSHARK_HEURISTICS,
                disabled=TSHARK_DISABLED, count=None):
    argv = [tshark, "-n", "-r", path, "-T", "ek", "-c", str(count or MAX_PACKETS)]
    for o in options:
        argv += ["-o", o]
    for h in heuristics:
        argv += ["--enable-heuristic", h]
    for p in disabled:
        argv += ["--disable-protocol", p]
    for f in fields:
        argv += ["-e", f]
    return argv


_TSHARK_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}


def tshark_version(tshark):
    import subprocess
    try:
        p = subprocess.run([tshark, "-v"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=20, env=dict(_TSHARK_ENV), close_fds=True, shell=False, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(rb"TShark \(Wireshark\) (\d{1,2})\.(\d{1,3})\.(\d{1,3})", p.stdout[:4096])
    return tuple(int(x) for x in m.groups()) if m else None


def tshark_rows(tshark, path, rep, fields=TSHARK_FIELDS, deadline=None, count=None):
    """Run tshark once (argv list, no shell, empty environment) and yield the `layers` dict of each EK record,
    keys mapped back to the requested field names. Unknown fields (older tshark) are dropped and tshark is run
    again once. Raises RuntimeError when tshark cannot produce records."""
    import subprocess
    import threading
    deadline = TSHARK_TIMEOUT if deadline is None else deadline
    keymap = {f.replace(".", "_"): f for f in fields}
    options, heuristics, disabled = TSHARK_OPTIONS, TSHARK_HEURISTICS, TSHARK_DISABLED
    for attempt in range(4):
        argv = tshark_argv(tshark, path, fields, options, heuristics, disabled, count)
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    env=dict(_TSHARK_ENV), close_fds=True, shell=False)
        except OSError as exc:
            raise RuntimeError(f"tshark could not start: {type(exc).__name__}")
        err = bytearray()

        def drain():
            for chunk in iter(lambda: proc.stderr.read(4096), b""):
                if len(err) < 65536:
                    err.extend(chunk)

        t = threading.Thread(target=drain, daemon=True)
        t.start()
        killed = []

        def kill():
            killed.append(True)
            proc.kill()

        timer = threading.Timer(deadline, kill)
        timer.start()
        records = 0
        try:
            for line in proc.stdout:
                if len(line) > TSHARK_LINE_CAP:
                    rep.error("one tshark record exceeded the line cap and was skipped")
                    continue
                if not line.startswith(b'{"timestamp"') and b'"layers"' not in line[:200]:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                layers = obj.get("layers") if isinstance(obj, dict) else None
                if not isinstance(layers, dict):
                    continue
                L = {}
                for k, v in layers.items():
                    f = keymap.get(k)
                    if f is not None:
                        L[f] = v if isinstance(v, list) else [v]
                records += 1
                yield L
        finally:
            timer.cancel()
            try:
                proc.stdout.close()
            except OSError:
                pass
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            t.join(5)
        if killed:
            rep.tshark_incomplete = True
            rep.error(f"tshark deadline ({deadline} s) reached after {records} packet(s)")
        elif records and proc.returncode != 0:
            rep.tshark_incomplete = True                  # CPU / memory limit of the sandbox, crash in a dissector
            rep.error(f"tshark stopped early (exit {proc.returncode}) after {records} packet(s)")
        if records or (proc.returncode == 0 and not killed):
            return
        msg = err.decode("utf-8", "replace")
        # an older / newer tshark may not know a field, protocol, heuristic or preference: drop it and retry
        bad = [ln.strip() for ln in msg.splitlines() if ln.startswith("\t") or ln.startswith("    ")]
        bad = [b for b in bad if b in fields]
        protos = [p for p in re.findall(r"No such protocol ([A-Za-z0-9_.\-]{1,40})", msg) if p in disabled]
        heurs = [h for h in heuristics if h in msg]
        opts = [o for o in options if o.split(":", 1)[0] in msg]
        if bad or protos or heurs or opts:
            fields = tuple(f for f in fields if f not in bad)
            keymap = {f.replace(".", "_"): f for f in fields}
            disabled = tuple(p for p in disabled if p not in protos)
            heuristics = tuple(h for h in heuristics if h not in heurs)
            options = tuple(o for o in options if o not in opts)
            rep.error("tshark options unknown to this version dropped: " + ", ".join((bad + protos + heurs + opts)[:20]))
            continue
        raise RuntimeError(f"tshark failed (exit {proc.returncode}): " + _txt(msg.strip().splitlines()[-1]
                                                                             if msg.strip() else "no output", 160))


def pcap_packet_count(fh):
    """Packets in a pcap / pcapng (record headers only, linear, capped at MAX_PACKETS + 1). None if unreadable."""
    fh.seek(0)
    head = fh.read(4)
    rep = Report("pcap")
    try:
        if head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            it = iter_pcap(fh, head, rep)
        elif head == b"\x0a\x0d\x0d\x0a":
            it = iter_pcapng(fh, head + fh.read(4), rep)
        else:
            return None
        n = 0
        for _ in it:
            n += 1
            if n > MAX_PACKETS:
                break
        return n
    except Exception:  # noqa: BLE001
        return None
    finally:
        fh.seek(0)


def analyse_pcap_tshark(rep, path, tshark, count=None):
    """tshark engine. Returns "full" (tshark analysed the capture), "partial" (tshark read only the first packets:
    budget, deadline or early exit) or "failed" (nothing usable: the built-in engine answers)."""
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
                    b"\x0a\x0d\x0d\x0a"):
        raise Refused("not a pcap / pcapng file (bad magic)")
    ver = tshark_version(tshark)
    if ver is None or ver < (3, 0, 0):
        rep.error("tshark present but its version could not be established (>= 3.0 needed): built-in engine used")
        return "failed"
    an = TsharkAnalyser(rep)
    try:
        for L in tshark_rows(tshark, path, rep, count=count):
            if an.packets >= MAX_PACKETS:
                rep.truncated = True
                break
            try:
                an.row(L)
            except (ValueError, IndexError, KeyError, TypeError, struct.error):
                an.malformed += 1
    except RuntimeError as exc:
        rep.error(f"{exc}: built-in engine used")
        return "failed"
    if not an.packets:
        rep.error("tshark returned no packet: built-in engine used")
        return "failed"
    if an.packets >= MAX_PACKETS:
        rep.error(f"packet cap reached ({MAX_PACKETS}): the rest of the capture is not analysed")
    an.finish()
    rep.summary = {"format": "pcapng" if head == b"\x0a\x0d\x0d\x0a" else "pcap",
                   "tshark_version": ".".join(map(str, ver)),
                   "tshark_options": list(TSHARK_OPTIONS), **rep.summary}
    if getattr(rep, "tshark_incomplete", False) or (count is not None and an.packets >= count):
        return "partial"
    return "full"


def merge_tshark_partial(rep, trep, total):
    """Built-in report over the whole capture + what only tshark sees (GOOSE / MMS / PROFINET IO / SOME/IP / DLMS /
    BLE / LoRaWAN / Zigbee / RTPS) from the packets tshark could read."""
    added = 0
    for o in trep.obs:
        if o["code"].startswith(TSHARK_ONLY):
            rep.obs.append(dict(o, evidence=dict(o["evidence"], tshark_partial=True)))
            added += 1
    ts = trep.summary
    rep.summary["engine"] = "builtin+tshark"
    rep.summary["tshark_partial"] = dict({k: ts[k] for k in TSHARK_ONLY_SUMMARY if k in ts},
                                         packets=ts.get("packets"), of=total, version=ts.get("tshark_version"),
                                         observations_added=added)
    rep.error(f"tshark analysed {ts.get('packets')} of {total if total is not None else '?'} packet(s); the built-in "
              f"engine covered the whole capture and tshark-only findings of those packets were added")
