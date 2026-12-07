"""pcap qualification rules: conversations (whichever engine filled them) -> observations and severity.
One rule set for both engines."""


def o_modbus(rep, convs):
    for c in convs:
        w = c.x.get("writes")
        units = sorted(c.x.get("unit_ids", ()))
        if w:
            rep.observe("modbus-unauthenticated-write", "high", "Modbus write observed without authentication",
                        "Modbus/TCP has no authentication nor integrity: any host reaching the server can issue the "
                        "same writes.", c.ev(unit_ids=units, function_codes=dict(w), count=sum(w.values())))
        dg = c.x.get("diagnostics")
        if dg:
            disruptive = {k: v for k, v in dg.items() if k in (1, 4, 10)}
            rep.observe("modbus-diagnostics", "high" if disruptive else "medium",
                        "Modbus diagnostics (FC 8) observed",
                        "Sub-functions 0x0001 (restart communications) / 0x0004 (force listen-only) / 0x000A (clear "
                        "counters) disturb the server." if disruptive else "Diagnostics requests on the server.",
                        c.ev(unit_ids=units, subfunctions={f"0x{k:04X}": v for k, v in dg.items()}))
        if c.x.get("device_identification"):
            rep.observe("modbus-device-id", "info", "Modbus device identification read (FC 43/14)",
                        "Vendor / product / revision disclosed to any client.", c.ev(unit_ids=units))
        ex = {k: v for k, v in c.ops.items() if k.startswith("exception:")}
        if ex:
            rep.observe("modbus-exceptions", "low", "Modbus exception responses",
                        "Many illegal-function / illegal-address exceptions suggest scanning or misconfiguration.",
                        c.ev(exceptions=ex, codes={str(k): v for k, v in c.x.get("exception_codes", {}).items()}))


def o_s7(rep, convs):
    for c in convs:
        o = c.ops
        if o.get("plc_stop"):
            rep.observe("s7-plc-stop", "critical", "S7 PLC STOP command observed",
                        "Function 0x29 stops the CPU (process halt). S7comm has no authentication beyond the legacy "
                        "protection level.", c.ev(count=o["plc_stop"]))
        if o.get("plc_control"):
            rep.observe("s7-plc-control", "high", "S7 PLC control (PI service) observed",
                        "Function 0x28 starts the program or manipulates blocks.",
                        c.ev(count=o["plc_control"], pi_services=dict(c.x.get("pi_services", {}))))
        if o.get("write_var"):
            rep.observe("s7-write", "high", "S7 write variable observed without authentication",
                        "Function 0x05 writes process memory (DB / M / Q areas).", c.ev(count=o["write_var"]))
        dl = sum(o.get(k, 0) for k in ("request_download", "download_block", "download_ended"))
        if dl:
            rep.observe("s7-download", "high", "S7 program block download observed",
                        "Blocks are written to the PLC (logic modification).", c.ev(count=dl))
        ul = sum(o.get(k, 0) for k in ("start_upload", "upload", "end_upload"))
        if ul:
            rep.observe("s7-upload", "medium", "S7 program block upload observed",
                        "Blocks are read from the PLC (logic / know-how exfiltration).", c.ev(count=ul))
        if c.x.get("password"):
            rep.observe("s7-password", "high", "S7 legacy PLC password sent",
                        "The legacy protection password travels weakly obfuscated (reversible); value not printed.",
                        c.ev(count=c.x["password"][1]))
        if o.get("s7comm_plus"):
            rep.observe("s7comm-plus", "info", "S7comm-plus traffic identified",
                        "S7comm-plus (S7-1200/1500) is only identified, not dissected.", c.ev(count=o["s7comm_plus"]))


def o_enip(rep, convs):
    for c in convs:
        w = c.x.get("writes")
        if w:
            rep.observe("cip-write", "high", "CIP write / set service observed without authentication",
                        "EtherNet/IP without CIP Security: attributes or tags are modified by any host reaching the "
                        "device.", c.ev(services=dict(w), tags=sorted(c.x.get("tags", ()))[:20]))
        dr = c.x.get("disruptive")
        if dr:
            rep.observe("cip-reset-stop", "high", "CIP Reset / Stop / Start service observed",
                        "State-changing services on the device (restart, run mode).", c.ev(services=dict(dr)))
        if c.ops.get("cip:Execute_PCCC"):
            rep.observe("cip-pccc", "medium", "PCCC commands tunnelled in CIP",
                        "Legacy PLC-5 / SLC commands (file reads / writes) carried over EtherNet/IP.",
                        c.ev(count=c.ops["cip:Execute_PCCC"]))
        if c.ops.get("ListIdentity"):
            rep.observe("enip-list-identity", "info", "EtherNet/IP ListIdentity discovery",
                        "Device identity (vendor, product, revision, serial) answered to an unauthenticated request.",
                        c.ev(count=c.ops["ListIdentity"]))
BAC_SEV = {"WriteProperty": "high", "WritePropertyMultiple": "high", "ReinitializeDevice": "high",
           "DeviceCommunicationControl": "high", "AtomicWriteFile": "high", "CreateObject": "medium",
           "DeleteObject": "medium", "WriteGroup": "medium", "ConfirmedPrivateTransfer": "low"}


def o_bacnet(rep, convs):
    for c in convs:
        for svc, sev in BAC_SEV.items():
            if c.ops.get(svc):
                acks = sum(v for k, v in c.x.get("responses", {}).items() if k.endswith(":" + svc) and
                           k.startswith("SimpleACK"))
                rep.observe("bacnet-" + svc.lower(), sev, f"BACnet {svc} observed",
                            "BACnet/IP has no authentication (BACnet/SC absent): any host on the network can issue it."
                            + (" A password parameter, if any, is never printed." if svc in
                               ("ReinitializeDevice", "DeviceCommunicationControl") else ""),
                            c.ev(count=c.ops[svc], acknowledged=acks))


def o_dnp3(rep, convs):
    for c in convs:
        o = c.ops
        sa = sum(o.get(k, 0) for k in ("authenticate_request", "authenticate_request_no_ack", "authenticate_response"))
        ctl = {k: o[k] for k in ("select", "operate", "direct_operate", "direct_operate_no_ack") if o.get(k)}
        addrs = sorted(c.x.get("link_addresses", ()))
        if ctl:
            rep.observe("dnp3-control-no-sa" if not sa else "dnp3-control", "high" if not sa else "medium",
                        "DNP3 control commands without Secure Authentication" if not sa
                        else "DNP3 control commands (Secure Authentication seen)",
                        "Select / Operate / Direct Operate drive outputs; without SAv5 (function 0x20/0x21) any "
                        "master-capable host can issue them." if not sa else "Controls observed alongside SAv5 "
                        "challenge traffic.", c.ev(functions=ctl, link_addresses=addrs, secure_authentication=bool(sa)))
        rs = {k: o[k] for k in ("cold_restart", "warm_restart", "stop_application", "initialize_application")
              if o.get(k)}
        if rs:
            rep.observe("dnp3-restart", "high", "DNP3 restart / application control observed",
                        "Restarts or application stop disturb the outstation.", c.ev(functions=rs, link_addresses=addrs))
        fl = {k: o[k] for k in ("open_file", "delete_file", "write") if o.get(k)}
        if fl:
            rep.observe("dnp3-write-file", "medium", "DNP3 write / file operations observed",
                        "Writes (time, IIN, values) or file transfer to the outstation.", c.ev(functions=fl))
        if not sa and not ctl and sum(o.values()):
            rep.observe("dnp3-no-sa", "low", "DNP3 without Secure Authentication observed",
                        "No SAv5 exchange in this conversation (« not observed » in the capture window).",
                        c.ev(link_addresses=addrs))


def o_iec104(rep, convs):
    for c in convs:
        o, cas = c.ops, sorted(c.x.get("common_addresses", ()))
        cmds = c.x.get("commands")
        secure = bool(o.get("secure_auth_asdu"))
        if cmds:
            rep.observe("iec104-command", "high" if not secure else "medium",
                        "IEC 60870-5-104 control commands observed" + ("" if secure else " without authentication"),
                        "Single / double / regulating / set-point / bitstring commands (activation) drive the "
                        "process; IEC 62351-5 secure ASDUs " + ("were seen." if secure else "were not observed."),
                        c.ev(commands=dict(cmds), common_addresses=cas))
        rp = sum(v for k, v in o.items() if k.startswith("C_RP_NA_1"))
        if rp:
            rep.observe("iec104-reset-process", "high", "IEC 104 reset process command (C_RP_NA_1)",
                        "Resets the controlled station process.", c.ev(count=rp, common_addresses=cas))
        cs = sum(v for k, v in o.items() if k.startswith("C_CS_NA_1"))
        if cs:
            rep.observe("iec104-clock-sync", "medium", "IEC 104 clock synchronisation command",
                        "Time set from the network (event ordering can be falsified).", c.ev(count=cs))
        gi = sum(v for k, v in o.items() if k.startswith("C_IC_NA_1"))
        if gi:
            rep.observe("iec104-interrogation", "info", "IEC 104 general interrogation",
                        "Full process image requested (normal SCADA polling, or reconnaissance).", c.ev(count=gi))


def o_opcua(rep, convs):
    for c in convs:
        pol = c.x.get("security_policies", {})
        ep = sorted(c.x.get("endpoints", ()))
        for uri, k in pol.items():
            if uri.endswith("#None"):
                rep.observe("opcua-policy-none", "high", "OPC UA secure channel with SecurityPolicy None",
                            "Messages are neither signed nor encrypted: sessions, user tokens and writes travel in "
                            "clear and can be tampered with.", c.ev(policy=uri, channels=k, endpoints=ep))
            elif uri.endswith(("#Basic128Rsa15", "#Basic256")):
                rep.observe("opcua-deprecated-policy", "medium", "OPC UA deprecated security policy",
                            "Basic128Rsa15 / Basic256 rely on SHA-1 / RSA-PKCS#1 v1.5 (deprecated).",
                            c.ev(policy=uri, channels=k))


def o_mqtt(rep, convs):
    for c in convs:
        auth = c.x.get("auth", {})
        ca = c.x.get("connack", {})
        cons = c.x.get("connects", [])
        if auth.get("credentials"):
            creds = [{"client_id": x["client_id"], "username": x["username"], "password_length": x["password_length"]}
                     for x in cons if x["username"] is not None or x["password_length"] is not None]
            rep.observe("mqtt-cleartext-credentials", "high", "MQTT credentials sent in clear",
                        "CONNECT carries username / password over plain TCP (no TLS): anyone on the path reads them. "
                        "Username masked, password reported by length only.", c.ev(connects=creds[:5]))
        if auth.get("anonymous") and ca.get(0):
            rep.observe("mqtt-anonymous", "high", "Anonymous MQTT session accepted",
                        "CONNECT without credentials answered with return code 0 (accepted).",
                        c.ev(client_ids=[x["client_id"] for x in cons if x["username"] is None][:5]))
        refused = {k: v for k, v in ca.items() if k in (4, 5, 0x86, 0x87)}
        if refused:
            rep.observe("mqtt-auth-refused", "info", "MQTT connections refused (bad credentials / not authorised)",
                        "The broker enforces authentication for these attempts.", c.ev(return_codes=refused))
        sp = c.x.get("sparkplug", {})
        if sp:
            cmds = {k: v for k, v in sp.items() if k in ("NCMD", "DCMD")}
            rep.observe("sparkplug-commands" if cmds else "sparkplug", "medium" if cmds else "info",
                        "Sparkplug B commands published" if cmds else "Sparkplug B traffic",
                        "NCMD / DCMD write to edge nodes / devices through the broker." if cmds else
                        "Sparkplug B (spBv1.0/) industrial telemetry on the broker.", c.ev(message_types=dict(sp)))
        subs = c.x.get("subscriptions", {})
        wild = [s for s in subs if s == "#" or s.startswith("$SYS") or s.endswith("/#") and s.count("/") <= 1]
        if wild:
            rep.observe("mqtt-wildcard-subscribe", "medium", "Broad MQTT wildcard subscription",
                        "A client subscribes to the whole topic tree (or $SYS): check broker ACLs.", c.ev(filters=wild[:10]))


def o_http(rep, convs):
    for c in convs:
        a = c.x.get("authorization", {})
        if a.get("basic"):
            rep.observe("http-basic-cleartext", "high", "HTTP Basic credentials sent in clear",
                        "Authorization: Basic over plain HTTP is a reversible encoding of user:password. The value "
                        "is never printed.", c.ev(count=a["basic"],
                                                  paths=list(c.x.get("paths", {}))[:10]))
        other = {k: v for k, v in a.items() if k != "basic"}
        if other:
            rep.observe("http-token-cleartext", "medium", "HTTP Authorization header sent in clear",
                        "Bearer / Digest / other tokens over plain HTTP can be replayed. Values never printed.",
                        c.ev(schemes=other))


def o_knx(rep, convs):
    secure = any(c.ops.get("SECURE_WRAPPER") for c in convs)
    for c in convs:
        if c.ops.get("GroupValueWrite"):
            rep.observe("knx-group-write", "high" if not secure else "medium",
                        "KNX group value writes over KNXnet/IP" + ("" if secure else " without KNX IP Secure"),
                        "Group writes switch loads / actuators; plain KNXnet/IP has no authentication.",
                        c.ev(count=c.ops["GroupValueWrite"]))
        if c.ops.get("DEVICE_CONFIGURATION_REQUEST"):
            rep.observe("knx-device-config", "medium", "KNXnet/IP device configuration requests",
                        "Management of the KNX/IP interface itself.", c.ev(count=c.ops["DEVICE_CONFIGURATION_REQUEST"]))


def o_coap(rep, convs):
    for c in convs:
        m = {k: v for k, v in c.ops.items() if k in ("POST", "PUT", "DELETE", "PATCH", "iPATCH")}
        if m:
            rep.observe("coap-write-no-dtls", "medium", "CoAP state-changing requests without DTLS",
                        "PUT / POST / DELETE over udp/5683 (no DTLS, no OSCORE visible).",
                        c.ev(methods=m, paths=[k for k in c.x.get("paths", {}) if not k.startswith("GET")][:10]))
        if any(k.endswith("/.well-known/core") for k in c.x.get("paths", {})):
            rep.observe("coap-discovery", "info", "CoAP resource discovery (/.well-known/core)",
                        "Resource directory exposed to unauthenticated clients.", c.ev())


def o_doip(rep, convs):
    for c in convs:
        diag = c.ops.get("diagnostic_message", 0)
        if diag and c.transport == "tcp" and c.port == 13400:
            rep.observe("doip-cleartext-diagnostics", "medium", "DoIP diagnostics over unencrypted TCP 13400",
                        "UDS requests travel without TLS (ISO 13400-2:2019 defines TLS on port 3496): readable and "
                        "injectable on the vehicle / workshop network.",
                        c.ev(diagnostic_messages=diag, logical_addresses=sorted(c.x.get("logical_addresses", ()))[:20]))
        act = c.x.get("activation_types")
        if act:
            rep.observe("doip-routing-activation", "info" if "central_security" in act else "low",
                        "DoIP routing activation" + ("" if "central_security" in act else " without central security"),
                        "Activation type 0xE0 (central security) is the only one with an authentication hook; "
                        "default activation opens diagnostic routing to any tester.",
                        c.ev(activation_types=dict(act), responses=dict(c.x.get("activation_responses", {}))))


def o_pn_dcp(rep, convs):
    for c in convs:
        sets = c.ops.get("Set:request")
        if sets:
            rep.observe("pn-dcp-set", "high", "PROFINET DCP Set requests observed",
                        "DCP Set renames the station, changes its IP or resets it to factory settings without any "
                        "authentication (PROFINET Security Class 1): the IO connection breaks.",
                        c.ev(count=sets, options=dict(c.x.get("set_options", {}))))
        if c.ops.get("Identify:request"):
            rep.observe("pn-dcp-identify", "info", "PROFINET DCP Identify discovery",
                        "Every station answers with its name, vendor / device id and IP.",
                        c.ev(count=c.ops["Identify:request"]))
ECAT_WRITES = {"APWR", "FPWR", "BWR", "LWR", "APRW", "FPRW", "BRW", "LRW", "ARMW", "FRMW"}


def o_ecat(rep, convs):
    for c in convs:
        foe = c.x.get("foe")
        if foe:
            rep.observe("ecat-foe", "high" if foe.get("write_request") else "medium",
                        "EtherCAT File access over EtherCAT (FoE) observed",
                        "FoE carries firmware / files to the slave (write_request = download into the device); "
                        "EtherCAT has no authentication.", c.ev(operations=dict(foe)))
        w = sum(v for k, v in c.ops.items() if k in ECAT_WRITES)
        if w:
            rep.observe("ecat-writes", "low", "EtherCAT write datagrams",
                        "Process data / register writes from the master; any host on the segment can emit them "
                        "(no authentication, layer 2).", c.ev(writes=w, mailbox=dict(c.x.get("mailbox", {}))))


def o_ocpp(rep, convs):
    for c in convs:
        st = c.x.get("ocpp")
        proto = sorted(c.x.get("subprotocols", ()))
        if c.x.get("tls") is not True:
            rep.observe("ocpp-cleartext-websocket", "high", "OCPP-J over an unencrypted WebSocket (ws://)",
                        "Charging-station <-> CSMS traffic is readable and modifiable on the path: commands, "
                        "idTags and Basic credentials travel in clear (OCPP security profiles 2/3 require TLS).",
                        c.ev(subprotocols=proto, messages=st.messages if st else 0))
        if st:
            st.observations(rep, c.ev(subprotocols=proto), cleartext=c.x.get("tls") is not True)
MMS_WRITE = {"write", "defineNamedVariableList", "deleteNamedVariableList", "takeControl"}
MMS_PROGRAM = {"start", "stop", "resume", "reset", "kill", "createProgramInvocation", "deleteProgramInvocation"}
MMS_DOWNLOAD = {"initiateDownloadSequence", "downloadSegment", "terminateDownloadSequence", "requestDomainDownload",
                "loadDomainContent", "deleteDomain"}
MMS_FILE = {"obtainFile", "fileRename", "fileDelete"}


# ── protocols only the tshark engine dissects ─────────────────────────────────────────────────────────────────
def o_goose(rep, convs):
    for c in convs:
        if c.x.get("simulation"):
            rep.observe("goose-simulation", "medium", "GOOSE messages with the Simulation flag set",
                        "Subscribers in simulation mode act on test messages: a test set left on the station bus "
                        "drives real protection functions.", c.ev(frames=c.x["simulation"][1],
                                                                 gocb_refs=sorted(c.x.get("gocb_refs", ()))[:10]))
        if c.x.get("nds_com"):
            rep.observe("goose-nds-com", "low", "GOOSE 'needs commissioning' flag set",
                        "The publisher reports an inconsistent configuration (ndsCom).",
                        c.ev(gocb_refs=sorted(c.x.get("gocb_refs", ()))[:10]))


def o_mms(rep, convs):
    for c in convs:
        o = c.ops
        w = {k: v for k, v in o.items() if k in MMS_WRITE}
        auth = bool(c.x.get("acse_authentication"))
        if w:
            rep.observe("mms-write", "high", "IEC 61850 MMS write / control services observed" +
                        ("" if auth else " without ACSE authentication"),
                        "MMS Write drives IED data (control operate ctlVal, settings) from any associated client.",
                        c.ev(services=w, domains=sorted(c.x.get("domains", ()))[:10], acse_authentication=auth))
        p = {k: v for k, v in o.items() if k in MMS_PROGRAM}
        if p:
            rep.observe("mms-program-control", "high", "MMS program invocation control (start / stop / reset)",
                        "Program invocation services change the IED application state.", c.ev(services=p))
        d = {k: v for k, v in o.items() if k in MMS_DOWNLOAD}
        if d:
            rep.observe("mms-download", "high", "MMS domain download / delete observed",
                        "Domain content (configuration / program) is loaded into or removed from the IED.",
                        c.ev(services=d))
        f = {k: v for k, v in o.items() if k in MMS_FILE}
        if f:
            rep.observe("mms-file-operations", "medium", "MMS file transfer / rename / delete",
                        "Files of the IED (configuration, COMTRADE records) are read, renamed or deleted.",
                        c.ev(services=f))
        if sum(o.values()) and not auth:
            rep.observe("mms-no-acse-authentication", "low", "MMS association without ACSE authentication observed",
                        "No authentication mechanism in the association (IEC 62351-4 not used; « not observed »).",
                        c.ev(associations=c.x.get("associations", {}).get(1, 0)))


def o_pn_io(rep, convs):
    for c in convs:
        if c.ops.get("Write"):
            rep.observe("pnio-record-write", "medium", "PROFINET IO record writes (parameterisation)",
                        "Write requests change module parameters over DCE/RPC without authentication (Security "
                        "Class 1).", c.ev(count=c.ops["Write"]))
        if c.ops.get("Connect"):
            rep.observe("pnio-connect", "info", "PROFINET IO application relation established",
                        "Connect establishes the cyclic IO relation (controller / supervisor).",
                        c.ev(count=c.ops["Connect"]))


def o_someip(rep, convs):
    for c in convs:
        req = sum(v for k, v in c.ops.items() if k in ("REQUEST", "REQUEST_NO_RETURN", "TP_REQUEST"))
        rep.observe("someip-services", "low" if req else "info", "SOME/IP services on the vehicle network",
                    "SOME/IP has no authentication of its own (SecOC / TLS / IPsec not visible here): any ECU on the "
                    "VLAN can call methods" + (" — method requests observed." if req else "."),
                    c.ev(services=sorted(c.x.get("services", ()))[:30], requests=req,
                         service_discovery=dict(c.x.get("sd_entries", {}))))


def o_dlms(rep, convs):
    for c in convs:
        o = c.ops
        plain = {k: v for k, v in o.items() if k in ("set-request", "action-request")}
        if plain:
            rep.observe("dlms-unciphered-control", "high", "DLMS/COSEM set / action requests without ciphering",
                        "Meter configuration / disconnect-control actions travel unciphered and unauthenticated at "
                        "the APDU level (no glo- / ded- / general-ciphering).", c.ev(services=plain))
        reads = o.get("get-request", 0)
        if reads:
            rep.observe("dlms-unciphered-read", "medium", "DLMS/COSEM get requests without ciphering",
                        "Meter data is read in clear (consumption profile, identifiers).", c.ev(count=reads))
        if o.get("AARQ") and not any(k.startswith(("glo-", "ded-", "general-")) for k in o):
            rep.observe("dlms-no-ciphering", "low", "DLMS association without ciphered APDUs observed",
                        "Association set up and no ciphered APDU seen (« not observed » in the capture window).",
                        c.ev(associations=o["AARQ"]))


# conversation protocol -> rule (PcapAnalyser.finish runs it for both engines)
OBSERVE = {"modbus": o_modbus, "s7comm": o_s7, "enip": o_enip, "dnp3": o_dnp3, "iec104": o_iec104,
           "opcua": o_opcua, "mqtt": o_mqtt, "http": o_http, "bacnet": o_bacnet, "knxnetip": o_knx, "coap": o_coap,
           "doip": o_doip, "pn_dcp": o_pn_dcp, "ethercat": o_ecat, "ocpp": o_ocpp,
           "goose": o_goose, "mms": o_mms, "pn_io": o_pn_io, "someip": o_someip, "dlms": o_dlms}
