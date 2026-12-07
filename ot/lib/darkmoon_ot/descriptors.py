"""Device descriptions and configuration files: AUTOSAR ARXML, DDS-Security (SROS2), IEC 61850 SCL,
PROFINET GSDML, EtherCAT ESI (XML, parsed with defusedxml when importable) and EtherNet/IP EDS (INI)."""
import re
from collections import Counter

from .core import _txt, Refused


# ════════════════════════════════════════════════ XML (arxml, sros2) ══════════════════════════════════════════
def _xml_root(data):
    """Untrusted XML: DOCTYPE / ENTITY refused up front, then defusedxml (maintained hardening of ElementTree) when
    importable, the stdlib parser otherwise (safe once DTDs are refused: no entity, no external resolution)."""
    import xml.etree.ElementTree as ET
    head = data[:65536]
    if b"<!ENTITY" in head or b"<!DOCTYPE" in head or b"<!ENTITY" in data or b"<!DOCTYPE" in data:
        raise Refused("XML with a DOCTYPE / ENTITY declaration is refused (entity expansion)")
    try:
        from defusedxml import ElementTree as DET  # maintained, hardened parser (Toolbox)
        parse = lambda d: DET.fromstring(d, forbid_dtd=True, forbid_entities=True, forbid_external=True)  # noqa: E731
    except Exception:  # noqa: BLE001
        parse = ET.fromstring
    try:
        return parse(data)
    except ET.ParseError as exc:
        raise Refused(f"xml parse error: {_txt(str(exc), 120)}")
    except Exception as exc:  # noqa: BLE001 — defusedxml refusals (DTDForbidden, EntitiesForbidden, ...)
        raise Refused(f"xml refused: {type(exc).__name__}")


def _localname(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def analyse_arxml(rep, data):
    root = _xml_root(data)
    rootln = _localname(root.tag).upper()
    ns = root.tag[1:root.tag.index("}")].lower() if root.tag.startswith("{") and "}" in root.tag else ""
    if rootln != "AUTOSAR":
        raise Refused(f"not an AUTOSAR ARXML (root={_txt(rootln, 40)!r})")
    counts = Counter()
    secoc_names = []
    for el in root.iter():
        ln = _localname(el.tag).upper()
        counts[ln] += 1
        if ln == "SHORT-NAME" and el.text and "SECOC" in el.text.upper() and len(secoc_names) < 30:
            secoc_names.append(_txt(el.text, 80))
    sec = sorted(k for k in counts if any(t in k for t in ("SECURE", "CRYPTO", "MACSEC", "SECOC", "TLS", "IPSEC")))
    rep.level = "metadata"
    rep.summary = {"autosar_namespace": ns or None, "ecu_instances": counts.get("ECU-INSTANCE", 0),
                   "signals": counts.get("I-SIGNAL", 0) + counts.get("SYSTEM-SIGNAL", 0),
                   "pdus": sum(v for k, v in counts.items() if k.endswith("PDU")),
                   "frames": sum(v for k, v in counts.items() if k.endswith("-FRAME")),
                   "security_elements": {k: counts[k] for k in sec[:40]}, "secoc_named_items": secoc_names}
    rep.summary["decoder"] = "builtin"
    try:
        import cantools  # noqa: F811 — optional, maintained AUTOSAR parser
    except Exception:  # noqa: BLE001
        cantools = None
    if cantools is not None:
        try:
            db = cantools.database.load_string(data.decode("utf-8", "replace"), database_format="arxml",
                                               strict=False)
            msgs = db.messages[:20000]
            secured = [m.name for m in msgs if getattr(getattr(m, "autosar", None), "secoc", None) is not None]
            e2e = [m.name for m in msgs if getattr(getattr(m, "autosar", None), "e2e", None) is not None]
            rep.summary["decoder"] = "cantools"
            rep.summary["cantools"] = {"messages": len(msgs), "signals": sum(len(m.signals) for m in msgs),
                                       "nodes": [n.name for n in db.nodes][:100], "secoc_messages": secured[:40],
                                       "e2e_messages": e2e[:40],
                                       "buses": [getattr(x, "name", "?") for x in getattr(db, "buses", [])][:20]}
            rep.level = "decoded"
        except Exception as exc:  # noqa: BLE001
            rep.error(f"cantools could not load the ARXML ({type(exc).__name__}); element scan only")
    if sec:
        rep.observe("security-config-present", "info", "Security configuration elements present",
                    "SecOC / crypto / TLS / MACsec elements are described; verify key management and freshness.",
                    {"elements": sec[:40]})
    elif rep.summary["pdus"] or rep.summary["signals"]:
        rep.observe("no-secoc", "low", "No SecOC / crypto element in the ARXML",
                    "PDUs are described without secured-PDU or crypto configuration: in-vehicle messages are likely "
                    "unauthenticated. Risk factor, to qualify with the vehicle architecture.",
                    {"pdus": rep.summary["pdus"], "signals": rep.summary["signals"]})


def analyse_sros2(rep, data):
    signed = False
    if b"multipart/signed" in data[:8192] or data[:12].startswith(b"MIME-Version"):
        i = data.find(b"<?xml")
        i = i if i >= 0 else data.find(b"<dds")
        j = data.rfind(b"</dds>")
        if i < 0 or j < i:
            raise Refused("S/MIME document without a DDS XML body")
        data, signed = data[i:j + 6], True
    root = _xml_root(data)
    kinds, allows, denies, topics, allow_topics = {}, 0, 0, [], []
    flags, default = {}, None
    for el in root.iter():
        ln = _localname(el.tag).lower()
        txt = (el.text or "").strip()
        if ln.endswith("protection_kind"):
            kinds[ln] = txt.upper()[:40]
        elif ln in ("allow_unauthenticated_participants", "enable_join_access_control", "enable_discovery_protection",
                    "enable_liveliness_protection", "enable_read_access_control", "enable_write_access_control"):
            flags[ln] = txt.upper()[:10]
        elif ln == "allow_rule":
            allows += 1
            allow_topics += [(t.text or "").strip()[:80] for t in el.iter() if _localname(t.tag).lower() == "topic"]
        elif ln == "deny_rule":
            denies += 1
        elif ln in ("topic", "topic_expression"):
            topics.append(txt[:80])
        elif ln == "default":
            default = txt.upper()[:10]
    is_gov = bool(kinds) or any(_localname(e.tag).lower() == "domain_access_rules" for e in root.iter())
    is_perm = allows or denies or any(_localname(e.tag).lower() in ("permissions", "grant") for e in root.iter())
    if not (is_gov or is_perm):
        raise Refused("not a DDS-Security governance / permissions document")
    rep.level = "decoded"
    none_kinds = sorted(k for k, v in kinds.items() if v == "NONE")
    rep.summary = {"document": "governance" if is_gov else "permissions", "smime_signed": signed,
                   "protection_kinds": kinds, "flags": flags, "allow_rules": allows, "deny_rules": denies,
                   "default": default, "topics": topics[:40]}
    if none_kinds:
        rep.observe("protection-none", "medium", "DDS-Security protection kind NONE",
                    "Traffic covered by these rules is neither signed nor encrypted.", {"protection_kinds": none_kinds})
    if flags.get("allow_unauthenticated_participants") == "TRUE":
        rep.observe("unauthenticated-participants", "high", "Unauthenticated participants allowed",
                    "allow_unauthenticated_participants=TRUE: a node without a valid identity joins the domain.", flags)
    if flags.get("enable_join_access_control") == "FALSE":
        rep.observe("no-join-access-control", "medium", "Join access control disabled",
                    "enable_join_access_control=FALSE: permissions are not checked when a participant joins.", flags)
    if "*" in topics or "*" in allow_topics:
        rep.observe("wildcard-topic", "medium", "Wildcard topic rule",
                    "A rule applies to every topic (*): with an allow rule or a NONE protection kind, the whole "
                    "domain is exposed.", {"topics": [t for t in topics if "*" in t][:10]})
    if default == "ALLOW":
        rep.observe("default-allow", "medium", "Permissions default ALLOW",
                    "Anything not explicitly denied is allowed.", {"default": default})


# ════════════════════════════════════════════════ IEC 61850 SCL ═══════════════════════════════════════════════
def _attr(el, name, n=80):
    v = el.get(name)
    return _txt(v, n) if v is not None else None


def _children(root, name):
    return [e for e in root.iter() if _localname(e.tag) == name]


def analyse_scl(rep, data):
    root = _xml_root(data)
    if _localname(root.tag) != "SCL":
        raise Refused(f"not an IEC 61850 SCL document (root={_txt(_localname(root.tag), 40)!r})")
    hdr = next(iter(_children(root, "Header")), None)
    ieds, gse, smv, aps = [], [], [], []
    no_auth, unsecured_ctl = [], []
    for ied in _children(root, "IED")[:500]:
        auths = [a for a in ied.iter() if _localname(a.tag) == "Authentication"]
        modes = sorted({k for a in auths for k in ("none", "password", "weak", "strong", "certificate")
                        if (a.get(k) or "").lower() == "true"})
        info = {"name": _attr(ied, "name", 64), "manufacturer": _attr(ied, "manufacturer", 64),
                "type": _attr(ied, "type", 64), "config_version": _attr(ied, "configVersion", 40),
                "access_points": len([e for e in ied if _localname(e.tag) == "AccessPoint"]),
                "logical_devices": sum(1 for e in ied.iter() if _localname(e.tag) == "LDevice"),
                "authentication": modes or (["not declared"] if not auths else ["none-declared-false"])}
        services = next((e for e in ied if _localname(e.tag) == "Services"), None)
        if services is not None:
            info["services"] = sorted({_localname(e.tag) for e in services})[:40]
        ieds.append(info)
        if not auths or modes == ["none"] or not modes:
            no_auth.append(info["name"])
        for ctl in ied.iter():
            ln = _localname(ctl.tag)
            if ln not in ("GSEControl", "SampledValueControl"):
                continue
            sec = (ctl.get("securityEnable") or "").strip()
            item = {"ied": info["name"], "name": _attr(ctl, "name", 64), "dataset": _attr(ctl, "datSet", 64),
                    "id": _attr(ctl, "appID" if ln == "GSEControl" else "smvID", 64),
                    "conf_rev": _attr(ctl, "confRev", 16), "security_enable": sec or None}
            (gse if ln == "GSEControl" else smv).append(item)
            if sec in ("", "None"):
                unsecured_ctl.append(dict(item, type="GOOSE" if ln == "GSEControl" else "SV"))
    for cap in _children(root, "ConnectedAP")[:2000]:
        ip = None
        for p in cap.iter():
            if _localname(p.tag) == "P" and (p.get("type") or "") == "IP":
                ip = _txt(p.text or "", 45).strip()
        aps.append({"ied": _attr(cap, "iedName", 64), "access_point": _attr(cap, "apName", 32), "ip": ip})
    if not ieds and not aps:
        raise Refused("SCL root without IED nor Communication section")
    reports = len(_children(root, "ReportControl"))
    datasets = len(_children(root, "DataSet"))
    rep.level = "decoded"
    rep.summary = {"header": {"id": _attr(hdr, "id", 64), "version": _attr(hdr, "version", 16),
                              "revision": _attr(hdr, "revision", 16), "tool": _attr(hdr, "toolID", 64)}
                   if hdr is not None else None,
                   "scl_version": _attr(root, "version", 16), "scl_revision": _attr(root, "revision", 8),
                   "ieds": ieds[:100], "ied_count": len(ieds), "connected_access_points": aps[:200],
                   "goose_control_blocks": gse[:200], "sv_control_blocks": smv[:200], "report_control_blocks": reports,
                   "datasets": datasets, "subnetworks": len(_children(root, "SubNetwork")),
                   "note": "engineering file: it describes the intended configuration, not the running IED"}
    if no_auth:
        rep.observe("scl-no-authentication", "high", "IED servers without declared authentication (MMS)",
                    "No Authentication element, or only none=\"true\": any client reaching the IED can associate and "
                    "read / write / operate (IEC 62351-4 not configured in the SCL).", {"ieds": no_auth[:50],
                                                                                    "count": len(no_auth)})
    if unsecured_ctl:
        rep.observe("scl-goose-sv-unsecured", "medium", "GOOSE / Sampled Values published without security",
                    "securityEnable absent or None: protection messages are neither signed nor encrypted "
                    "(IEC 62351-6), a device on the process / station bus can spoof or replay them.",
                    {"control_blocks": unsecured_ctl[:40], "count": len(unsecured_ctl)})
    if aps:
        rep.observe("scl-network-inventory", "info", "IED network addresses described",
                    "The SCL gives IP / access-point inventory of the substation network.",
                    {"connected_access_points": len(aps)})


# ════════════════════════════════════════════════ GSDML / ESI (XML device descriptions) ══════════════════════
def analyse_gsdml(rep, data):
    root = _xml_root(data)
    if _localname(root.tag) != "ISO15745Profile" or not any(_localname(e.tag) == "DeviceAccessPointItem"
                                                           for e in root.iter()):
        raise Refused("not a PROFINET GSDML file (ISO15745Profile with DeviceAccessPointItem expected)")
    ident = next(iter(_children(root, "DeviceIdentity")), None)
    vendor = next((e for e in ident.iter() if _localname(e.tag) == "VendorName"), None) if ident is not None else None
    daps = []
    sec_classes = set()
    snmp = mrp = False
    for d in _children(root, "DeviceAccessPointItem")[:200]:
        sc = (d.get("SecurityClass") or "").strip()
        if sc:
            sec_classes.update(sc.split())
        daps.append({"id": _attr(d, "ID", 64), "pnio_version": _attr(d, "PNIO_Version", 16),
                     "conformance_class": _attr(d, "ConformanceClass", 8), "security_class": sc or None,
                     "dns_compatible_name": _attr(d, "DNS_CompatibleName", 64),
                     "fixed_in_slots": _attr(d, "FixedInSlots", 16)})
        snmp = snmp or (d.get("SNMP_FeaturesSupported") or "").strip() != ""
        mrp = mrp or any(_localname(e.tag) == "MediaRedundancy" for e in d.iter())
    rep.level = "decoded"
    rep.summary = {"schema_version": _attr(root, "SchemaVersion", 16) or next(
                       (_attr(e, "RequiredSchemaVersion", 16) for e in _children(root, "DeviceAccessPointItem")), None),
                   "vendor_id": _attr(ident, "VendorID", 16) if ident is not None else None,
                   "device_id": _attr(ident, "DeviceID", 16) if ident is not None else None,
                   "vendor_name": _attr(vendor, "Value", 64) if vendor is not None else None,
                   "device_access_points": daps, "modules": len(_children(root, "ModuleItem")),
                   "submodules": len(_children(root, "SubmoduleItem")), "security_classes": sorted(sec_classes),
                   "snmp_features": snmp, "media_redundancy": mrp,
                   "note": "device description: capabilities the device declares, not its running configuration"}
    rep.observe("gsdml-identity", "info", "PROFINET device identity and capabilities",
                "Vendor / device ids and access points used to recognise the device on the network.",
                {"vendor_id": rep.summary["vendor_id"], "device_id": rep.summary["device_id"],
                 "vendor_name": rep.summary["vendor_name"], "daps": len(daps)})
    if not sec_classes or sec_classes <= {"1"}:
        rep.observe("gsdml-no-security-class", "medium", "No PROFINET Security Class 2/3 declared",
                    "Without Security Class 2 / 3 (GSDML 2.43+ SecurityClass) the device offers no authenticated / "
                    "encrypted PROFINET communication: DCP Set, record writes and IO data are unauthenticated "
                    "(Security Class 1 = robustness only).", {"security_classes": sorted(sec_classes)})
    if snmp:
        rep.observe("gsdml-snmp", "low", "SNMP declared by the device", "SNMP (often v1/v2c, community strings) is "
                    "part of the PROFINET device management surface.", {})


def analyse_esi(rep, data):
    root = _xml_root(data)
    if _localname(root.tag) != "EtherCATInfo":
        raise Refused("not an EtherCAT ESI file (root EtherCATInfo expected)")
    vendor = next(iter(_children(root, "Vendor")), None)
    vid = next((e for e in vendor if _localname(e.tag) == "Id"), None) if vendor is not None else None
    vname = next((e for e in vendor if _localname(e.tag) == "Name"), None) if vendor is not None else None
    devices, mbx = [], Counter()
    for d in _children(root, "Device")[:500]:
        typ = next((e for e in d if _localname(e.tag) == "Type"), None)
        name = next((e for e in d if _localname(e.tag) == "Name"), None)
        protos = []
        for m in d.iter():
            if _localname(m.tag) == "Mailbox":
                for p in m:
                    pn = _localname(p.tag)
                    if pn in ("CoE", "FoE", "EoE", "SoE", "AoE", "VoE"):
                        protos.append(pn)
                        mbx[pn] += 1
        devices.append({"type": _txt((typ.text or "") if typ is not None else "", 64).strip(),
                        "product_code": _attr(typ, "ProductCode", 16) if typ is not None else None,
                        "revision": _attr(typ, "RevisionNo", 16) if typ is not None else None,
                        "name": _txt((name.text or "") if name is not None else "", 64).strip(),
                        "mailbox": sorted(set(protos)),
                        "bootstrap": any(_localname(e.tag) == "BootStrap" for e in d.iter())})
    if not devices:
        raise Refused("EtherCATInfo without Device description")
    rep.level = "decoded"
    rep.summary = {"vendor_id": _txt((vid.text or "") if vid is not None else "", 16).strip() or None,
                   "vendor_name": _txt((vname.text or "") if vname is not None else "", 64).strip() or None,
                   "devices": devices[:100], "device_count": len(devices), "mailbox_protocols": dict(mbx),
                   "note": "device description: declared capabilities, not the running configuration"}
    foe = [d["name"] or d["type"] for d in devices if "FoE" in d["mailbox"]]
    if foe:
        rep.observe("esi-foe", "medium", "File access over EtherCAT (FoE) supported",
                    "FoE is the firmware download path (often with a Bootstrap state); EtherCAT has no "
                    "authentication: whoever reaches the segment / master can reflash the slave.", {"devices": foe[:30]})
    eoe = [d["name"] or d["type"] for d in devices if "EoE" in d["mailbox"]]
    if eoe:
        rep.observe("esi-eoe", "low", "Ethernet over EtherCAT (EoE) supported",
                    "IP traffic tunnelled into the fieldbus (web / config services of the slave reachable through "
                    "the master).", {"devices": eoe[:30]})


# ════════════════════════════════════════════════ EDS (EtherNet/IP, INI) ══════════════════════════════════════
_EDS_SECTION = re.compile(r"^\s*\[\s*([^\]]{1,64})\s*\]\s*$")
_EDS_KV = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_ ]{0,48}?)\s*=\s*(.{0,512}?)\s*;?\s*$")


def analyse_eds(rep, data):
    text = data.decode("latin-1")
    sections, cur, kv = Counter(), None, {}
    for line in text.splitlines()[:500_000]:
        line = line.split("$", 1)[0]                   # EDS comments start with $
        if not line.strip():
            continue
        m = _EDS_SECTION.match(line)
        if m:
            cur = m.group(1).strip()
            sections[cur] += 1
            continue
        if cur in ("File", "Device", "Device Classification", "Port", "Capacity") and len(kv) < 400:
            m = _EDS_KV.match(line)
            if m:
                kv.setdefault(cur, {})[m.group(1).strip()] = m.group(2).strip().strip('"')[:120]
    if "File" not in sections or "Device" not in sections:
        raise Refused("not an EDS file ([File] and [Device] sections expected)")
    dev = kv.get("Device", {})
    rep.level = "decoded"
    sec = sorted(s for s in sections if "secur" in s.lower() or s.lower().startswith("tls")
                 or s.lower() in ("cip security", "ethernet/ip security"))
    rep.summary = {"file": {k: kv.get("File", {}).get(k) for k in ("DescText", "CreateDate", "Revision")},
                   "device": {k: dev.get(k) for k in ("VendCode", "VendName", "ProdType", "ProdTypeStr", "ProdCode",
                                                      "MajRev", "MinRev", "ProdName", "Catalog")},
                   "classification": kv.get("Device Classification", {}), "sections": sorted(sections)[:80],
                   "security_sections": sec,
                   "note": "device description: declared capabilities, not the running configuration"}
    rep.observe("eds-identity", "info", "EtherNet/IP device identity",
                "Vendor / product code / revision as answered by ListIdentity.", rep.summary["device"])
    if not sec:
        rep.observe("eds-no-cip-security", "medium", "No CIP Security declared in the EDS",
                    "No CIP Security / TLS section: explicit messaging (writes, Reset, Forward_Open) is "
                    "unauthenticated on EtherNet/IP.", {"sections": len(sections)})
