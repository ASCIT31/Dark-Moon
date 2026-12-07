"""SunSpec model chain over Modbus registers (shared by the sunspec kind and pcap Modbus)."""
import json
import re
import struct

from .core import _txt, Refused


# ════════════════════════════════════════════════ SunSpec (shared: sunspec + pcap Modbus) ═════════════════════
# SunSpec Modbus map: 'SunS' marker (0x5375 0x6E53) then a chain of models [id, length, length registers...]
# ending with id 0xFFFF. Model ids and names follow the SunSpec Information Model specification.
SUNSPEC_MODELS = {
    1: "common", 2: "basic_aggregator", 3: "secure_dataset_read_request", 4: "secure_dataset_read_response",
    5: "secure_write_request", 6: "secure_write_sequential_request", 7: "secure_write_response",
    8: "get_device_security_certificate", 9: "set_operator_security_certificate", 10: "communication_interface",
    11: "ethernet_link_layer", 12: "ipv4", 13: "ipv6", 14: "proxy_server", 15: "interface_counters", 16: "simple_ip",
    17: "serial_interface", 18: "cellular_link", 19: "ppp_link", 101: "inverter_single_phase",
    102: "inverter_split_phase", 103: "inverter_three_phase", 111: "inverter_single_phase_float",
    112: "inverter_split_phase_float", 113: "inverter_three_phase_float", 120: "nameplate", 121: "basic_settings",
    122: "measurements_status", 123: "immediate_controls", 124: "storage", 125: "pricing", 126: "static_volt_var",
    127: "freq_watt_param", 128: "dynamic_reactive_current", 129: "lvrt", 130: "hvrt", 131: "watt_pf",
    132: "volt_watt", 133: "basic_scheduling", 134: "freq_watt_curve", 135: "lfrt", 136: "hfrt", 137: "lvrtc",
    138: "hvrtc", 139: "lvrtx", 140: "hvrtx", 141: "lfrtc", 142: "hfrtc", 143: "lfrtx", 144: "hfrtx", 145: "extended_settings",
    160: "multiple_mppt", 201: "meter_single_phase", 202: "meter_split_phase", 203: "meter_wye", 204: "meter_delta",
    211: "meter_single_phase_float", 212: "meter_split_phase_float", 213: "meter_wye_float",
    214: "meter_delta_float", 220: "secure_ac_meter", 302: "irradiance", 303: "back_of_module_temperature",
    304: "inclinometer", 305: "gps", 306: "reference_point", 307: "base_met", 308: "mini_met",
    401: "string_combiner", 402: "string_combiner_advanced", 403: "string_combiner_current",
    404: "string_combiner_advanced_current", 501: "solar_module", 502: "solar_module_float", 601: "tracker_controller",
    701: "der_ac_measurement", 702: "der_capacity", 703: "enter_service", 704: "der_ac_controls",
    705: "der_volt_var", 706: "der_volt_watt", 707: "der_trip_lv", 708: "der_trip_hv", 709: "der_trip_lf",
    710: "der_trip_hf", 711: "der_frequency_droop", 712: "der_watt_var", 713: "der_storage_capacity",
    714: "der_dc_measurement", 715: "der_control", 801: "energy_storage_base", 802: "battery_base",
    803: "lithium_ion_battery", 804: "lithium_ion_string", 805: "lithium_ion_module", 806: "flow_battery",
    807: "flow_battery_string", 808: "flow_battery_module", 809: "flow_battery_stack", 63001: "sunspec_test_1",
    63002: "sunspec_test_2", 64001: "vendor_extension"}
SUNSPEC_SECURITY = frozenset(range(3, 10))
# models whose points are writable controls of the DER (setpoints, enable / disable, curves, trips, storage)
SUNSPEC_CONTROLS = {123: "high", 704: "high", 715: "high", 124: "high", 121: "medium", 126: "medium",
                    127: "medium", 128: "medium", 129: "medium", 130: "medium", 131: "medium", 132: "medium",
                    133: "medium", 134: "medium", 135: "medium", 136: "medium", 145: "medium", 703: "medium",
                    705: "medium", 706: "medium", 707: "medium", 708: "medium", 709: "medium", 710: "medium",
                    711: "medium", 712: "medium", 802: "medium", 803: "medium", 601: "medium"}
SUNSPEC_MARK = (0x5375, 0x6E53)
SUNSPEC_MAX_MODELS = 200


def _regs_text(regs):
    b = b"".join(struct.pack(">H", r & 0xFFFF) for r in regs)
    return _txt(b.split(b"\0")[0], 32).strip()


def sunspec_chain(regs, start):
    """Walk the model chain from the register index just after 'SunS'. regs: list of int (missing = None).
    Returns (models [{id, name, address_offset, length}], common identity or None, complete chain bool)."""
    models, common, i = [], None, start
    while i + 1 < len(regs) and len(models) < SUNSPEC_MAX_MODELS:
        mid, ln = regs[i], regs[i + 1]
        if mid is None or ln is None:
            return models, common, False
        if mid == 0xFFFF:
            return models, common, True
        if ln > 4096:
            return models, common, False
        models.append({"id": mid, "name": SUNSPEC_MODELS.get(mid, "vendor" if mid >= 64000 else "unknown"),
                       "register_offset": i - start + 2, "length": ln})
        if mid == 1 and i + 2 + 66 <= len(regs) and None not in regs[i + 2:i + 2 + 66]:
            r = regs[i + 2:i + 2 + 66]
            common = {"manufacturer": _regs_text(r[0:16]), "model": _regs_text(r[16:32]),
                      "options": _regs_text(r[32:40]), "version": _regs_text(r[40:48]),
                      "serial_present": bool(_regs_text(r[48:64])), "device_address": r[64]}
        i += 2 + ln
    return models, common, False


def sunspec_observations(rep, models, common, ev, writes=None):
    ids = {m["id"] for m in models}
    ctl = sorted((m for m in models if m["id"] in SUNSPEC_CONTROLS), key=lambda m: m["id"])
    if common:
        rep.observe("sunspec-identity", "info", "SunSpec device identity readable",
                    "Common model (1): manufacturer / model / firmware version answered to any Modbus client.",
                    dict(ev, **common))
    if ctl:
        sev = "high" if any(SUNSPEC_CONTROLS[m["id"]] == "high" for m in ctl) else "medium"
        rep.observe("sunspec-controls-exposed", sev, "SunSpec DER control models exposed over Modbus",
                    "Immediate controls / DER controls / storage / grid-support curves are writable registers: Modbus "
                    "has no authentication, so any host reaching the device can curtail, disconnect or change "
                    "grid-protection settings of the inverter / battery.",
                    dict(ev, models=[{"id": m["id"], "name": m["name"]} for m in ctl][:30]))
    if models and not ids & SUNSPEC_SECURITY:
        rep.observe("sunspec-no-security-models", "medium" if ctl else "low",
                    "No SunSpec security model (3-9) in the map",
                    "The secure dataset / secure write models are absent: writes are not signed (« not present in "
                    "the map read », to confirm with the vendor).", dict(ev, model_count=len(models)))
    if writes:
        rep.observe("sunspec-control-writes", "high", "Modbus writes into SunSpec control models observed",
                    "Write requests landed in DER control registers (setpoints / connect / curves).",
                    dict(ev, writes=writes[:20]))


def _sunspec_find_marker(regs):
    for i in range(len(regs) - 1):
        if regs[i] == SUNSPEC_MARK[0] and regs[i + 1] == SUNSPEC_MARK[1]:
            return i
    return -1


_SS_LINE = re.compile(r"^\s*(?:(?:hr|holding|ir|input|reg(?:ister)?)\s*[:=]?\s*)?(0[xX][0-9A-Fa-f]{1,6}|\d{1,6})"
                      r"\s*[,;:=\t ]\s*(0[xX][0-9A-Fa-f]{1,4}|-?\d{1,6})\s*(?:[,;#].*)?$", re.I)


def _ss_int(x):
    """'0x..' hex, otherwise decimal (leading zeros allowed: '0003' = 3)."""
    return int(x, 16) if x[:2].lower() == "0x" else int(x, 10)


def _sunspec_registers(data):
    """Register dump -> {address: value}. Formats: raw big-endian words (starting with 'SunS'), JSON object
    {address: value} / list of values / {"base": n, "registers": [...]}, or text lines 'address value' (decimal or
    0x hex, separators , ; : = tab space)."""
    if data[:4] == b"SunS":
        n = min(len(data) // 2, 65536)
        return {k: struct.unpack(">H", data[2 * k:2 * k + 2])[0] for k in range(n)}, "binary"
    text = data.decode("utf-8", "replace")
    st = text.lstrip()
    if st[:1] in ("{", "["):
        try:
            obj = json.loads(st)
        except (ValueError, RecursionError):
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("registers"), list):
            base = obj.get("base", 0)
            base = base if isinstance(base, int) and not isinstance(base, bool) else 0
            return {base + k: v for k, v in enumerate(obj["registers"][:65536])
                    if isinstance(v, int) and not isinstance(v, bool)}, "json"
        if isinstance(obj, list):
            return {k: v for k, v in enumerate(obj[:65536]) if isinstance(v, int) and not isinstance(v, bool)}, "json"
        if isinstance(obj, dict):
            out = {}
            for k, v in list(obj.items())[:65536]:
                try:
                    a = _ss_int(str(k).strip())
                except ValueError:
                    continue
                if isinstance(v, int) and not isinstance(v, bool):
                    out[a] = v
            return out, "json"
    out = {}
    for line in text.splitlines()[:200_000]:
        if len(line) > 200:
            continue
        m = _SS_LINE.match(line)
        if m:
            out[_ss_int(m.group(1))] = _ss_int(m.group(2)) & 0xFFFF
    return out, "text"


def analyse_sunspec(rep, data):
    regmap, fmt = _sunspec_registers(data)
    if not regmap:
        raise Refused("no Modbus register recognised (expected 'address value' lines, JSON or raw words)")
    lo, hi = min(regmap), max(regmap)
    if hi - lo > 200_000:
        raise Refused("register addresses span more than 200 000 registers")
    regs = [regmap.get(a) for a in range(lo, hi + 1)]
    regs = [None if v is None else v & 0xFFFF for v in regs]
    i = _sunspec_find_marker(regs)
    if i < 0:
        raise Refused("no SunSpec 'SunS' marker (0x5375 0x6E53) in the register dump")
    models, common, complete = sunspec_chain(regs, i + 2)
    if not models:
        raise Refused("'SunS' marker present but no model header after it")
    rep.level = "decoded"
    rep.summary = {"format": fmt, "registers": len(regmap), "base_address": lo + i,
                   "models": [{"id": m["id"], "name": m["name"], "address": lo + i + m["register_offset"],
                               "length": m["length"]} for m in models],
                   "chain_complete": complete, "common": common,
                   "note": "map read from a register dump: exposure of a model is evidence, a write is not proven"}
    if not complete:
        rep.error("model chain not terminated by 0xFFFF (dump truncated or registers missing)")
    sunspec_observations(rep, models, common, {"source": "register dump"})
