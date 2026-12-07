"""ot-offline pcap, built-in engine (the fallback when tshark is absent): protocols added by W6 — OCPP-J over
WebSocket on any port, DoIP + UDS, SunSpec maps read over Modbus, PROFINET DCP, EtherCAT (FoE), J1939 and CANopen
on SocketCAN. Captures come from ot_pcap_builders.py (stdlib struct)."""

import importlib.machinery
import importlib.util
import json
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ot_pcap_builders as B  # noqa: E402

BIN = Path(__file__).resolve().parents[2] / "ot" / "bin" / "ot-offline"
_loader = importlib.machinery.SourceFileLoader("ot_offline_pcap_ext_t", str(BIN))
off = importlib.util.module_from_spec(importlib.util.spec_from_loader(_loader.name, _loader))
_loader.exec_module(off)


def run(data):
    r = off.analyse("pcap", data)                       # bytes in: always the built-in engine
    json.dumps(r)
    assert r["summary"]["engine"] == "builtin"
    return r


def codes(r):
    return {o["id"].split(".")[1] for o in r["observations"]}


def obs(r, code):
    return [o for o in r["observations"] if o["id"].split(".")[1] == code]


def test_ocpp_over_websocket_any_port_masked():
    r = run(B.ocpp_capture())
    assert {"ocpp-cleartext-websocket", "ocpp-security-profile-1", "ocpp-credential-in-messages",
            "ocpp-remote-remote-start-transaction", "ocpp-remote-reset", "ocpp-remote-update-firmware",
            "ocpp-firmware-cleartext-url", "ocpp-url-credentials", "ocpp-unsigned-firmware-update", "ocpp-id-tokens",
            "ocpp-call-errors", "ocpp-remote-change-configuration"} <= codes(r)
    o = r["summary"]["ocpp"][0]
    assert o["server"] == "10.1.0.1" and o["port"] == "tcp/9000" and o["subprotocols"] == ["ocpp1.6"]
    assert o["calls"]["cp->csms"] == {"BootNotification": 1, "Authorize": 1}
    assert obs(r, "ocpp-cleartext-websocket")[0]["severity_hint"] == "high"
    blob = json.dumps(r)
    for secret in B.OCPP_SECRETS:
        assert secret not in blob, secret


def test_doip_uds_and_routing_activation():
    r = run(B.doip_capture())
    assert {"doip-cleartext-diagnostics", "doip-routing-activation", "uds-securityaccess", "uds-ecureset",
            "uds-writedatabyidentifier", "uds-no-authentication"} <= codes(r)
    assert r["summary"]["doip_uds"]["request_ids"] == ["doip:0x1000"]
    assert obs(r, "doip-routing-activation")[0]["evidence"]["activation_types"] == {"default": 1}


def test_sunspec_map_and_control_write_over_modbus():
    r = run(B.sunspec_capture())
    ss = r["summary"]["sunspec"][0]
    assert ss["base_address"] == 40000 and [m["id"] for m in ss["models"]] == [1, 103, 123]
    assert ss["common"]["manufacturer"] == "ACME Solar"
    assert {"sunspec-identity", "sunspec-controls-exposed", "sunspec-no-security-models",
            "sunspec-control-writes", "modbus-unauthenticated-write"} <= codes(r)
    assert obs(r, "sunspec-control-writes")[0]["evidence"]["writes"][0]["model"] == 123


def test_profinet_dcp_identify_and_set():
    r = run(B.profinet_capture())
    assert {"pn-dcp-set", "pn-dcp-identify"} <= codes(r)
    dev = r["summary"]["profinet_devices"][0]
    assert dev == {"name_of_station": "plc-cell-01", "vendor_id": "0x002A", "device_id": "0x0401",
                   "ip": "192.168.0.10", "mac": "00:1b:1b:00:00:02"}
    assert obs(r, "pn-dcp-set")[0]["evidence"]["options"] == {"name_of_station": 1}


def test_ethercat_foe_write():
    r = run(B.ethercat_capture())
    assert obs(r, "ecat-foe")[0]["severity_hint"] == "high" and "ecat-writes" in codes(r)


def test_can_j1939_canopen_and_static_seed():
    r = run(B.can_capture())
    assert {"j1939-memory-access", "j1939-clear-dtc", "canopen-nmt-commands", "canopen-sdo-writes",
            "uds-static-seed", "uds-programming-session"} <= codes(r)
    assert "0x0FEF1 CCVS1" in r["summary"]["can"]["j1939"]["top_pgns"]
    assert r["summary"]["can"]["canopen_candidates"]["sdo_writes"] == [{"node": 5, "index": "0x1000",
                                                                       "subindex": 0}]


def test_goose_l2_still_identified_without_tshark():
    r = run(B.goose_capture())
    assert "iec61850-l2" in codes(r)


@pytest.mark.parametrize("name", sorted(B.CAPTURES))
def test_fuzzed_extension_captures_never_raise(name):
    rnd = random.Random(name)
    base = bytearray(B.CAPTURES[name]())
    for _ in range(150):
        b = bytearray(base)
        for _ in range(rnd.randrange(1, 20)):
            k = rnd.randrange(24, len(b))
            b[k] = rnd.randrange(256)
        r = off.analyse("pcap", bytes(b))
        json.dumps(r)


def test_websocket_flow_table_is_bounded_and_linear():
    f = B.Flow("10.9.0.5", 40000, "10.9.0.1", 9000)
    req = b"GET / HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Protocol: ocpp2.0.1\r\n\r\n"
    frames = [f.c2s(req)] + [f.c2s(B.wsframe('[2,"%d","Heartbeat",{}]' % k, True)) for k in range(20000)]
    t = time.time()
    r = run(B.pcap(frames))
    assert time.time() - t < 30
    assert r["summary"]["ocpp"][0]["calls"]["cp->csms"]["Heartbeat"] == 20000
