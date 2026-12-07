"""ot-offline pcap engine "tshark": tshark dissects, ot-offline keeps the closed field list, the rules ->
observations and the masking of secrets. The built-in stdlib engine stays the fallback.

Three layers of evidence:
- recorded tshark 4.6.9 EK outputs (fixtures/tshark/*.ek, recorded with the exact argv of tshark_argv on the lab
  captures and on the captures of ot_pcap_builders.py) replayed through a throw-away fake `tshark` executable:
  the whole subprocess path runs on any host, and the observations must equal the built-in engine's;
- the real tshark when it is installed (Toolbox, CI image, disposable ubuntu container): same parity;
- refusals / fallbacks: tshark absent, failing, unknown fields, timeouts, garbage output.
"""

import importlib.machinery
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ot_pcap_builders as B  # noqa: E402

BIN = Path(__file__).resolve().parents[2] / "ot" / "bin" / "ot-offline"
_loader = importlib.machinery.SourceFileLoader("ot_offline_tshark_t", str(BIN))
off = importlib.util.module_from_spec(importlib.util.spec_from_loader(_loader.name, _loader))
_loader.exec_module(off)

FIX = Path(__file__).resolve().parent / "fixtures" / "tshark"
LAB = ("plant-cell", "bms", "scada-dmz", "sensor-net-802154")
REAL_TSHARK = off.pcap_tshark.find_tshark()


def codes(r):
    return {o["id"].rsplit(".", 1)[0] for o in r["observations"]}


def capture_file(tmp_path, name):
    if name in LAB:
        return FIX / f"{name}.pcap"
    p = tmp_path / f"{name}.pcap"
    p.write_bytes(B.CAPTURES[name]())
    return p


def fake_tshark(tmp_path, ek=None, version="TShark (Wireshark) 4.6.9.", code=0, stderr="", log=True):
    """A throw-away executable standing for tshark: prints the recorded EK of the capture named by -r."""
    script = tmp_path / "tshark"
    script.write_text(f"""#!{sys.executable}
import json, os, sys
argv = sys.argv[1:]
if {log!r}:
    with open({str(tmp_path / 'argv.jsonl')!r}, 'a') as fh:
        fh.write(json.dumps({{"argv": argv, "env": dict(os.environ)}}) + "\\n")
if argv == ["-v"]:
    print({version!r}); sys.exit(0)
sys.stderr.write({stderr!r})
ek = {str(ek) if ek else None!r}
if ek is None:
    name = os.path.basename(argv[argv.index("-r") + 1])[:-5]
    ek = os.path.join({str(FIX)!r}, name + ".ek")
if os.path.exists(ek):
    sys.stdout.write(open(ek).read())
sys.exit({code})
""")
    script.chmod(0o755)
    return str(script)


def run(path, engine="auto", tshark=None, monkeypatch=None):
    monkeypatch.setattr(off, "PCAP_ENGINE", engine)
    if tshark is not None:
        monkeypatch.setattr(off.pcap_tshark, "find_tshark", lambda: tshark)
    with open(path, "rb") as fh:
        r = off.analyse("pcap", fh, path=str(path))
    json.dumps(r)
    return r


def argv_log(tmp_path):
    return [json.loads(x) for x in (tmp_path / "argv.jsonl").read_text().splitlines()]


ALL = LAB + tuple(B.CAPTURES)


# ── recorded tshark output: same observations as the built-in engine ───────────────────────────────────────
@pytest.mark.parametrize("name", ALL)
def test_recorded_tshark_matches_builtin_observations(name, tmp_path, monkeypatch):
    path = capture_file(tmp_path, name)
    t = run(path, tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    b = run(path, engine="builtin", monkeypatch=monkeypatch)
    assert t["summary"]["engine"] == "tshark" and b["summary"]["engine"] == "builtin"
    assert t["summary"]["tshark_version"] == "4.6.9" and t["ok"]
    assert all("bad FCS" in e for e in t["errors"]), t["errors"]
    assert codes(b) <= codes(t), (codes(b) - codes(t))
    extra = codes(t) - codes(b)
    # what only tshark adds: HTTP Basic on a non-standard port, GOOSE flags, SOME/IP, RTPS (no built-in dissector)
    assert extra <= {"pcap.http-basic-cleartext", "pcap.goose-simulation", "pcap.someip-services",
                     "pcap.rtps-unsecured"}, extra
    for proto in set(b["summary"]["protocols"]) & set(t["summary"]["protocols"]):
        assert t["summary"]["protocols"][proto]["operations"] == b["summary"]["protocols"][proto]["operations"] or \
            proto in ("s7comm",), proto


def test_recorded_lab_observations_and_severities(tmp_path, monkeypatch):
    r = run(FIX / "plant-cell.pcap", tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    sev = {o["id"].rsplit(".", 1)[0]: o["severity_hint"] for o in r["observations"]}
    assert sev["pcap.s7-plc-stop"] == "critical" and sev["pcap.modbus-unauthenticated-write"] == "high"
    assert sev["pcap.iec104-command"] == "high" and sev["pcap.enip-list-identity"] == "info"
    assert r["summary"]["enip_identities"][0]["product_name"]
    s = run(FIX / "scada-dmz.pcap", tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    assert "pcap.opcua-policy-none" in codes(s)
    assert s["summary"]["protocols"]["opcua"]["conversations"] >= 1


def test_tshark_only_protocols_from_recorded_output(tmp_path, monkeypatch):
    g = run(capture_file(tmp_path, "goose"), tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    pub = g["summary"]["goose_publishers"][0]
    assert pub["gocb_ref"] == "PROT1LD0/LLN0$GO$GCB1" and pub["frames"] == 3 and pub["state_changes"] == 1
    s = run(capture_file(tmp_path, "someip"), tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    assert s["summary"]["protocols"]["someip"]["conversations"] == 1
    w = run(FIX / "sensor-net-802154.pcap", tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    assert w["summary"]["ieee802154"]["6lowpan"] == 18                # upper layers decoded by tshark


def test_secrets_never_reach_the_output_with_tshark(tmp_path, monkeypatch):
    r = run(capture_file(tmp_path, "ocpp"), tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    blob = json.dumps(r)
    for secret in B.OCPP_SECRETS:
        assert secret not in blob, secret
    assert r["summary"]["ocpp"][0]["charging_station_identity"][0]["vendor"] == "ACME"
    m = run(FIX / "scada-dmz.pcap", tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    ek = (FIX / "scada-dmz.ek").read_text()
    user = json.loads([ln for ln in ek.splitlines() if "mqtt_username" in ln][0])["layers"]["mqtt_username"][0]
    assert user not in json.dumps(m)                      # masked to two characters + "…"
    con = [o for o in m["observations"] if o["id"].startswith("pcap.mqtt-cleartext-credentials")][0]
    assert con["evidence"]["connects"][0]["password_length"] > 0


# ── argv / environment of the tshark call ──────────────────────────────────────────────────────────────────
def test_tshark_argv_is_closed_and_hardened(tmp_path, monkeypatch):
    run(FIX / "bms.pcap", tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    calls = argv_log(tmp_path)
    assert calls[0]["argv"] == ["-v"]
    argv = calls[1]["argv"]
    assert argv[:2] == ["-n", "-r"] and argv[2].endswith("bms.pcap") and argv[3:5] == ["-T", "ek"]
    assert argv[5:7] == ["-c", str(off.pcap_builtin.MAX_PACKETS)]
    fields = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
    assert tuple(fields) == off.pcap_tshark.TSHARK_FIELDS
    for f in fields:                                       # no secret-bearing field is ever requested
        assert f not in ("mqtt.passwd", "uds.sa.key", "uds.sa.seed", "btsmp.long_term_key", "lorawan.frmpayload",
                         "http.cookie", "acse.password", "s7comm.param.pi.n_x.password", "http.file_data")
    assert "-x" not in argv and "-V" not in argv and "-w" not in argv and "-i" not in argv
    assert not any(a.startswith("lua_script") for a in argv)
    for env in (c["env"] for c in calls):
        assert env.get("HOME") == "/nonexistent" and "DARKMOON_LICENSE_KEY" not in env
        assert set(env) <= {"PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE"}


def test_tshark_subprocess_no_shell(monkeypatch):
    import subprocess
    seen = []
    real = subprocess.Popen

    def spy(argv, **kw):
        seen.append((argv, kw))
        return real([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE)
    monkeypatch.setattr(subprocess, "Popen", spy)
    rep = off.core.Report("pcap")
    assert list(off.pcap_tshark.tshark_rows("/usr/bin/tshark", "/tmp/x.pcap", rep)) == []
    argv, kw = seen[0]
    assert isinstance(argv, list) and kw["shell"] is False and kw["stdin"] == subprocess.DEVNULL
    assert kw["env"]["HOME"] == "/nonexistent"


# ── fallbacks: the built-in engine always answers ──────────────────────────────────────────────────────────
def test_no_tshark_means_builtin(tmp_path, monkeypatch):
    monkeypatch.setattr(off.pcap_tshark, "find_tshark", lambda: None)
    r = run(FIX / "plant-cell.pcap", monkeypatch=monkeypatch)
    assert r["summary"]["engine"] == "builtin" and r["errors"] == [] and "pcap.s7-plc-stop" in codes(r)


def test_bytes_input_keeps_the_builtin_engine(monkeypatch):
    monkeypatch.setattr(off.pcap_tshark, "find_tshark", lambda: "/nonexistent/tshark")
    r = off.analyse("pcap", (FIX / "bms.pcap").read_bytes())
    assert r["summary"]["engine"] == "builtin"


@pytest.mark.parametrize("kw,why", [
    (dict(code=1, stderr="tshark: The file \"x\" appears to be damaged or corrupt.\n"), "damaged"),
    (dict(version="something else"), "version"),
    (dict(version="TShark (Wireshark) 2.6.10."), "version"),
])
def test_tshark_failure_falls_back_to_builtin(kw, why, tmp_path, monkeypatch):
    empty = tmp_path / "empty.ek"
    empty.write_text("")
    r = run(FIX / "plant-cell.pcap", tshark=fake_tshark(tmp_path, ek=empty, **kw), monkeypatch=monkeypatch)
    assert r["ok"] and r["summary"]["engine"] == "builtin" and "pcap.s7-plc-stop" in codes(r)
    assert any("built-in engine used" in e for e in r["errors"])


def test_garbage_output_is_ignored_then_builtin(tmp_path, monkeypatch):
    junk = tmp_path / "junk.ek"
    junk.write_text('{"index":{}}\nnot json\n{"timestamp":"1","layers":"x"}\n' + "A" * 100 + "\n")
    r = run(FIX / "bms.pcap", tshark=fake_tshark(tmp_path, ek=junk), monkeypatch=monkeypatch)
    assert r["summary"]["engine"] == "builtin" and any("no packet" in e for e in r["errors"])


def test_unknown_fields_are_dropped_and_tshark_is_run_again(tmp_path, monkeypatch):
    script = tmp_path / "tshark"
    state = tmp_path / "n"
    script.write_text(f"""#!{sys.executable}
import os, sys
argv = sys.argv[1:]
if argv == ["-v"]:
    print("TShark (Wireshark) 3.6.2."); sys.exit(0)
n = int(open({str(state)!r}).read()) if os.path.exists({str(state)!r}) else 0
open({str(state)!r}, "w").write(str(n + 1))
if "goose.simulation" in argv or "someip.ports.udp:30490-30510" in argv:
    sys.stderr.write("tshark: Some fields aren't valid:\\n\\tgoose.simulation\\n"
                     "tshark: -o flag \\"someip.ports.udp:30490-30510\\" specifies unknown preference\\n")
    sys.exit(1)
sys.stdout.write(open({str(FIX / 'bms.ek')!r}).read())
""")
    script.chmod(0o755)
    r = run(FIX / "bms.pcap", tshark=str(script), monkeypatch=monkeypatch)
    assert r["summary"]["engine"] == "tshark" and r["summary"]["tshark_version"] == "3.6.2"
    assert any("goose.simulation" in e for e in r["errors"]) and state.read_text() == "2"
    assert "pcap.bacnet-writeproperty" in codes(r)


def test_tshark_deadline_kills_and_keeps_what_was_read(tmp_path, monkeypatch):
    script = tmp_path / "tshark"
    script.write_text(f"""#!{sys.executable}
import sys, time
if sys.argv[1:] == ["-v"]:
    print("TShark (Wireshark) 4.6.9."); sys.exit(0)
sys.stdout.write(open({str(FIX / 'bms.ek')!r}).read()); sys.stdout.flush()
time.sleep(60)
""")
    script.chmod(0o755)
    monkeypatch.setattr(off.pcap_tshark, "TSHARK_TIMEOUT", 2)
    t0 = time.time()
    r = run(FIX / "bms.pcap", tshark=str(script), monkeypatch=monkeypatch)
    assert time.time() - t0 < 30
    # tshark did not finish: the built-in engine covers the whole capture, tshark-only findings are merged
    assert r["summary"]["engine"] == "builtin+tshark" and r["summary"]["packets"] == 22
    assert r["summary"]["tshark_partial"]["packets"] == 22 and r["summary"]["tshark_partial"]["of"] == 22
    assert any("deadline" in e for e in r["errors"]) and "pcap.bacnet-writeproperty" in codes(r)


def test_large_capture_budget_merges_builtin_and_tshark_only_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(off.pcap_tshark, "TSHARK_PACKET_BUDGET", 2)
    r = run(capture_file(tmp_path, "goose"), tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    argv = argv_log(tmp_path)[1]["argv"]
    assert argv[argv.index("-c") + 1] == "2"
    assert r["summary"]["engine"] == "builtin+tshark" and r["summary"]["tshark_partial"]["of"] == 3
    assert "pcap.iec61850-l2" in codes(r) and "pcap.goose-simulation" in codes(r)
    sim = [o for o in r["observations"] if o["id"].startswith("pcap.goose-simulation")][0]
    assert sim["evidence"]["tshark_partial"] is True
    assert r["summary"]["tshark_partial"]["goose_publishers"][0]["gocb_ref"] == "PROT1LD0/LLN0$GO$GCB1"
    p = run(FIX / "plant-cell.pcap", tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    assert p["summary"]["engine"] == "builtin+tshark" and "pcap.s7-plc-stop" in codes(p)


def test_packet_count_is_linear_and_capped(tmp_path):
    f = tmp_path / "many.pcap"
    f.write_bytes(B.pcap([b"\0" * 60] * 200_000))
    t0 = time.time()
    with open(f, "rb") as fh:
        assert off.pcap_tshark.pcap_packet_count(fh) == 200_000 and fh.tell() == 0
    assert time.time() - t0 < 20
    with open(FIX / "bms.pcap", "rb") as fh:
        assert off.pcap_tshark.pcap_packet_count(fh) == 22
    import io
    assert off.pcap_tshark.pcap_packet_count(io.BytesIO(b"junk")) is None


def test_not_a_capture_is_refused_before_tshark(tmp_path, monkeypatch):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"GIF89a....")
    r = run(p, tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    assert r["ok"] is False and "bad magic" in r["errors"][0]
    assert not (tmp_path / "argv.jsonl").exists()


def test_find_tshark_only_returns_an_absolute_executable(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"relative:{tmp_path}")
    monkeypatch.setattr(off.pcap_tshark, "TSHARK_PATHS", ())
    assert off.pcap_tshark.find_tshark() is None
    t = tmp_path / "tshark"
    t.write_text("#!/bin/sh\n")
    assert off.pcap_tshark.find_tshark() is None                       # not executable
    t.chmod(0o755)
    assert off.pcap_tshark.find_tshark() == str(t.resolve())


# ── hand-written EK records for protocols without a recorded capture (mapping of the field model) ───────────
def ek_line(layers):
    return json.dumps({"timestamp": "1800000000000", "layers": layers})


HAND = [
    {"frame_time_epoch": ["1.0"], "frame_protocols": ["eth:ethertype:ip:tcp:tpkt:cotp:ses:pres:acse:mms"],
     "ip_src": ["10.0.0.5"], "ip_dst": ["10.0.0.11"], "tcp_srcport": ["50000"], "tcp_dstport": ["102"],
     "mms_confirmedServiceRequest": ["5"], "mms_domainId": ["PROT1LD0"]},
    {"frame_time_epoch": ["1.1"], "frame_protocols": ["eth:ethertype:ip:tcp:tpkt:cotp:ses:pres:mms"],
     "ip_src": ["10.0.0.5"], "ip_dst": ["10.0.0.11"], "tcp_srcport": ["50000"], "tcp_dstport": ["102"],
     "mms_confirmedServiceRequest": ["41"]},
    {"frame_time_epoch": ["2.0"], "frame_protocols": ["eth:ethertype:ip:tcp:dlms"], "ip_src": ["10.6.0.5"],
     "ip_dst": ["10.6.0.9"], "tcp_srcport": ["50001"], "tcp_dstport": ["4059"], "dlms_apdu": ["96"]},
    {"frame_time_epoch": ["2.1"], "frame_protocols": ["eth:ethertype:ip:tcp:dlms"], "ip_src": ["10.6.0.5"],
     "ip_dst": ["10.6.0.9"], "tcp_srcport": ["50001"], "tcp_dstport": ["4059"], "dlms_apdu": ["195"]},
    {"frame_time_epoch": ["3.0"], "frame_protocols": ["nordic_ble:btle:btl2cap:btsmp"], "btsmp_opcode": ["0x01"],
     "btsmp_sc_flag": ["False"], "btsmp_mitm_flag": ["False"]},
    {"frame_time_epoch": ["3.1"], "frame_protocols": ["nordic_ble:btle:btcommon"],
     "btle_advertising_header_pdu_type": ["0x00"], "btcommon_eir_ad_entry_device_name": ["Lock-42"]},
    {"frame_time_epoch": ["3.2"], "frame_protocols": ["nordic_ble:btle:btl2cap:btatt"], "btatt_opcode": ["0x12"]},
    {"frame_time_epoch": ["4.0"], "frame_protocols": ["loratap:lorawan"], "lorawan_msgtype": ["2"],
     "lorawan_fhdr_devaddr": ["0x26011bda"], "lorawan_fhdr_fcnt": ["10"]},
    {"frame_time_epoch": ["4.1"], "frame_protocols": ["loratap:lorawan"], "lorawan_msgtype": ["2"],
     "lorawan_fhdr_devaddr": ["0x26011bda"], "lorawan_fhdr_fcnt": ["3"]},
    {"frame_time_epoch": ["4.2"], "frame_protocols": ["loratap:lorawan"], "lorawan_msgtype": ["0"],
     "lorawan_join_request_devnonce": ["0x1234"], "lorawan_join_request_deveui": ["70b3d57ed0000001"]},
    {"frame_time_epoch": ["4.3"], "frame_protocols": ["loratap:lorawan"], "lorawan_msgtype": ["0"],
     "lorawan_join_request_devnonce": ["0x1234"], "lorawan_join_request_deveui": ["70b3d57ed0000001"]},
    {"frame_time_epoch": ["5.0"], "frame_protocols": ["wpan:zbee_nwk:zbee_aps"], "wpan_frame_type": ["1"],
     "wpan_security": ["False"], "wpan_version": ["0"], "wpan_fcs_ok": ["True"], "zbee_nwk_frame_type": ["0"],
     "zbee_nwk_security": ["False"]},
    {"frame_time_epoch": ["6.0"], "frame_protocols": ["eth:ethertype:ip:udp:dcerpc:pn_io"], "ip_src": ["10.7.0.1"],
     "ip_dst": ["10.7.0.2"], "udp_srcport": ["49152"], "udp_dstport": ["34964"], "dcerpc_opnum": ["3"]},
]


def test_hand_written_records_map_to_observations(tmp_path, monkeypatch):
    ek = tmp_path / "hand.ek"
    ek.write_text("\n".join(ek_line(x) for x in HAND) + "\n")
    p = tmp_path / "x.pcap"
    p.write_bytes(B.pcap([]))
    r = run(p, tshark=fake_tshark(tmp_path, ek=ek), monkeypatch=monkeypatch)
    c = codes(r)
    assert {"pcap.mms-write", "pcap.mms-program-control", "pcap.mms-no-acse-authentication",
            "pcap.dlms-unciphered-control", "pcap.dlms-no-ciphering", "pcap.ble-legacy-pairing",
            "pcap.ble-pairing-no-mitm", "pcap.ble-gatt-writes", "pcap.lorawan-fcnt-reset",
            "pcap.lorawan-devnonce-reuse", "pcap.zigbee-nwk-unsecured", "pcap.pnio-record-write",
            "pcap.ieee802154-unsecured-data"} <= c, c
    s = r["summary"]
    assert s["ble_device_names"] == ["Lock-42"] and s["lorawan"]["devaddrs"] == 1
    assert "70b3d57ed0000001" not in json.dumps(r)        # DevEUI kept as a hash only


def test_fuzzed_records_never_raise(tmp_path, monkeypatch):
    import random
    rnd = random.Random(7)
    keys = [f.replace(".", "_") for f in off.pcap_tshark.TSHARK_FIELDS]
    lines = []
    for _ in range(400):
        layers = {k: [rnd.choice(["", "0x", "-1", "1e9", "True", "x" * 50, str(rnd.randrange(1 << 32)),
                                  "[2,\"1\",\"Reset\",{}]", "‮"])]
                  for k in rnd.sample(keys, rnd.randrange(1, 12))}
        layers["frame_protocols"] = [":".join(rnd.sample(["eth", "ip", "tcp", "udp", "mbtcp", "s7comm", "cotp",
                                                          "enip", "bvlc", "dnp3", "iec60870_104", "opcua", "mqtt",
                                                          "http", "websocket", "kip", "coap", "can", "wpan",
                                                          "doip", "someip", "goose", "sv", "mms", "pn_dcp",
                                                          "pn_io", "ecat", "dlms", "btle", "lorawan", "rtps"], 4))]
        lines.append(ek_line(layers))
    ek = tmp_path / "fuzz.ek"
    ek.write_text("\n".join(lines) + "\n")
    p = tmp_path / "x.pcap"
    p.write_bytes(B.pcap([]))
    r = run(p, tshark=fake_tshark(tmp_path, ek=ek), monkeypatch=monkeypatch)
    assert r["ok"] and r["summary"]["engine"] == "tshark" and r["summary"]["packets"] == 400


# ── the real tshark (Toolbox / CI image / disposable container) ────────────────────────────────────────────
@pytest.mark.skipif(REAL_TSHARK is None, reason="tshark not installed on this host")
@pytest.mark.parametrize("name", ALL)
def test_real_tshark_parity(name, tmp_path, monkeypatch):
    path = capture_file(tmp_path, name)
    t = run(path, monkeypatch=monkeypatch)
    b = run(path, engine="builtin", monkeypatch=monkeypatch)
    assert t["summary"]["engine"] == "tshark", t["errors"]
    assert codes(b) <= codes(t), codes(b) - codes(t)
    rec = run(path, tshark=fake_tshark(tmp_path), monkeypatch=monkeypatch)
    if t["summary"]["tshark_version"] == "4.6.9":
        assert codes(rec) == codes(t)                       # the fixtures are what this tshark prints


@pytest.mark.skipif(REAL_TSHARK is None, reason="tshark not installed on this host")
def test_real_tshark_cli_end_to_end(tmp_path, monkeypatch):
    import io
    monkeypatch.setattr(off, "ALLOWED_ROOTS", (str(tmp_path),))
    p = tmp_path / "ocpp.pcap"
    p.write_bytes(B.ocpp_capture())
    buf = io.StringIO()
    assert off.main(["pcap", str(p)], stdout=buf) == 0
    r = json.loads(buf.getvalue())
    assert r["summary"]["engine"] == "tshark" and "pcap.ocpp-cleartext-websocket" in codes(r)
    for secret in B.OCPP_SECRETS:
        assert secret not in buf.getvalue()
    os.chmod(p, 0o644)
