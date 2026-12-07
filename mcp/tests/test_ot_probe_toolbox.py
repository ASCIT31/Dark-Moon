"""W13 — darkmoon_ot_probe, Toolbox side only (ot/bin/ot-probe, ot/lib/darkmoon_ot_probe): wire guard, runner
refusals, derivation of the shipped wrappers from the archive, and every catalogued operation against an ephemeral
LOCAL simulator through the runner. Standard library + pytest only: no import of the MCP server code, so this file
also runs inside the Toolbox image with its own Python
(``docker run --rm --network none -v <worktree>:/w:ro darkmoon-min/darkmoon:int …``); there, as root, the runner is
started with the SAME sandbox prefix as the workflow (setpriv nobody, env -i, prlimit, timeout).
"""
import json
import os
import socket
import struct
import subprocess
import sys
from unittest import mock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from ot_probe_labs import (OT_LIB, REPO, Lab, bacnet_handler, enip_handler, http_handler, knx_handler,  # noqa: E402
                           modbus_handler, ocpp_handler, opcua_handler, run_runner, s7_handler)

sys.path.insert(0, OT_LIB)
from darkmoon_ot_probe import catalog as tb_catalog, policy as tb_policy, wire  # noqa: E402
sys.path.remove(OT_LIB)


# ── every catalogued operation, through the runner, against a local simulator ───────────────────────────────────
def _ok(code, out):
    assert code == 0 and out["ok"] is True, out
    assert out["wire"]["guard_refused"] is None and out["probe"]["target"] == "127.0.0.1"
    return out


def _args(op, port, **extra):
    return {"target": "127.0.0.1", "port": port, "operation": op, "deadline_ms": 5000, **extra}


@pytest.mark.parametrize("op,extra,fc", [
    ("read_coils", {"unit_id": 1, "address": 0, "count": 8}, 1),
    ("read_discrete_inputs", {"unit_id": 1, "address": 0, "count": 8}, 2),
    ("read_holding_registers", {"unit_id": 1, "address": 10, "count": 10}, 3),
    ("read_input_registers", {"unit_id": 2, "address": 0, "count": 1}, 4),
    ("read_device_identification", {"unit_id": 1}, 43),
])
def test_modbus_reads(op, extra, fc):
    lab = Lab(modbus_handler)
    out = _ok(*run_runner("modbus", _args(op, lab.port, **extra)))
    assert [d[7] for d in lab.received] == [fc] and out["wire"]["writes"] == 1
    lab.close()


def test_s7_enip_opcua_http_ocpp_knx_bacnet_and_connects():
    cases = [
        ("s7", "read_identity", s7_handler, False, {"rack": 0, "slot": 1}, "6ES7 214-1AG40-0XB0"),
        ("s7", "connect", s7_handler, False, {"rack": 0, "slot": 2}, "connected"),
        ("enip", "list_identity", enip_handler, False, {}, "LAB-ENIP-ADAPTER"),
        ("enip", "connect", enip_handler, False, {}, "connected"),
        ("opcua", "connect", opcua_handler, False, {}, "acknowledged"),
        ("http", "get", http_handler, False, {"path": "/index.html", "tls": False}, "LAB HMI Overview"),
        ("ocpp", "handshake", ocpp_handler, False,
         {"ws_path": "/ocpp", "ocpp_version": "1.6", "tls": False, "identity": "DMPROBE0123456789AB",
          "tls_trust": "", "tls_server_name": "", "client_cert": "", "basic_auth": ""}, "upgrade_accepted"),
        ("knx", "description", knx_handler, True, {}, "LAB-KNX-IPGW"),
        ("bacnet", "read_property", bacnet_handler, True,
         {"object_type": 8, "object_instance": 4194303, "property": 77}, "LAB-BACNET-DEV"),
        ("iec61850", "connect", lambda conn, lab: lab.recv(conn), False, {}, "connected"),
    ]
    for proto, op, handler, udp, extra, needle in cases:
        lab = Lab(handler, udp=udp)
        out = _ok(*run_runner(proto, _args(op, lab.port, **extra)))
        assert needle in json.dumps(out), (proto, op, out)
        assert out["wire"]["writes"] <= tb_catalog.max_writes(proto, op)
        lab.close()


def test_sandbox_prefix_is_effective_in_the_toolbox():
    """Only meaningful as root with setpriv (Toolbox image): the probe process runs as nobody, empty environment."""
    from ot_probe_labs import SANDBOX_PREFIX, sandbox_available
    if not sandbox_available():
        pytest.skip("needs root + setpriv/prlimit (run inside the Toolbox image)")
    p = subprocess.run(SANDBOX_PREFIX + [sys.executable, "-I", "-c",
                                         "import os, json; print(json.dumps([os.getuid(), os.getgid(), "
                                         "os.getgroups(), sorted(os.environ)]))"],
                       capture_output=True, text=True, timeout=30)
    uid, gid, groups, env = json.loads(p.stdout)
    assert (uid, gid, groups) == (65534, 65534, []) and set(env) <= {"PATH", "LANG", "HOME", "LC_CTYPE"}


def test_toolbox_policy_refuses_mapped_and_non_canonical_literals():
    nets = tb_policy.parse_scope(["10.20.0.0/24"])
    for bad in ("::ffff:10.20.0.5", "010.20.0.5", "10.20.0.5 ", "plc1.lab", "10.20.0.5%eth0", 167772165):
        with pytest.raises(tb_policy.PolicyError):
            tb_policy.check_ip(bad, nets, local=frozenset())


def test_disabled_operations_are_also_refused_by_the_shipped_wrappers():
    sys.path.insert(0, OT_LIB)
    try:
        from darkmoon_ot_probe import ot_bacnet, ot_ocpp
    finally:
        sys.path.remove(OT_LIB)
    base = {"target": "10.20.0.5", "port": 47808, "deadline_ms": 1000}
    with pytest.raises(ValueError):
        ot_bacnet.validate(json.dumps({**base, "operation": "who_is"}))
    oc = {"target": "10.20.0.5", "port": 80, "deadline_ms": 1000, "ws_path": "", "ocpp_version": "1.6", "tls": False,
          "identity": "DMPROBE0001", "tls_trust": "", "tls_server_name": "", "client_cert": "", "basic_auth": ""}
    for op in ("boot", "tls_compare"):
        with pytest.raises(ValueError):
            ot_ocpp.validate(json.dumps({**oc, "operation": op}))
    ot_ocpp.validate(json.dumps({**oc, "operation": "handshake"}))
    assert ot_bacnet.ALLOW_LOOPBACK is False and ot_ocpp.ALLOW_LOOPBACK is False


def test_runner_refuses_while_emergency_stop_is_set(tmp_path, capsys):
    sys.path.insert(0, OT_LIB)
    try:
        from darkmoon_ot_probe import runner
    finally:
        sys.path.remove(OT_LIB)
    stop = tmp_path / "STOP"
    stop.write_text("")
    with mock.patch.object(tb_catalog, "STOP_FLAG", str(stop)), \
            mock.patch.object(socket.socket, "connect", side_effect=AssertionError("socket")):
        code = runner.main(["modbus", json.dumps({"target": "10.20.0.5", "port": 502, "operation": "connect",
                                                  "deadline_ms": 1000}), '["10.20.0.0/24"]', '{}'])
    assert code == 6 and json.loads(capsys.readouterr().out)["ok"] is False


@pytest.mark.parametrize("protocol,args", [
    ("modbus", {"target": "10.20.0.5", "port": 502, "operation": "write_single_register", "deadline_ms": 1000}),
    ("ocpp", {"target": "10.20.0.5", "port": 80, "operation": "boot", "deadline_ms": 1000}),
    ("bacnet", {"target": "10.20.0.5", "port": 47808, "operation": "who_is", "deadline_ms": 1000}),
    ("ocpi", {"target": "10.20.0.5", "port": 443, "operation": "versions", "deadline_ms": 1000}),
    ("dnp3", {"target": "10.20.0.5", "port": 20000, "operation": "connect", "deadline_ms": 1000}),
])
def test_runner_closed_catalogue(protocol, args, capsys):
    sys.path.insert(0, OT_LIB)
    try:
        from darkmoon_ot_probe import runner
    finally:
        sys.path.remove(OT_LIB)
    with mock.patch.object(socket.socket, "connect", side_effect=AssertionError("socket")):
        assert runner.main([protocol, json.dumps(args), '["10.20.0.0/24"]', '{}']) == 7
    assert json.loads(capsys.readouterr().out)["refused"] is True


# ── wire guard: independent byte-level rules, before the kernel ─────────────────────────────────────────────────
def _mb(fc, body):
    pdu = bytes([fc]) + body
    return struct.pack(">HHHB", 1, 0, len(pdu) + 1, 1) + pdu


def _s7(rosctr, param, data=b""):
    s7 = bytes([0x32, rosctr, 0, 0, 1, 0]) + struct.pack(">HH", len(param), len(data)) + param + data
    p = bytes([2, 0xF0, 0x80]) + s7
    return struct.pack(">BBH", 3, 0, len(p) + 4) + p


def _ws(opcode, payload=b"x"):
    return bytes([0x80 | opcode, 0x80 | len(payload)]) + b"\0\0\0\0" + payload


@pytest.mark.parametrize("protocol,operation,index,frame", [
    ("modbus", "read_holding_registers", 0, _mb(6, struct.pack(">HH", 1, 0xFF00))),          # write single register
    ("modbus", "read_holding_registers", 0, _mb(16, struct.pack(">HHB", 0, 1, 2) + b"\0\1")),  # write multiple
    ("modbus", "read_coils", 0, _mb(5, struct.pack(">HH", 1, 0xFF00))),                       # write single coil
    ("modbus", "read_coils", 0, _mb(8, b"\0\1\0\0")),                                         # diagnostics restart
    ("modbus", "read_coils", 0, _mb(3, struct.pack(">HH", 0, 1))),                            # FC of another op
    ("modbus", "read_holding_registers", 0, _mb(3, struct.pack(">HH", 0, 125))),              # qty out of bounds
    ("modbus", "read_device_identification", 0, _mb(43, bytes([13, 0, 0]))),                  # MEI 13 (CANopen)
    ("s7", "read_identity", 1, _s7(1, bytes([0x29, 0, 0, 0, 0, 0, 9]) + b"P_PROGRAM")),        # PLC stop
    ("s7", "read_identity", 1, _s7(1, bytes([0x28, 0, 0, 0, 0, 0, 0, 0xFD, 0, 0]) + b"P_PROGRAM")),  # start
    ("s7", "read_identity", 1, _s7(1, bytes([0x05, 1, 0x12, 0x0A, 0x10, 2, 0, 1, 0, 1, 0x84, 0, 0, 0]),
                                   b"\x00\x04\x00\x08\x01")),                                 # write var
    ("s7", "read_identity", 1, _s7(1, bytes([0x04, 1, 0x12, 0x0A, 0x10, 2, 0, 1, 0, 1, 0x84, 0, 0, 0]))),  # read var
    ("s7", "read_identity", 1, _s7(7, bytes([0, 1, 0x12, 4, 0x11, 0x45, 1, 0]))),            # security (password)
    ("s7", "read_identity", 1, _s7(7, bytes([0, 1, 0x12, 4, 0x11, 0x44, 1, 0]),
                                   b"\xff\x09\x00\x04\x01\x31\x00\x00")),                     # SZL 0x0131
    ("s7", "connect", 0, _s7(1, bytes([0xF0, 0, 0, 1, 0, 1, 1, 0xE0]))),                      # not a COTP CR first
    ("enip", "list_identity", 0, struct.pack("<HHII8sI", 0x65, 4, 0, 0, b"\0" * 8, 0)),       # RegisterSession
    ("enip", "list_identity", 0, struct.pack("<HHII8sI", 0x6F, 0, 1, 0, b"\0" * 8, 0)),       # SendRRData
    ("bacnet", "read_property", 0, b"\x81\x0a\x00\x11\x01\x04\x00\x05\x01\x0f\x0c\x02\x00\x00\x01\x19\x55"),  # Write
    ("bacnet", "read_property", 0, b"\x81\x0a\x00\x0c\x01\x04\x00\x05\x01\x11\x09\x00"),      # DCC
    ("bacnet", "read_property", 0, b"\x81\x0b\x00\x0c\x01\x20\xff\xff\x00\xff\x10\x08"),      # broadcast Who-Is
    ("knx", "search", 0, struct.pack(">BBHH", 6, 0x10, 0x0420, 14) + bytes(8)),                # tunnelling request
    ("knx", "search", 0, struct.pack(">BBHH", 6, 0x10, 0x0203, 14) + bytes(8)),                # other op's service
    ("opcua", "get_endpoints", 2, b"MSGF" + struct.pack("<I", 32) + bytes(16) + bytes([1, 0]) +
     struct.pack("<H", 673) + bytes(4)),                                                      # WriteRequest
    ("opcua", "get_endpoints", 2, b"MSGF" + struct.pack("<I", 32) + bytes(16) + bytes([1, 0]) +
     struct.pack("<H", 712) + bytes(4)),                                                      # CallRequest
    ("opcua", "get_endpoints", 1, b"OPNF" + struct.pack("<I", 60) + b"http://opcfoundation.org/UA/SecurityPolicy#"
     b"Basic256" + bytes(8)),                                                                 # secure policy
    ("opcua", "connect", 0, b"MSGF" + struct.pack("<I", 8)),                                  # not Hello first
    ("http", "get", 0, b"POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}"),
    ("http", "get", 0, b"GET /a?b=1 HTTP/1.1\r\nHost: x\r\n\r\n"),
    ("http", "get", 0, b"GET /a HTTP/1.1\r\nHost: x\r\nCookie: s=1\r\n\r\n"),
    ("http", "get", 0, b"GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\n\r\n"),           # pipelined
    ("ocpp", "handshake", 1, _ws(1, b'[2,"1","RemoteStartTransaction",{}]')),                 # an OCPP CALL
    ("ocpp", "handshake", 1, _ws(1, b'[2,"1","BootNotification",{}]')),
    ("ocpp", "handshake", 0, b"GET /ocpp/X HTTP/1.1\r\nHost: x\r\n\r\n"),                       # no upgrade header
    ("iec61850", "connect", 0, b"\x03\x00\x00\x16"),                                           # no write rule at all
    ("tcp", "connect", 0, b"\x05\x64"),
])
def test_wire_rules_refuse_writes_and_other_services(protocol, operation, index, frame):
    with pytest.raises(wire.WireRefused):
        wire.check_outgoing(protocol, operation, index, frame)


def test_wire_rules_accept_what_the_shipped_wrappers_build():
    sys.path.insert(0, OT_LIB)
    try:
        from darkmoon_ot_probe import ot_bacnet, ot_enip, ot_knx, ot_modbus, ot_opcua, ot_s7
    finally:
        sys.path.remove(OT_LIB)
    for op, extra in (("read_coils", {"address": 0, "count": 80}), ("read_holding_registers", {"address": 9, "count": 10}),
                      ("read_device_identification", {})):
        wire.check_outgoing("modbus", op, 0, ot_modbus.build({"operation": op, "unit_id": 1, **extra}, 5))
    plan = [ot_s7.cotp_cr(0, 1), ot_s7.setup_comm(), ot_s7.szl_read(0x0011), ot_s7.szl_read(0x001C)]
    for i, f in enumerate(plan):
        wire.check_outgoing("s7", "read_identity", i, f)
    wire.check_outgoing("enip", "list_identity", 0, ot_enip.build())
    wire.check_outgoing("bacnet", "read_property", 0, ot_bacnet.read_property(7, 8, 4194303, 77, None))
    wire.check_outgoing("knx", "search", 0, ot_knx.build("search"))
    url = "opc.tcp://10.20.0.5:4840"
    for i, f in enumerate([ot_opcua.hel(url), ot_opcua.opn(1), ot_opcua.get_endpoints(1, 2, 2, url),
                           ot_opcua.clo(1, 2, 3)]):
        wire.check_outgoing("opcua", "get_endpoints", i, f)


def _udp_sink():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(0.3)
    return s


def test_wire_guard_blocks_a_write_before_the_kernel():
    sink = _udp_sink()
    port = sink.getsockname()[1]
    g = wire.WireGuard("modbus", "read_holding_registers", "127.0.0.1", port, 1)
    with g:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("127.0.0.1", port))
        with pytest.raises(ConnectionAbortedError):
            s.send(_mb(6, struct.pack(">HH", 1, 0xFF00)))
        s.close()
    assert "function code 6" in g.refused
    with pytest.raises(socket.timeout):
        sink.recv(100)          # nothing reached the "device"
    sink.close()


def test_wire_guard_pins_destination_and_counts_writes():
    sink = _udp_sink()
    port = sink.getsockname()[1]
    ok = _mb(3, struct.pack(">HH", 0, 1))
    g = wire.WireGuard("modbus", "read_holding_registers", "127.0.0.1", port, 1)
    with g:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with pytest.raises(ConnectionAbortedError):
            s.connect(("127.0.0.2", port))                    # another destination
        with pytest.raises(ConnectionAbortedError):
            s.sendto(ok, ("127.0.0.1", port + 1))             # another port
        s.connect(("127.0.0.1", port))
        s.send(ok)                                            # the one allowed read
        with pytest.raises(ConnectionAbortedError):
            s.send(ok)                                        # a second write
        s.close()
        with pytest.raises(ConnectionAbortedError):
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # no other socket family
    assert sink.recv(100) == ok
    with pytest.raises(socket.timeout):
        sink.recv(100)
    t = g.transcript()
    assert t["writes"] == 1 and t["records"][0] == {"dir": "out", "bytes": len(ok), "hex": ok.hex(),
                                                    "truncated": False}
    sink.close()
    # the patches are gone after the block
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(b"x", ("127.0.0.1", port))
    s.close()


# ── the real ot-probe entry point (no test switch): loopback is refused before any socket ────────────────────────
def test_cli_refuses_loopback_scope_and_target():
    script = os.path.join(REPO, "ot", "bin", "ot-probe")
    args = json.dumps({"target": "127.0.0.1", "port": 502, "operation": "read_coils", "unit_id": 1, "address": 0,
                       "count": 1, "deadline_ms": 1000})
    p = subprocess.run([sys.executable, "-I", "-B", script, "modbus", args, '["127.0.0.1/32"]', '{}'], capture_output=True,
                       text=True, timeout=30)
    assert p.returncode == 7 and json.loads(p.stdout)["refused"] is True
    p = subprocess.run([sys.executable, "-I", "-B", script, "modbus", args, '["10.20.0.0/24"]', '{}'], capture_output=True,
                       text=True, timeout=30)
    assert p.returncode == 7 and "loopback" in json.loads(p.stdout)["error"]


def test_cli_refuses_its_own_addresses_and_out_of_scope():
    script = os.path.join(REPO, "ot", "bin", "ot-probe")
    sys.path.insert(0, OT_LIB)
    try:
        from darkmoon_ot_probe import policy
        own = sorted(a for a in policy.local_addresses() if a.version == 4 and not a.is_loopback)
    finally:
        sys.path.remove(OT_LIB)
    if own:
        net = f"{own[0]}/32"
        args = json.dumps({"target": str(own[0]), "port": 502, "operation": "connect", "deadline_ms": 1000})
        p = subprocess.run([sys.executable, "-I", "-B", script, "modbus", args, json.dumps([net]), '{}'],
                           capture_output=True, text=True, timeout=30)
        assert p.returncode == 7 and "own addresses" in json.loads(p.stdout)["error"]
    args = json.dumps({"target": "10.30.0.5", "port": 502, "operation": "connect", "deadline_ms": 1000})
    p = subprocess.run([sys.executable, "-I", "-B", script, "modbus", args, '["10.20.0.0/24"]', '{}'],
                       capture_output=True, text=True, timeout=30)
    assert p.returncode == 7 and "outside" in json.loads(p.stdout)["error"]


# ── W18: port policy and public scope, re-checked in the Toolbox ────────────────────────────────────────────────
def _runner():
    sys.path.insert(0, OT_LIB)
    try:
        from darkmoon_ot_probe import runner
    finally:
        sys.path.remove(OT_LIB)
    return runner


@pytest.mark.parametrize("protocol,port,ports", [
    ("iec61850", 2404, {}), ("iec61850", 20000, {"iec61850": [20000]}), ("modbus", 2404, {"modbus": [2404]}),
    ("iec61850", 4840, {}), ("http", 502, {}), ("modbus", 5020, {"s7": [5020]}), ("modbus", 5020, {"dnp3": [5020]}),
    ("modbus", 5020, {"modbus": ["5020"]}), ("modbus", 5020, []),
])
def test_runner_port_policy(protocol, port, ports, capsys):
    runner = _runner()
    args = {"target": "10.20.0.5", "port": port, "operation": "connect" if protocol != "http" else "get",
            "deadline_ms": 1000, **({"path": "/", "tls": False} if protocol == "http" else {})}
    with mock.patch.object(socket.socket, "connect", side_effect=AssertionError("socket")):
        assert runner.main([protocol, json.dumps(args), '["10.20.0.0/24"]', json.dumps(ports)]) == 7
    assert "port" in json.loads(capsys.readouterr().out)["error"]


def test_runner_accepts_standard_port_and_operator_derogation():
    lab = Lab(modbus_handler)
    code, out = run_runner("modbus", _args("connect", lab.port), ports={"modbus": [lab.port]})
    assert code == 0 and out["ok"] is True and "port_policy" in out["probe"]["checks"]
    code, out = run_runner("modbus", _args("connect", lab.port), ports={})
    assert code == 7 and "port" in out["error"]
    lab.close()


def test_cli_without_ports_argument_is_refused():
    script = os.path.join(REPO, "ot", "bin", "ot-probe")
    args = json.dumps({"target": "10.20.0.5", "port": 502, "operation": "connect", "deadline_ms": 1000})
    p = subprocess.run([sys.executable, "-I", "-B", script, "modbus", args, '["10.20.0.0/24"]'],
                       capture_output=True, text=True, timeout=30)
    assert p.returncode == 7 and "usage" in json.loads(p.stdout)["error"]


@pytest.mark.parametrize("scope", ["8.8.0.0/16", "100.64.0.0/16", "2001:db8::/48", "11.0.0.0/24"])
def test_policy_refuses_public_networks(scope):
    with pytest.raises(tb_policy.PolicyError):
        tb_policy.parse_scope([scope])


@pytest.mark.parametrize("scope", ["203.0.113.7/32", "2001:db8::5/128", "172.17.0.0/16", "fd12::/64"])
def test_policy_accepts_private_networks_and_public_hosts(scope):
    assert tb_policy.parse_scope([scope])
