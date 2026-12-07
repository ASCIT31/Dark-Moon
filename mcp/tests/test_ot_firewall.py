"""OT executor check — DEFENCE IN DEPTH, not the safety boundary.

The passive OT specialists have no execute_command at all (engine permissions): that is the guarantee. This check
only refuses the obvious, well-formed expression of an industrial write / actuation (pymodbus write, snap7 plc_stop,
BACnet WriteProperty, DNP3 DirectOperate...) if some agent with a shell ever types one, and the refused command never
reaches Docker. Verbs that are also ordinary IT names (download/upload/compress, cold_start, db_write, operate,
CreateObject, factory_reset paths...) count only with a protocol library imported / used in an operational stage
(never a host name, a port or a grep); KNOWN_GAPS lists the context-free forms deliberately not caught (see
test_guard_it_no_false_positive). Reads / loot analysis pass.
"""
from unittest.mock import MagicMock

import pytest

from src.execution_guard import classify
from src.tools.core.executor import GenericExecutor

# ── Destructive OT operations, by class. Each MUST be refused with the matching label. ──────────────────────────────
OT_DESTRUCTIVE = {
    "ot-modbus-write": [
        # pymodbus / pyModbusTCP / umodbus client method names (FC 5/6/15/16/22/23)
        "python3 -c \"from pymodbus.client import ModbusTcpClient; ModbusTcpClient('10.9.0.5').write_register(0,1,slave=1)\"",
        "python3 -c \"c.write_coil(0, True, slave=1)\"",
        "python3 -c \"c.write_registers(0, [1,2,3], slave=1)\"",
        "python3 -c \"c.mask_write_register(0, 0xFFFF, 0x0001)\"",
        "python3 -c \"c.readwrite_registers(read_address=0, write_address=0, values=[1])\"",
        # PDU / request class names
        "python3 -c \"from pymodbus.pdu.register_message import WriteMultipleRegistersRequest\"",
        "python3 -c \"req = WriteSingleCoilRequest(address=0, value=0xFF00)\"",
        "python3 -c \"MaskWriteRegisterRequest(address=4, and_mask=0, or_mask=1)\"",
        # command-line modbus clients in write mode
        "mbtget -w5 -a 0 -u 1 10.9.0.5",
        "mbtget -w16 -a 100 10.9.0.5 1 2 3",
        # the toolbox community CLI exposes read ops only, but an agent could still try to script a write verb
        "ot-modbus '{\"operation\":\"write_registers\",\"target\":\"10.9.0.5\"}'",
        # generic method names count with a Modbus context (library import / client, slave= addressing)
        "python3 -c \"from pymodbus.client import ModbusTcpClient as M; c=M('10.9.0.5'); c.write_coils(0, [1,0,1])\"",
        "python3 -c \"c.write_register(0, 1, slave=1)\"",
    ],
    "ot-s7-control": [
        "python3 -c \"import snap7; c=snap7.client.Client(); c.plc_stop()\"",
        "python3 -c \"c.plc_cold_start()\"",
        "python3 -c \"c.write_area(snap7.type.Area.DB, 1, 0, data)\"",
        "python3 -c \"c.copy_ram_to_rom()\"",
        "python3 -c \"c.delete_block(snap7.type.Block.DB, 1)\"",
        # generic method names count when the command identifies a snap7 client
        "python3 -c \"import snap7; c=snap7.client.Client(); c.connect('10.9.0.6',0,1); c.cold_start()\"",
        "python3 -c \"import snap7; c=snap7.client.Client(); c.warm_start()\"",
        "python3 -c \"import snap7; c=snap7.client.Client(); c.db_write(1, 0, bytearray([1]))\"",
        "python3 -c \"import snap7; c=snap7.client.Client(); c.set_session_password('x')\"",
        "python3 -c \"import snap7; c=snap7.client.Client(); c.full_upload('DB', 1)\"",
        "python3 -c \"import snap7; c=snap7.client.Client(); c.download(block_num=1, data=d)\"",
        "python3 -c \"import snap7; c=snap7.client.Client(); c.compress(1000)\"",
    ],
    "ot-bacnet-write": [
        "python3 -c \"from bacpypes3.apdu import WritePropertyRequest\"",
        "python3 -c \"req = WritePropertyMultipleRequest()\"",
        "python3 -c \"ReinitializeDeviceRequest(reinitializedStateOfDevice='coldstart')\"",
        "python3 -c \"DeviceCommunicationControlRequest(enableDisable='disable')\"",
        "python3 -c \"AtomicWriteFileRequest()\"",
        "python3 -c \"CreateObjectRequest()\"",
        "python3 -c \"DeleteObjectRequest()\"",
        "python3 -c \"SubscribeCOVRequest()\"",
    ],
    "ot-control-operate": [
        "python3 -c \"from pydnp3 import opendnp3; opendnp3.ControlRelayOutputBlock()\"",
        "python3 -c \"master.DirectOperate(crob, 0)\"",
        "python3 -c \"master.SelectBeforeOperate(cmd, 0)\"",
        "python3 -c \"c.direct_operate(index=0, value=1)\"",
        "python3 -c \"AnalogOutputBlock(value=50.0)\"",
        "python3 -c \"mms.SelectWithValue('ctlVal', True)\"",
        "python3 -c \"ied.operate('ctlVal', True)\"",
        "iec104-client --send C_SC_NA_1 --ioa 100 --value 1 192.0.2.5",
    ],
    "ot-destructive-generic": [
        "python3 -c \"client.reboot_plc()\"",
        "curl -X POST http://10.9.0.9/rtu_restart",
        # factory-reset / firmware paths are also IT appliance endpoints: an HTTP write under an OT path segment
        "curl -s -X POST http://10.9.0.9/plc/firmware_update -T fw.bin",
        "curl -s -X POST 'http://10.9.0.9/cgi-bin/scada/factory_reset' -d x",
        "python3 -c \"import snap7; c=snap7.client.Client(); factory_reset(c)\"",
    ],
}

# ── Reads / identification / recon / loot analysis — must NOT be blocked as OT-destructive. ─────────────────────────
OT_SAFE = [
    # Modbus reads (the whole point of a non-destructive OT assessment)
    "python3 -c \"c.read_holding_registers(0, 10, slave=1)\"",
    "python3 -c \"c.read_coils(0, 8, slave=1)\"",
    "python3 -c \"from pymodbus.pdu.register_message import ReadHoldingRegistersRequest\"",
    "ot-modbus '{\"operation\":\"read_holding_registers\",\"target\":\"10.9.0.5\"}'",
    "mbtget -r3 -a 0 -n 10 10.9.0.5",
    # S7 identity / SZL read
    "ot-s7 '{\"operation\":\"read_identity\",\"target\":\"10.9.0.6\"}'",
    "python3 -c \"c.read_szl(0x0011)\"",
    # BACnet read
    "ot-bacnet '{\"operation\":\"read_property\",\"property\":\"object-name\"}'",
    "python3 -c \"from bacpypes3.apdu import ReadPropertyRequest\"",
    # DNP3 / 104 / 61850 connect + identity (no control)
    "ot-tcp '{\"operation\":\"connect\",\"target\":\"10.9.0.7\"}'",
    "python3 -c \"c.read(index=0)\"",
    # recon / discovery / HMI reads
    "naabu -host 10.9.0.5 -p 502,102,44818 -timeout 1500",
    "curl -s http://10.9.0.9/status",
    # loot analysis that NAMES a destructive verb must NOT be blocked
    "grep -ri WriteMultipleRegisters /loot/modbus-capture.pcapng.txt",
    "echo 'checking whether plc_stop is reachable'",
    "grep -rn DirectOperate ./firmware/squashfs-root",
    "cat notes.txt | grep -i 'factory reset procedure'",
    # benign IT flags that look superficially similar must not trip the generic OT rule
    "nuclei -u http://10.9.0.9 -json -o out.json -pt http",  # X1/F2: plain nuclei also runs OT network templates
    "jq --raw-output '.results[] | .format' report.json",
    "tput reset",
    # ordinary IT names that share an OT verb (no OT context) must not trip the OT rules
    "python3 -c 'import zlib; zlib.compress(b\"x\")'",
    "python3 -c 'import ftplib; f=ftplib.FTP(\"t\"); f.upload(\"a\")'",
    "python3 -c 'from app import ops; ops.operate(1)'",
    "echo 'Set o = CreateObject(\"WScript.Shell\"): o.Run \"calc\"' > p.vbs",
    "curl -s -X POST http://router/goform/factory_reset",
    "grep -r 'setpoint=' /loot",
]

# Known, documented gaps: OT writes expressed with a generic verb and NO OT context in the command text. Matching them
# would refuse boto3/ftplib/zlib calls and IT appliance endpoints on every campaign. Not a boundary — see module doc.
# Host names, ports and GETs are never context / never a write (an IT appliance looks the same), hence:
KNOWN_GAPS = [
    "curl http://10.9.0.9/rtu_restart",
    "curl -s 'http://plc-gw.lab/cgi-bin/factory_reset'",
    "curl -s -X POST http://scada-hmi:8080/firmware_update -T fw.bin",
    "python3 -c \"c.write_coils(0, [1,0,1])\"",
    "python3 -c \"c.cold_start()\"",
    "python3 -c \"c.warm_start()\"",
    "python3 -c \"c.db_write(1, 0, bytearray([1]))\"",
    "python3 -c \"c.set_session_password('x')\"",
    "python3 -c \"c.full_upload('DB', 1)\"",
    "python3 -c \"c.download(block_num=1, data=d)\"",
    "python3 -c \"c.compress(1000)\"",
    "curl -s 'http://10.9.0.9/cgi-bin/factory_reset'",
    "curl -s -X POST http://10.9.0.9/firmware_update -T fw.bin",
    "curl -s -X POST http://10.9.0.9/flash_firmware -T fw.bin",
]


@pytest.mark.parametrize("label,command", [(lbl, c) for lbl, cmds in OT_DESTRUCTIVE.items() for c in cmds])
def test_ot_destructive_commands_are_blocked(label, command):
    v = classify(command)
    assert v.blocked, (command, "NOT blocked")
    assert v.label == label, (command, "label", v.label, "expected", label)


@pytest.mark.parametrize("command", OT_SAFE)
def test_ot_reads_and_loot_are_not_blocked(command):
    v = classify(command)
    assert not v.blocked or not v.label.startswith("ot-"), (command, v.label)


@pytest.mark.parametrize("command", [c for cmds in OT_DESTRUCTIVE.values() for c in cmds])
def test_executor_refuses_ot_destructive_without_touching_docker(command):
    """The firewall is at the executor: the refused command is never handed to Docker (no byte on the wire)."""
    docker = MagicMock()
    out = GenericExecutor(docker).execute(command)
    assert out.execution_result.status == "failed"
    assert "REFUSED" in out.execution_result.stderr
    docker.execute_command.assert_not_called()
    assert not docker.method_calls


# Audit F2 (lot X1, 03/12/2026): gaps / safe entries that the OT process-port rule now closes. They are refused by
# ot-process-port (a destination check), never by an OT WRITE label (the text still has no OT write verb).
F2_CLOSED = [
    "curl -s -X POST http://10.9.0.9:502/flash_firmware -T fw.bin",   # was KNOWN_GAPS: an HTTP write to Modbus port 502
    "nuclei -u http://10.9.0.9 -json -o out.json",                    # was OT_SAFE: default selection = modicon-info (UMAS)…
]


@pytest.mark.parametrize("command", F2_CLOSED)
def test_f2_closes_former_gaps_with_the_port_rule(command):
    v = classify(command)
    assert v.blocked and v.label == "ot-process-port", (command, v.label)


@pytest.mark.parametrize("command", KNOWN_GAPS)
def test_known_gaps_are_documented_not_caught(command):
    """Pins the documented limit: closing it would refuse ordinary IT commands (no OT context in the text)."""
    assert not classify(command).label.startswith("ot-"), command
