"""The closed catalogue of darkmoon_ot_probe (Toolbox side). The MCP keeps an identical copy (parity test).

protocol -> {"module", "port" (default), "transport", "operations": {operation: max application writes}}.
An operation that is not listed does not exist: there is no write, command, actuation, session or fuzzing entry,
and the per-wrapper allow-lists (``validate``) and frame checks (``final_check``) refuse them a second time.
"""

CATALOG = {
    "modbus": {"module": "ot_modbus", "port": 502, "transport": "tcp",
               "operations": {"connect": 0, "read_coils": 1, "read_discrete_inputs": 1, "read_holding_registers": 1,
                              "read_input_registers": 1, "read_device_identification": 1}},
    "s7": {"module": "ot_s7", "port": 102, "transport": "tcp",
           "operations": {"connect": 1, "read_identity": 4}},
    "enip": {"module": "ot_enip", "port": 44818, "transport": "tcp",
             "operations": {"connect": 0, "list_identity": 1}},
    "iec61850": {"module": "ot_tcp", "port": 102, "transport": "tcp", "operations": {"connect": 0}},
    "bacnet": {"module": "ot_bacnet", "port": 47808, "transport": "udp", "operations": {"read_property": 1}},
    "knx": {"module": "ot_knx", "port": 3671, "transport": "udp", "operations": {"search": 1, "description": 1}},
    "opcua": {"module": "ot_opcua", "port": 4840, "transport": "tcp",
              "operations": {"connect": 1, "get_endpoints": 4}},
    "http": {"module": "ot_http", "port": 80, "transport": "tcp", "operations": {"get": 1}},
    "ocpp": {"module": "ot_ocpp", "port": 80, "transport": "tcp", "operations": {"handshake": 2}},
}

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"

# W18 F1: the port of a probe is the protocol's standard port, plus the operator's derogations (DARKMOON_OT_LAB_PORTS,
# passed by the MCP); the DNP3 (20000) and IEC 60870-5-104 (2404) ports are never probed, whatever the derogation.
STANDARD_PORTS = {"modbus": (502,), "s7": (102,), "enip": (44818,), "iec61850": (102,), "bacnet": (47808,),
                  "knx": (3671,), "opcua": (4840,), "http": (80, 443), "ocpp": (80, 443)}
RESERVED_PORTS = frozenset({20000, 2404})


def max_writes(protocol: str, operation: str) -> int:
    return CATALOG[protocol]["operations"][operation]
