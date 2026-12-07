"""darkmoon_ot_probe: the Toolbox side of the darkmoon_ot_probe MCP tool (controlled, non-destructive OT/EV probes).

Run only through ``/opt/darkmoon/ot/bin/ot-probe <protocol> '<wrapper args>' '<operator scope>'``, which the MCP
workflow ``mcp/src/tools/workflows/ot_probe.py`` executes in the Toolbox as nobody (argv, no shell, empty
environment, rlimits, timeout). Modules:

- ``catalog``  : the CLOSED catalogue of operations (protocol -> operation -> wire budget); everything else is absent;
- ``policy``   : target and operator-scope checks (re-done here, after the MCP, in the Toolbox network namespace);
- ``wire``     : socket-level guard installed around the wrapper: destination pinned to the checked (ip, port),
                 number of writes capped, every outgoing byte string checked by a per-protocol rule written
                 independently of the wrapper, and a hex transcript of both directions (evidence);
- ``runner``   : the entry point used by ``ot-probe``;
- ``ot_<protocol>`` : the protocol wrappers (argument allow-list ``validate``, frame builders, ``final_check``).
"""
