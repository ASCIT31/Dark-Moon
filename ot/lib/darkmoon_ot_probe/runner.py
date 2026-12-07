"""ot-probe entry point (Toolbox side): re-checks the call, then runs ONE archived wrapper under the wire guard.

usage: ot-probe <protocol> '<wrapper arguments JSON>' '<operator scope JSON list>' '<port derogations JSON>'

Exit codes: those of the wrapper (0 done, 2 invalid arguments, 3 final frame check refused, 4 protocol refusal by the
device, 5 transport error, 6 emergency stop) and 7 when this entry point refuses the call before any socket exists.
The output is ONE JSON object: the wrapper's decoded result plus ``wire`` (transcript of both directions, writes
counted and checked by ``wire.WireGuard``) and ``probe`` (what was checked).
"""

import contextlib
import importlib
import io
import json
import os
import sys

from . import catalog, policy, wire

MAX_ARG_CHARS = 4096


def _emit(obj, code):
    sys.stdout.write(json.dumps(obj, sort_keys=True, default=str)[:120000] + "\n")
    sys.stdout.flush()
    return code


def _refuse(msg):
    return _emit({"ok": False, "refused": True, "error": msg, "frames_sent": 0}, 7)


def main(argv, allow_loopback=False, local=None):
    """``allow_loopback`` / ``local`` exist for the test suite only (in-process); ``ot-probe`` never sets them."""
    if os.path.lexists(catalog.STOP_FLAG):
        return _emit({"ok": False, "error": "OT emergency stop is active", "frames_sent": 0}, 6)
    if len(argv) != 4 or any(not isinstance(a, str) or len(a) > MAX_ARG_CHARS for a in argv):
        return _refuse("usage: ot-probe <protocol> '<wrapper args JSON>' '<scope JSON list>' '<ports JSON>'")
    protocol, raw_args, raw_scope, raw_ports = argv
    spec = catalog.CATALOG.get(protocol)
    if spec is None:
        return _refuse(f"protocol {protocol!r} is not in the catalogue")
    try:
        args = json.loads(raw_args)
        scope = json.loads(raw_scope)
        ports = json.loads(raw_ports)
    except ValueError:
        return _refuse("arguments are not JSON")
    if not isinstance(args, dict) or args.get("operation") not in spec["operations"]:
        return _refuse(f"operation not in the catalogue for {protocol}: {sorted(spec['operations'])}")
    try:
        nets = policy.parse_scope(scope, allow_loopback=allow_loopback)
        ip = policy.check_ip(args.get("target"), nets, allow_loopback=allow_loopback, local=local)
    except policy.PolicyError as exc:
        return _refuse(str(exc))
    port = args.get("port")
    try:
        policy.check_port(protocol, port, ports, catalog.STANDARD_PORTS, catalog.RESERVED_PORTS)
    except policy.PolicyError as exc:
        return _refuse(str(exc))
    operation = args["operation"]
    try:
        mod = importlib.import_module(f"{__package__}.{spec['module']}")
    except Exception as exc:  # noqa: BLE001 — a wrapper that cannot load sends nothing
        return _refuse(f"wrapper unavailable ({type(exc).__name__})")
    mod.ALLOW_LOOPBACK = bool(allow_loopback)
    guard = wire.WireGuard(protocol, operation, ip, port, catalog.max_writes(protocol, operation))
    buf = io.StringIO()
    saved_argv = sys.argv
    code = 0
    try:
        sys.argv = [f"ot-{protocol}", raw_args]
        with guard, contextlib.redirect_stdout(buf):
            try:
                mod.main()
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
    except Exception as exc:  # noqa: BLE001 — never a traceback carrying device data
        return _emit({"ok": False, "error": f"wrapper error ({type(exc).__name__})", "wire": guard.transcript()}, 5)
    finally:
        sys.argv = saved_argv
    try:
        result = json.loads(buf.getvalue())
        if not isinstance(result, dict):
            raise ValueError
    except ValueError:
        result = {"ok": False, "error": "wrapper returned no JSON object"}
        code = code or 5
    if guard.refused:
        result["ok"] = False
        result.setdefault("error", "wire guard refusal")
        code = code or 3
    result["wire"] = guard.transcript()
    result["probe"] = {"protocol": protocol, "operation": operation, "target": str(ip), "port": port,
                       "checks": ["catalogue", "operator_scope", "target_policy", "port_policy", "wrapper_validate",
                                  "wrapper_final_check", "wire_guard"]}
    return _emit(result, code)
