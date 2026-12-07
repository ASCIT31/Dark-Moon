# Toolbox wrapper ot-tcp of darkmoon_ot_probe, run only through runner.py (ot-probe).
"""Darkmoon OT wrapper — TCP connect-only (DNP3, IEC 60870-5-104, IEC 61850 MMS) (ADR-012, architecture v2 §4).

Opens one TCP connection to the scoped endpoint and closes it without writing a single byte: no DNP3 link frame,
no IEC 104 STARTDT, no MMS initiate. Proves reachability / exposure only.
"""
import ipaddress, json, os, socket, sys, time

STOP_FLAG = "/run/darkmoon-ot-probe.STOP"  # operator emergency stop, in the Toolbox
ALLOW_LOOPBACK = False  # set in-process by the test suite only; never from argv or the environment
KEYS = {"target", "port", "operation", "deadline_ms"}


def out(obj, code=0):
    sys.stdout.write(json.dumps(obj, sort_keys=True)); sys.stdout.flush(); sys.exit(code)


def main():
    if os.path.lexists(STOP_FLAG):
        out({"ok": False, "error": "OT emergency stop is active (or the stop volume is missing)"}, 6)
    try:
        args = json.loads(sys.argv[1]) if len(sys.argv) == 2 else None
        if not isinstance(args, dict) or set(args) != KEYS or args["operation"] != "connect":
            raise ValueError("only {target, port, operation=connect, deadline_ms}")
        ip = ipaddress.ip_address(args["target"])
        if str(ip) != args["target"] or ip.is_multicast or (ip.is_loopback and not ALLOW_LOOPBACK) or ip.is_unspecified:
            raise ValueError("target must be a canonical unicast IP literal")
        if not all(isinstance(args[k], int) and not isinstance(args[k], bool) for k in ("port", "deadline_ms")) \
                or not 1 <= args["port"] <= 65535 or not 500 <= args["deadline_ms"] <= 30000:
            raise ValueError("port/deadline out of range")
    except (ValueError, KeyError, TypeError) as exc:
        out({"ok": False, "error": f"invalid arguments: {exc}"}, 2)
    started = time.monotonic()
    try:
        s = socket.create_connection((args["target"], args["port"]), timeout=args["deadline_ms"] / 1000)
        s.close()
        out({"ok": True, "connected": True, "frames_sent": 0, "bytes_sent": 0,
             "connect_ms": round((time.monotonic() - started) * 1000)})
    except OSError as exc:
        out({"ok": False, "connected": False, "error": type(exc).__name__, "frames_sent": 0}, 5)


if __name__ == "__main__":
    main()
