"""R8-N2 (release gate, 04/12/2026): « redis-cli --pipe » toward an OT process port was accepted.
In pipe mode redis-cli copies its standard input to the socket unchanged: it is a raw byte emitter, not a typed Redis
client. The module contract refuses a raw emitter toward every OT port, the shared ones (2222, 20000 = DNP3 over TCP)
and the UDP-only ones (D4) included; the AN-12 rules only cover clients that speak their own IT protocol.
"""
import pytest

from src import execution_guard_otport as otport
from src.execution_guard import classify

PORTS = sorted(otport.SHARED_IT_PORTS | otport.UDP_ONLY_PORTS)
H = "192.0.2.10"


@pytest.mark.parametrize("port", PORTS)
def test_redis_cli_pipe_toward_a_shared_or_udp_only_ot_port_is_refused(port):
    for cmd in (f"echo PING | redis-cli -h {H} -p {port} --pipe",
                f"redis-cli -h {H} -p {port} --pipe < /tmp/cmds.txt",
                f"cat /tmp/cmds.txt | redis-cli --pipe -h {H} -p {port}",
                f"redis-cli -u redis://{H}:{port}/0 --pipe < /tmp/cmds.txt",
                f"redis-cli -h {H} -p {port} --pipe --pipe-timeout 5 < /tmp/cmds.txt"):
        v = classify(cmd)
        assert v.blocked and v.label == "ot-process-port", cmd


@pytest.mark.parametrize("port", [502, 102, 4840, 2404, 1911, 13400, 44818])
def test_redis_cli_toward_a_tcp_process_port_stays_refused(port):
    assert classify(f"redis-cli -h {H} -p {port} ping").blocked
    assert classify(f"echo PING | redis-cli -h {H} -p {port} --pipe").blocked


@pytest.mark.parametrize("port", PORTS)
def test_typed_redis_cli_keeps_the_an12_exception(port):
    """The typed forms (RESP commands) accepted by AN-12 stay served."""
    for cmd in (f"redis-cli -h {H} -p {port} ping", f"redis-cli -h {H} -p {port} info",
                f"redis-cli -h {H} -p {port} --scan --pattern 'k*'"):
        assert not classify(cmd).blocked, cmd


def test_redis_cli_pipe_away_from_ot_ports_is_not_a_refusal():
    for cmd in (f"cat /tmp/cmds.txt | redis-cli -h {H} -p 6379 --pipe", "redis-cli --pipe < /tmp/cmds.txt",
                f"redis-cli -h {H} --pipe < /tmp/cmds.txt"):
        assert not classify(cmd).blocked, cmd
