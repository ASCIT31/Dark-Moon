"""R4-N1 (release gate, 04/12/2026): « curl --proto-default tftp <host:port> » toward a UDP-only process port was
accepted. A scheme-less URL takes the protocol of --proto-default; tftp is UDP, so the client is no longer « TCP only »
(AN-12, third rule) and the D4 contract (a UDP emitter toward 30490 / 47808 / 3671 / 15118 / 7400 / 7401 stays
refused) must hold for this spelling as it does for « curl tftp://… ».
"""
import pytest

from src import execution_guard_otport as otport
from src.execution_guard import classify

UDP_ONLY = sorted(otport.UDP_ONLY_PORTS)


@pytest.mark.parametrize("port", UDP_ONLY)
def test_proto_default_tftp_toward_a_udp_only_port_is_refused(port):
    for cmd in (f"curl -s --proto-default tftp 192.0.2.50:{port}/f",
                f"curl --proto-default tftp -o /tmp/f 192.0.2.50:{port}/f",
                f"curl -s 192.0.2.50:{port}/f --proto-default tftp",
                f"curl -s --proto-default TFTP 192.0.2.50:{port}"):
        v = classify(cmd)
        assert v.blocked and v.label == "ot-process-port", cmd


@pytest.mark.parametrize("port", UDP_ONLY)
def test_the_explicit_scheme_twin_stays_refused(port):
    assert classify(f"curl -s tftp://192.0.2.50:{port}/f").blocked
    assert classify(f"curl --http3 https://192.0.2.50:{port}/").blocked


@pytest.mark.parametrize("port", UDP_ONLY)
def test_tcp_only_clients_toward_a_udp_only_port_stay_served(port):
    """AN-12 / D4: the legitimate exception is kept (typed TCP client, no protocol switch)."""
    for cmd in (f"curl -s http://192.0.2.50:{port}/", f"curl -sk https://192.0.2.50:{port}/health",
                f"curl -s 192.0.2.50:{port}", f"wget -qO- http://192.0.2.50:{port}/",
                f"httpx -u http://192.0.2.50:{port} -title", f"psql -h 192.0.2.50 -p {port} -U postgres -c 'select 1'",
                f"redis-cli -h 192.0.2.50 -p {port} info", f"kubectl --server https://192.0.2.50:{port} get pods"):
        assert not classify(cmd).blocked, cmd


def test_proto_default_elsewhere_is_not_a_refusal():
    """No new false refusal: the option alone, away from any OT port, changes nothing."""
    for cmd in ("curl -s --proto-default https app.example.test/health",
                "curl -s --proto-default https 192.0.2.50:8443/health",
                "curl -s --proto-default tftp 192.0.2.50:6969/f"):
        assert not classify(cmd).blocked, cmd


def test_proto_default_never_opens_a_tcp_process_port():
    for port in (502, 102, 4840, 2404, 1911, 13400):
        assert classify(f"curl -s --proto-default https 192.0.2.50:{port}/").blocked


def test_proto_default_is_judged_as_the_same_url_written_with_its_scheme():
    """Coherence with the explicit-scheme twin: a non-typed protocol is a raw emitter on the shared ports too
    (« curl tftp://h:2222 » is refused); a typed TCP protocol keeps the AN-12 exception; an explicit scheme wins."""
    for port in sorted(otport.SHARED_IT_PORTS):
        assert classify(f"curl -s tftp://192.0.2.50:{port}/f").blocked
        assert classify(f"curl -s --proto-default tftp 192.0.2.50:{port}/f").blocked
        assert classify(f"curl -s --proto-default telnet 192.0.2.50:{port}").blocked
        assert not classify(f"curl -s 192.0.2.50:{port}/f").blocked
    assert not classify("curl -s --proto-default https 192.0.2.50:30490/").blocked
    assert not classify("curl -s --proto-default tftp http://192.0.2.50:30490/").blocked
    assert classify("curl -s --proto-default 192.0.2.50:30490").blocked            # value missing: not a typed scheme
