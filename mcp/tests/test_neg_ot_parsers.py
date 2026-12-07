"""Toolbox parsers of device answers (untrusted bytes) — OPC UA GetEndpoints decoder (ot_opcua.R / parse_endpoints) and
the OCPP WebSocket frame reader (ot_ocpp.read_frame). Never run by a test before (coverage 06/12/2026: only the
simulated labs, which answer well-formed messages). Malformed input must end in the errors the wrappers' main()
catches — ValueError / struct.error / IndexError for OPC UA, ConnectionError / TimeoutError for OCPP — in bounded
time, never in another exception, a hang or an unbounded allocation. Synthetic bytes only, no socket."""
import os
import random
import struct
import sys
import time

import pytest

OT_LIB = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "ot", "lib"))
sys.path.insert(0, OT_LIB)
from darkmoon_ot_probe import ot_ocpp, ot_opcua  # noqa: E402
sys.path.remove(OT_LIB)

OPCUA_HANDLED = (ValueError, struct.error, IndexError)          # ot_opcua.main: « malformed GetEndpoints response »


def _s(text):
    b = text.encode()
    return struct.pack("<i", len(b)) + b


def _endpoints_body(n_endpoints, n_tokens=1):
    body = b"\x00" * 16 + ot_opcua.nodeid(431)                    # channel/token/seq/request id, response type
    body += b"\x00" * 8 + struct.pack("<II", 1, 0) + b"\x00" + struct.pack("<i", 0) + b"\x00\x00" + b"\x00"
    body += struct.pack("<i", n_endpoints)
    for _ in range(min(n_endpoints, 3)):
        body += _s("opc.tcp://plc:4840") + _s("urn:plc") + _s("urn:vendor") + b"\x02" + _s("PLC") + struct.pack("<I", 0)
        body += _s("") + _s("") + struct.pack("<i", 0) + struct.pack("<i", -1) + struct.pack("<I", 1)
        body += _s(ot_opcua.POLICY_NONE) + struct.pack("<i", n_tokens)
        for _ in range(min(n_tokens, 2)):
            body += _s("anon") + struct.pack("<I", 0) + _s("") + _s("") + _s("")
        body += _s("") + b"\x00"
    return body


def test_well_formed_answer_is_decoded():
    status, eps = ot_opcua.parse_endpoints(_endpoints_body(1))
    assert status == 0 and eps[0]["security_mode"] == "None" and eps[0]["user_tokens"][0]["type"] == "Anonymous"


@pytest.mark.parametrize("body", [
    b"",
    b"\x00" * 16,
    _endpoints_body(1)[:-3],                                     # truncated
    _endpoints_body(2_000_000_000),                              # announced count far above the bytes present
    _endpoints_body(1, n_tokens=2_000_000_000),
    b"\x00" * 16 + b"\x07" + b"\x00" * 40,                        # unknown NodeId encoding
    b"\x00" * 16 + b"\x01\x00\xaf\x01" + b"\x00" * 8 + b"\x00" * 8 + b"\x01",   # diagnostics flag
])
def test_malformed_answers_end_in_a_handled_error(body):
    t = time.monotonic()
    try:
        ot_opcua.parse_endpoints(body)
    except OPCUA_HANDLED:
        pass
    assert time.monotonic() - t < 2


def test_string_of_negative_length_is_null_and_huge_length_is_truncated():
    assert ot_opcua.R(struct.pack("<i", -1)).string() is None
    with pytest.raises(ValueError, match="truncated"):
        ot_opcua.R(struct.pack("<i", 0x7FFFFFFF) + b"abc").string()


def test_random_answers_never_raise_an_unhandled_error():
    rng = random.Random(20261206)
    good = _endpoints_body(2)
    t = time.monotonic()
    for i in range(3000):
        if i % 2:
            body = bytearray(good)
            for _ in range(rng.randint(1, 8)):
                body[rng.randrange(len(body))] = rng.randrange(256)
            body = bytes(body[:rng.randrange(len(body) + 1)])
        else:
            body = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 300)))
        try:
            ot_opcua.parse_endpoints(body)
        except OPCUA_HANDLED:
            pass
    assert time.monotonic() - t < 30


# ── OCPP frame reader ────────────────────────────────────────────────────────────────────────────────────────────
class FakeSock:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.received = 0

    def settimeout(self, t):
        pass

    def recv(self, n):
        c = self.chunks.pop(0) if self.chunks else b""
        self.received += len(c)
        return c


def _read(chunks, deadline_s=5.0):
    reader = ot_ocpp.Reader(FakeSock(chunks))
    return ot_ocpp.read_frame(reader, time.monotonic() + deadline_s)


def test_masked_frame_is_unmasked():
    mask, payload = b"\x01\x02\x03\x04", b"hello"
    masked = bytes(b ^ mask[k % 4] for k, b in enumerate(payload))
    assert _read([bytes([0x81, 0x80 | 5]) + mask + masked]) == (1, payload)


def test_oversized_frame_is_refused_before_reading_its_payload():
    sock = FakeSock([b"\x81\x7f" + struct.pack(">Q", 1 << 40), b"x" * 1024])
    with pytest.raises(ConnectionError, match="oversized"):
        ot_ocpp.read_frame(ot_ocpp.Reader(sock), time.monotonic() + 5)
    assert sock.received == 10


@pytest.mark.parametrize("chunks", [[], [b"\x81"], [b"\x81\x7e\x00"], [b"\x81\x05abc"]])
def test_truncated_frame_is_a_closed_connection(chunks):
    with pytest.raises(ConnectionError):
        _read(chunks)


def test_passed_deadline_is_a_timeout():
    with pytest.raises(TimeoutError):
        _read([b"\x81\x05hello"], deadline_s=-1)
