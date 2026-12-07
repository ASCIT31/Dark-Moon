"""EV P1 — ot-ocpp mutual-TLS verdict is honest: a transport failure or an HTTP 401 is never read as 'mTLS required';
only a without-certificate failure attributable to the MISSING client certificate demonstrates mutual TLS."""
import importlib.machinery
import importlib.util
from pathlib import Path

LIB = Path(__file__).resolve().parents[2] / "ot" / "lib" / "darkmoon_ot_probe"   # the shipped Toolbox wrapper
loader = importlib.machinery.SourceFileLoader("ot_ocpp", str(LIB / "ot_ocpp.py"))
m = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(m)


def acc(ok, **tls):
    f = {"upgrade_accepted": ok}
    if tls:
        f["tls"] = tls
    return f


def test_not_required_when_both_accept():
    assert m.mtls_verdict(acc(True, handshake="completed"), acc(True, handshake="completed"))[0] == "not_required"


def test_mutual_tls_demonstrated_on_cert_request_alert():
    without = {"upgrade_accepted": False, "tls": {"handshake": "failed", "tls_alert": "sslv3 alert handshake failure"}}
    assert m.mtls_verdict(acc(True, handshake="completed"), without)[0] == "mutual_tls_demonstrated"


def test_mutual_tls_demonstrated_on_tls13_certificate_required():
    without = {"upgrade_accepted": False, "post_handshake_alert": "TLSV13_ALERT_CERTIFICATE_REQUIRED",
               "tls": {"handshake": "completed"}}
    assert m.mtls_verdict(acc(True, handshake="completed"), without)[0] == "mutual_tls_demonstrated"


def test_mutual_tls_demonstrated_on_post_handshake_close_by_contrast():
    without = {"upgrade_accepted": False, "upgrade": "closed_after_handshake_without_http_answer",
               "tls": {"handshake": "completed"}}
    assert m.mtls_verdict(acc(True, handshake="completed"), without)[0] == "mutual_tls_demonstrated"


def test_http_401_without_cert_is_not_mutual_tls():
    without = {"upgrade_accepted": False, "upgrade_status": "HTTP/1.1 401 Unauthorized",
               "tls": {"handshake": "completed"}}
    assert m.mtls_verdict(acc(True, handshake="completed"), without)[0] == "http_auth_not_mutual_tls"


def test_transport_error_without_cert_is_indeterminate_not_mtls():
    # the without-certificate attempt failed on an UNRELATED alert / timeout — never 'mTLS required'
    for without in ({"upgrade_accepted": False, "tls": {"handshake": "failed", "tls_alert": "decrypt error"}},
                    {"upgrade_accepted": False, "tls": {"handshake": "failed", "tls_alert": "protocol version"}},
                    {"upgrade_accepted": False, "upgrade": "closed_without_http_answer", "tls": {"handshake": "failed"}}):
        assert m.mtls_verdict(acc(True, handshake="completed"), without)[0] == "indeterminate"


def test_post_handshake_transport_eof_is_not_mutual_tls():
    # adversarial review: a bare SSLError while reading the HTTP answer (EOF / internal_error) must NOT be read as
    # 'certificate_required', even though attempt() stored it under post_handshake_alert
    for alert in ("UNEXPECTED_EOF_WHILE_READING", "TLSV1_ALERT_INTERNAL_ERROR", "DECRYPT_ERROR"):
        without = {"upgrade_accepted": False, "post_handshake_alert": alert, "tls": {"handshake": "completed"}}
        v, reason = m.mtls_verdict(acc(True, handshake="completed"), without)
        assert v == "indeterminate", (alert, v)
        assert "certificate_required" not in reason.lower()


def test_rejected_even_with_certificate_subcategorised():
    assert m.mtls_verdict(acc(False, handshake="completed", server_identity="mismatch", chain="valid"),
                          acc(False))[1].startswith("wrong_identity")
    assert m.mtls_verdict(acc(False, handshake="completed", chain="invalid"), acc(False))[1].startswith("invalid_certificate")
    assert m.mtls_verdict(acc(False, handshake="failed", tls_alert="reset"), acc(False))[1].startswith("transport_error")
