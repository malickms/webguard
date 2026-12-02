import ssl
import urllib.error
from unittest.mock import patch

from webguard import headers_check
from webguard.ssl_check import describe_verification_error
from webguard.utils import make_ssl_context


def make_error(code, message):
    exc = ssl.SSLCertVerificationError(1, message)
    exc.verify_code = code
    exc.verify_message = message
    return exc


def test_unknown_local_issuer_is_inconclusive_warning():
    finding = describe_verification_error(make_error(20, "unable to get local issuer certificate"))
    assert finding.status == "warning"
    assert finding.inconclusive
    assert "certifi" in finding.advice


def test_expired_certificate_is_failure():
    finding = describe_verification_error(make_error(10, "certificate has expired"))
    assert finding.status == "fail"
    assert not finding.inconclusive


def test_hostname_mismatch_is_failure():
    finding = describe_verification_error(make_error(62, "Hostname mismatch"))
    assert finding.status == "fail"


def test_make_ssl_context_verifies_certificates():
    context = make_ssl_context()
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True


def test_check_headers_reports_local_trust_problem_as_warning():
    err = urllib.error.URLError(make_error(20, "unable to get local issuer certificate"))
    with patch.object(headers_check, "_fetch", side_effect=err):
        result = headers_check.check_headers("example.com")
    assert result[0].status == "warning"
    assert result[0].message.startswith("Analyse impossible")
