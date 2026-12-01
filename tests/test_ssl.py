from datetime import datetime, timezone

from webguard.ssl_check import analyze_certificate

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def make_cert(not_after, issuer_org="Let's Encrypt", self_signed=False):
    issuer = ((("organizationName", issuer_org),),)
    subject = issuer if self_signed else ((("commonName", "example.com"),),)
    return {"notAfter": not_after, "issuer": issuer, "subject": subject}


def by_check(findings):
    return {f.check: f for f in findings}


def test_valid_certificate():
    result = by_check(analyze_certificate(make_cert("Jan  1 00:00:00 2028 GMT"), now=NOW))
    assert result["Certificat SSL"].status == "ok"


def test_expiring_soon():
    result = by_check(analyze_certificate(make_cert("Dec 15 00:00:00 2026 GMT"), now=NOW))
    assert result["Certificat SSL"].status == "warning"


def test_expired_certificate():
    result = by_check(analyze_certificate(make_cert("Jan  1 00:00:00 2026 GMT"), now=NOW))
    assert result["Certificat SSL"].status == "fail"


def test_self_signed_detected():
    cert = make_cert("Jan  1 00:00:00 2028 GMT", self_signed=True)
    result = by_check(analyze_certificate(cert, now=NOW))
    assert result["Émetteur du certificat"].status == "warning"
