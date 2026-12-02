from webguard import dns_check, domain_check, lookalike, redirect_chain
from webguard.models import Finding
from webguard.risk_score import WEIGHTS, compute_risk, level_for


def finding(check, status, message="x"):
    return Finding(check, status, message)


def test_no_findings_is_low_risk():
    result = compute_risk([])
    assert result.score == 0
    assert result.level == "faible"


def test_all_ok_is_zero():
    findings = [finding(domain_check.CHECK, "ok"), finding(lookalike.CHECK, "ok")]
    assert compute_risk(findings).score == 0


def test_very_recent_domain_alone_is_medium():
    result = compute_risk([finding(domain_check.CHECK, "fail")])
    assert result.score == 35
    assert result.level == "moyen"


def test_recent_domain_plus_lookalike_is_high():
    findings = [finding(domain_check.CHECK, "fail"), finding(lookalike.CHECK, "fail")]
    result = compute_risk(findings)
    assert result.score == 75
    assert result.level == "élevé"


def test_missing_security_headers_do_not_count():
    findings = [finding("strict-transport-security", "warning"),
                finding("content-security-policy", "warning"),
                finding("Cookie « id »", "warning")]
    assert compute_risk(findings).score == 0


def test_inconclusive_certificate_warning_does_not_count():
    assert compute_risk([finding("Certificat SSL", "warning")]).score == 0


def test_expired_certificate_counts():
    assert compute_risk([finding("Certificat SSL", "fail")]).score == 15


def test_score_is_capped_at_100():
    findings = [finding(domain_check.CHECK, "fail"), finding(lookalike.CHECK, "fail"),
                finding(redirect_chain.CHECK, "fail"), finding(dns_check.CHECK, "fail")]
    assert compute_risk(findings).score == 100


def test_reasons_show_points_and_message():
    result = compute_risk([finding(domain_check.CHECK, "fail", "Domaine très récent")])
    assert result.reasons == [(35, "Domaine très récent")]


def test_to_dict_is_json_friendly():
    data = compute_risk([finding(domain_check.CHECK, "warning", "récent")]).to_dict()
    assert data["score"] == 15
    assert data["reasons"][0]["points"] == 15


def test_inconclusive_findings_do_not_add_points():
    findings = [
        Finding(domain_check.CHECK, "warning", "registre injoignable", inconclusive=True),
        Finding(redirect_chain.CHECK, "warning", "lien non suivi", inconclusive=True),
        Finding(dns_check.CHECK, "warning", "DNS indisponible", inconclusive=True),
    ]
    result = compute_risk(findings)
    assert result.score == 0
    assert result.reasons == []


def test_unverified_checks_are_counted():
    findings = [
        Finding(domain_check.CHECK, "warning", "x", inconclusive=True),
        Finding(dns_check.CHECK, "warning", "x", inconclusive=True),
        finding(lookalike.CHECK, "fail"),
    ]
    result = compute_risk(findings)
    assert result.unverified == 2
    assert result.score == 40


def test_unverified_is_in_dict():
    assert compute_risk([]).to_dict()["unverified"] == 0


def test_level_boundaries():
    assert [level_for(s) for s in (0, 19, 20, 49, 50, 100)] == [
        "faible", "faible", "moyen", "moyen", "élevé", "élevé"]


def test_every_weight_is_a_pair_of_non_negative_numbers():
    for check, (warning_points, fail_points) in WEIGHTS.items():
        assert warning_points >= 0 and fail_points >= 0, check
