from unittest.mock import patch

from webguard import cli
from webguard.models import Finding
from webguard.risk_score import compute_risk


def sample_findings():
    return [
        Finding("Résolution DNS", "ok", "ok"),
        Finding("Imitation de marque", "fail", "imitation"),
        Finding("En-têtes HTTP", "warning", "délai dépassé", inconclusive=True),
    ]


def test_report_separates_inconclusive_from_failures():
    findings = sample_findings()
    report = cli.format_report("paypa1.com", findings, compute_risk(findings))
    assert "1 OK, 0 avertissement(s), 1 échec(s), 1 non concluant(s)" in report
    assert "[?]" in report


def test_report_without_inconclusive_has_no_such_mention():
    findings = [Finding("Résolution DNS", "ok", "ok")]
    report = cli.format_report("example.com", findings, compute_risk(findings))
    assert "non concluant" not in report
    assert "Attention" not in report


def test_report_warns_when_score_may_be_underestimated():
    findings = sample_findings()
    report = cli.format_report("paypa1.com", findings, compute_risk(findings))
    assert "1 vérification(s) n'ont pas pu aboutir" in report


def test_exit_code_ignores_inconclusive_failures():
    only_inconclusive = [Finding("En-têtes HTTP", "fail", "x", inconclusive=True)]
    with patch.object(cli, "run_all_checks", return_value=only_inconclusive):
        assert cli.main(["example.com"]) == 0


def test_exit_code_is_one_on_real_failure():
    with patch.object(cli, "run_all_checks", return_value=sample_findings()):
        assert cli.main(["paypa1.com"]) == 1


def test_exit_code_two_on_invalid_url(capsys):
    assert cli.main([""]) == 2
    assert "Erreur" in capsys.readouterr().err


def test_json_output_contains_risk_and_findings(capsys):
    with patch.object(cli, "run_all_checks", return_value=sample_findings()):
        cli.main(["paypa1.com", "--json"])
    output = capsys.readouterr().out
    assert '"risk"' in output and '"findings"' in output and '"unverified": 1' in output


def test_build_checks_depends_on_mode():
    assert len(cli.build_checks("example.com", "arnaque")) == 7
    assert len(cli.build_checks("example.com", "audit")) == 5


def test_build_checks_returns_callables_that_use_current_check_functions():
    with patch.object(cli, "check_dns", return_value=[Finding("Résolution DNS", "ok", "ok")]):
        first = cli.build_checks("example.com", "audit")[0]
        assert first()[0].check == "Résolution DNS"
