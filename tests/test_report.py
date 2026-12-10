import html
from datetime import datetime
from unittest.mock import patch

from webguard import cli
from webguard.models import Finding
from webguard.report import category_of, label_for, plain_summary, render_html, why_for
from webguard.risk_score import RiskResult, compute_risk

NOW = datetime(2026, 12, 9, 19, 30)


def sample():
    return [
        Finding("Certificat SSL", "ok", "Certificat valide."),
        Finding("strict-transport-security", "warning", "Absent.", "Ajouter HSTS."),
        Finding("Redirection HTTP -> HTTPS", "fail", "Site accessible en HTTP.", "Rediriger vers HTTPS."),
        Finding("Âge du domaine", "warning", "Registre injoignable.", "Réessayer.", inconclusive=True),
    ]


def page(findings=None, risk=None, mode="arnaque"):
    return render_html("example.com", findings if findings is not None else sample(),
                       risk, mode=mode, now=NOW)


# --- structure ---------------------------------------------------------------

def test_page_is_a_complete_french_html_document():
    page_text = page()
    assert page_text.startswith("<!doctype html>")
    assert '<html lang="fr">' in page_text
    assert 'name="viewport"' in page_text
    assert "example.com" in page_text
    assert "09/12/2026 à 19:30" in page_text


def test_page_has_no_external_resources():
    page_text = page()
    assert "http://" not in page_text and "https://" not in page_text
    assert "<script" not in page_text


# --- sécurité du rapport -----------------------------------------------------

def test_messages_are_escaped():
    evil = [Finding("Certificat SSL", "fail", "<script>alert(1)</script>", '"><img src=x onerror=1>')]
    page_text = page(evil)
    assert "<script>alert(1)" not in page_text
    assert "&lt;script&gt;" in page_text
    assert "<img src=x" not in page_text


def test_hostname_is_escaped():
    page_text = render_html("https://a.com/<b>", [], None, now=NOW)
    assert "<b>" not in page_text


# --- contenu -----------------------------------------------------------------

def test_priority_section_lists_failures_before_warnings():
    page_text = page()
    priority = page_text.split("Points d'attention")[1].split("Détail des vérifications")[0]
    assert priority.index("Site accessible en HTTP") < priority.index("Absent.")


def test_inconclusive_items_are_not_priorities_but_are_shown_as_unverified():
    page_text = page()
    priority = page_text.split("Points d'attention")[1].split("Détail des vérifications")[0]
    assert "Registre injoignable" not in priority
    detail = page_text.split("Détail des vérifications")[1]
    assert "Registre injoignable" in detail
    assert "Non vérifié" in detail


def test_all_good_shows_reassuring_message():
    page_text = page([Finding("Certificat SSL", "ok", "Valide.")])
    assert "Aucun point à corriger" in page_text


def test_advice_shown_for_problems_only():
    page_text = page()
    assert "Que faire :</strong> Ajouter HSTS." in page_text
    ok_only = page([Finding("Certificat SSL", "ok", "Valide.", "Conseil inutile")])
    assert "Conseil inutile" not in ok_only


def test_technical_names_get_friendly_labels():
    # html.unescape = ce que le navigateur affiche (l'apostrophe est écrite &#x27; dans le fichier)
    assert "Obligation d'utiliser HTTPS" in html.unescape(page())
    assert label_for("Certificat SSL") == "Carte d'identité du site (certificat SSL)"
    assert label_for("Cookie « id »") == "Cookie « id »"  # nom inconnu : affiché tel quel


def test_every_check_has_a_plain_explanation():
    from webguard import dns_check, domain_check, lookalike, redirect_chain
    from webguard.headers_check import SECURITY_HEADERS

    names = list(SECURITY_HEADERS) + [
        dns_check.CHECK, domain_check.CHECK, lookalike.CHECK, lookalike.CHECK_URL,
        redirect_chain.CHECK, "Certificat SSL", "Émetteur du certificat", "Version TLS",
        "Connexion HTTPS", "Redirection HTTP -> HTTPS", "En-têtes HTTP", "server", "x-powered-by",
        "Cookie « session »",
    ]
    for name in names:
        assert why_for(name), f"pas d'explication pour : {name}"


def test_unknown_check_has_no_explanation():
    assert why_for("Vérification inventée") == ""


def test_explanation_is_displayed_in_the_report():
    page_text = html.unescape(page())
    assert "Pourquoi c'est important :" in page_text
    assert "Cette consigne dit au navigateur" in page_text


# --- encadré « En clair » ----------------------------------------------------

def test_clear_block_comes_first_after_the_header():
    page_text = page(risk=RiskResult(40, "moyen", [(40, "Imitation détectée")]))
    assert page_text.index("En clair") < page_text.index("Indice de risque de fraude")
    assert page_text.index("En clair") < page_text.index("Détail des vérifications")


def test_high_risk_says_do_not_enter_information():
    risk = RiskResult(80, "élevé", [(40, "Imitation détectée"), (35, "Domaine récent")])
    level, headline, lines = plain_summary(sample(), risk)
    assert level == "danger"
    assert "Prudence" in headline
    assert any("Ne saisissez aucune information" in line for line in lines)


def test_medium_risk_asks_to_check_official_address():
    level, headline, lines = plain_summary(sample(), RiskResult(40, "moyen", [(40, "Imitation")]))
    assert level == "caution"
    assert any("adresse officielle" in line for line in lines)


def test_low_risk_is_reassuring_but_not_absolute():
    level, headline, lines = plain_summary(sample(), RiskResult(0, "faible", []))
    assert level == "good"
    assert "Aucun signe d'arnaque" in headline
    assert any("Restez attentif" in line for line in lines)


def test_top_three_reasons_are_listed_by_importance():
    reasons = [(10, "petit"), (40, "gros"), (30, "moyen"), (5, "minuscule")]
    _, _, lines = plain_summary(sample(), RiskResult(85, "élevé", reasons))
    assert lines[:3] == ["gros", "moyen", "petit"]


def test_incomplete_analysis_is_mentioned():
    _, _, lines = plain_summary(sample(), RiskResult(0, "faible", []))
    assert any("n'ont pas pu être faites" in line for line in lines)


def test_nothing_verified_gives_unknown_verdict():
    only_unknown = [Finding("Âge du domaine", "warning", "x", inconclusive=True)]
    level, headline, _ = plain_summary(only_unknown, RiskResult(0, "faible", []))
    assert level == "unknown"
    assert "impossible" in headline


def test_audit_summary_follows_number_of_problems():
    level, headline, lines = plain_summary(sample())
    assert level == "danger"  # l'échantillon contient un échec
    assert any("1 problème(s) important(s) et 1 amélioration(s)" in line for line in lines)
    assert any("personne qui gère le site" in line for line in lines)


def test_audit_summary_warnings_only_is_caution():
    findings = [Finding("x-frame-options", "warning", "Absent.")]
    assert plain_summary(findings)[0] == "caution"


def test_audit_summary_all_good():
    level, headline, lines = plain_summary([Finding("Certificat SSL", "ok", "Valide.")])
    assert level == "good" and lines == []


def test_clear_block_is_escaped():
    risk = RiskResult(40, "moyen", [(40, "<script>alert(1)</script>")])
    assert "<script>alert(1)" not in page(risk=risk)


def test_state_is_written_in_words_not_only_colour():
    page_text = page()
    for word in ("Conforme", "À améliorer", "Problème", "Non vérifié"):
        assert word in page_text


def test_groups_follow_categories():
    assert category_of("Certificat SSL") == "connexion"
    assert category_of("Redirection HTTP -> HTTPS") == "connexion"
    assert category_of("x-frame-options") == "protection"
    assert category_of("Cookie « id »") == "protection"
    assert category_of("Âge du domaine") == "identite"
    assert category_of("Imitation de marque") == "identite"


# --- modes -------------------------------------------------------------------

def test_arnaque_mode_shows_risk_block():
    risk = RiskResult(40, "moyen", [(40, "Imitation de marque détectée")], unverified=1)
    page_text = page(risk=risk)
    assert "Indice de risque de fraude" in page_text
    assert ">40<" in page_text
    assert "Imitation de marque détectée" in page_text
    assert "indice, pas une preuve" in page_text


def test_audit_mode_has_no_risk_block_and_its_own_title():
    page_text = page(mode="audit")
    assert "Indice de risque de fraude" not in page_text
    assert "Audit de sécurité d'un site" in page_text
    assert "À corriger en priorité" in page_text


def test_risk_computed_from_findings_can_be_rendered():
    page_text = page(risk=compute_risk(sample()))
    assert "Niveau faible" in page_text


# --- CLI ---------------------------------------------------------------------

CHECK_NAMES = ("check_dns", "check_lookalike", "check_redirect_chain", "check_https_redirect",
               "check_ssl", "check_headers", "check_domain_age")


def run_with_fake_checks(mode):
    """Exécute run_all_checks avec des vérifications factices, et retourne celles appelées."""
    called = []
    patches = []
    for name in CHECK_NAMES:
        def fake(*args, _name=name, **kwargs):
            called.append(_name)
            return []
        patches.append(patch.object(cli, name, fake))
    for p in patches:
        p.start()
    try:
        cli.run_all_checks("example.com", mode)
    finally:
        for p in patches:
            p.stop()
    return called


def test_arnaque_mode_runs_every_check():
    assert set(run_with_fake_checks("arnaque")) == set(CHECK_NAMES)


def test_audit_mode_skips_antifraud_checks():
    called = run_with_fake_checks("audit")
    assert "check_lookalike" not in called and "check_domain_age" not in called
    assert "check_ssl" in called and "check_headers" in called


def test_audit_mode_prints_no_score(capsys):
    with patch.object(cli, "run_all_checks", return_value=sample()):
        cli.main(["example.com", "--mode", "audit"])
    assert "Score de risque" not in capsys.readouterr().out


def test_audit_mode_json_has_no_risk(capsys):
    with patch.object(cli, "run_all_checks", return_value=sample()):
        cli.main(["example.com", "--mode", "audit", "--json"])
    output = capsys.readouterr().out
    assert '"mode": "audit"' in output and '"risk"' not in output


def test_html_option_writes_the_report(tmp_path, capsys):
    target = tmp_path / "rapport.html"
    with patch.object(cli, "run_all_checks", return_value=sample()):
        code = cli.main(["example.com", "--html", str(target)])
    assert code == 1  # il y a un vrai échec dans l'échantillon
    content = target.read_text(encoding="utf-8")
    assert "<!doctype html>" in content and "Indice de risque de fraude" in content
    assert "Rapport HTML enregistré" in capsys.readouterr().err


def test_html_write_error_returns_two(tmp_path, capsys):
    missing_folder = tmp_path / "inexistant" / "rapport.html"
    with patch.object(cli, "run_all_checks", return_value=sample()):
        assert cli.main(["example.com", "--html", str(missing_folder)]) == 2
    assert "impossible d'écrire" in capsys.readouterr().err


# --- version web : lien de retour --------------------------------------------

def test_back_link_is_added_only_when_requested():
    assert 'class="back"' not in page()
    with_link = render_html("example.com", sample(), None, now=NOW, back_url="/")
    assert '<a href="/">← Analyser un autre site</a>' in with_link


def test_back_link_is_escaped():
    text = render_html("example.com", sample(), None, now=NOW, back_url='/"><script>x</script>')
    assert "<script>x</script>" not in text
