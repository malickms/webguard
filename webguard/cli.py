"""Interface en ligne de commande.

Exemples :
    python -m webguard example.com
    python -m webguard example.com --mode audit --html rapport.html
    python -m webguard lien-suspect.com --html rapport.html
    python -m webguard example.com --json
"""
import argparse
import json
import sys

from . import __version__
from .dns_check import check_dns
from .domain_check import check_domain_age
from .headers_check import check_headers, check_https_redirect
from .lookalike import check_lookalike
from .redirect_chain import check_redirect_chain
from .report import render_html
from .risk_score import compute_risk
from .ssl_check import check_ssl
from .utils import get_hostname

ICONS = {"ok": "[OK]  ", "warning": "[ATTN]", "fail": "[FAIL]"}
INCONCLUSIVE_ICON = "[?]   "  # la vérification n'a pas pu aboutir

# anti-arnaque : « ce site est-il fiable ? » (tout est vérifié, score de risque inclus)
# audit : « ce site est-il bien sécurisé ? » (sans les vérifications anti-fraude)
MODES = ("arnaque", "audit")


def build_checks(url: str, mode: str = "arnaque") -> list:
    """Liste des vérifications du mode choisi, chacune sous forme de fonction sans argument.

    Séparée de l'exécution pour pouvoir les lancer l'une après l'autre (terminal)
    ou en parallèle (site web). L'ordre de la liste est l'ordre du rapport.
    """
    host = get_hostname(url)
    checks = [lambda: check_dns(url)]
    if mode == "arnaque":
        checks.append(lambda: check_lookalike(url))
    checks.append(lambda: check_redirect_chain(url))
    checks.append(lambda: check_https_redirect(url))
    checks.append(lambda: check_ssl(host))
    checks.append(lambda: check_headers(url))
    if mode == "arnaque":
        checks.append(lambda: check_domain_age(url))
    return checks


def run_all_checks(url: str, mode: str = "arnaque") -> list:
    """Exécute les vérifications du mode choisi, une par une."""
    findings = []
    for check in build_checks(url, mode):
        findings += check()
    return findings


def format_report(url: str, findings: list, risk=None) -> str:
    """Rapport texte pour le terminal. Sans `risk` (mode audit), pas de score."""
    lines = [f"Rapport WebGuard pour : {get_hostname(url)}", "=" * 50]
    for f in findings:
        icon = INCONCLUSIVE_ICON if f.inconclusive else ICONS[f.status]
        lines.append(f"{icon} {f.check} : {f.message}")
        if f.advice and f.status != "ok":
            lines.append(f"         -> Conseil : {f.advice}")
    conclusive = [f for f in findings if not f.inconclusive]
    counts = {s: sum(1 for f in conclusive if f.status == s) for s in ICONS}
    unverified = len(findings) - len(conclusive)
    lines.append("=" * 50)
    summary = (f"Résumé : {counts['ok']} OK, {counts['warning']} avertissement(s), "
               f"{counts['fail']} échec(s)")
    if unverified:
        summary += f", {unverified} non concluant(s) [?]"
    lines.append(summary)
    if risk is not None:
        lines.append(f"Score de risque de fraude (indicatif) : {risk.score}/100, niveau {risk.level}")
        for points, message in risk.reasons:
            lines.append(f"  [+{points}] {message}")
        if risk.unverified:
            lines.append(f"Attention : {risk.unverified} vérification(s) n'ont pas pu aboutir "
                         "(réseau, registre injoignable...) : le score peut être sous-estimé.")
        lines.append("Rappel : un score est un indice, pas une preuve. Analyse passive, à utiliser")
    else:
        lines.append("Rappel : analyse passive, à utiliser")
    lines.append("uniquement sur des sites dont vous avez l'autorisation.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webguard",
        description="Analyse passive de la sécurité d'un site web (usage pédagogique).",
    )
    parser.add_argument("url", help="Site ou lien à analyser, ex. example.com")
    parser.add_argument(
        "--mode", choices=MODES, default="arnaque",
        help="arnaque (défaut) : fiabilité d'un site, avec score de risque ; "
             "audit : hygiène de sécurité d'un site, sans les vérifications anti-fraude",
    )
    parser.add_argument("--json", action="store_true", help="Sortie au format JSON")
    parser.add_argument("--html", metavar="FICHIER",
                        help="Enregistre aussi un rapport HTML en français, ex. rapport.html")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings = run_all_checks(args.url, args.mode)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    risk = compute_risk(findings) if args.mode == "arnaque" else None

    if args.json:
        data = {
            "url": args.url,
            "mode": args.mode,
            "findings": [f.to_dict() for f in findings],
        }
        if risk is not None:
            data["risk"] = risk.to_dict()
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(format_report(args.url, findings, risk))

    if args.html:
        page = render_html(args.url, findings, risk, mode=args.mode)
        try:
            with open(args.html, "w", encoding="utf-8") as handle:
                handle.write(page)
        except OSError as exc:
            print(f"Erreur : impossible d'écrire {args.html!r} ({exc.strerror or exc}).",
                  file=sys.stderr)
            return 2
        print(f"Rapport HTML enregistré : {args.html}", file=sys.stderr)

    return 1 if any(f.status == "fail" and not f.inconclusive for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
