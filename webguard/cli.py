"""Interface en ligne de commande.

Exemples :
    python -m webguard example.com
    python -m webguard example.com --json
"""
import argparse
import json
import sys

from . import __version__
from .dns_check import check_dns
from .domain_check import check_domain_age
from .headers_check import check_headers, check_https_redirect
from .redirect_chain import check_redirect_chain
from .ssl_check import check_ssl
from .utils import get_hostname

ICONS = {"ok": "[OK]  ", "warning": "[ATTN]", "fail": "[FAIL]"}
SCORE_WEIGHT = {"ok": 0, "warning": 1, "fail": 3}


def run_all_checks(url: str) -> list:
    """Exécute toutes les vérifications disponibles."""
    host = get_hostname(url)
    findings = []
    findings += check_dns(url)
    findings += check_redirect_chain(url)
    findings += check_https_redirect(url)
    findings += check_ssl(host)
    findings += check_headers(url)
    findings += check_domain_age(url)
    return findings


def format_report(url: str, findings: list) -> str:
    lines = [f"Rapport WebGuard pour : {get_hostname(url)}", "=" * 50]
    for f in findings:
        lines.append(f"{ICONS[f.status]} {f.check} : {f.message}")
        if f.advice and f.status != "ok":
            lines.append(f"         -> Conseil : {f.advice}")
    counts = {s: sum(1 for f in findings if f.status == s) for s in ICONS}
    lines.append("=" * 50)
    lines.append(
        f"Résumé : {counts['ok']} OK, {counts['warning']} avertissement(s), {counts['fail']} échec(s)"
    )
    lines.append("Rappel : analyse passive, à utiliser uniquement sur des sites dont vous avez l'autorisation.")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webguard",
        description="Analyse passive de la sécurité d'un site web (usage pédagogique).",
    )
    parser.add_argument("url", help="Site à analyser, ex. example.com")
    parser.add_argument("--json", action="store_true", help="Sortie au format JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings = run_all_checks(args.url)
    except ValueError as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2))
    else:
        print(format_report(args.url, findings))
    return 1 if any(f.status == "fail" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
