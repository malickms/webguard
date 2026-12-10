"""Rapport HTML en français, lisible par un non-spécialiste (commerçant, client).

Le fichier produit est autonome : tout le style est inclus, il s'ouvre dans n'importe
quel navigateur et s'imprime proprement (ou s'enregistre en PDF depuis le navigateur).

Sécurité : tout texte qui vient d'ailleurs (adresse du site, messages) passe par
html.escape, pour qu'une adresse piégée ne puisse pas injecter de code dans le rapport.
"""
import html
from datetime import datetime

from . import __version__
from .utils import get_hostname

# Titres plus parlants pour les vérifications dont le nom est technique.
LABELS = {
    "strict-transport-security": "Obligation d'utiliser HTTPS (HSTS)",
    "content-security-policy": "Politique de sécurité du contenu (CSP)",
    "x-content-type-options": "Protection contre la confusion de types de fichiers",
    "x-frame-options": "Protection contre le détournement de clics",
    "referrer-policy": "Confidentialité des adresses visitées",
    "server": "Version du serveur visible",
    "x-powered-by": "Technologie du site visible",
}

CONNECTION_CHECKS = {
    "Certificat SSL", "Émetteur du certificat", "Version TLS",
    "Connexion HTTPS", "Redirection HTTP -> HTTPS",
}
PROTECTION_CHECKS = set(LABELS) | {"En-têtes HTTP"}

GROUPS = (
    ("connexion", "Connexion sécurisée (HTTPS)"),
    ("protection", "Protections du site"),
    ("identite", "Identité et fiabilité de l'adresse"),
)

# état -> (libellé, symbole). Le texte accompagne toujours la couleur.
STATE_TEXT = {
    "ok": ("Conforme", "✔"),
    "warning": ("À améliorer", "!"),
    "fail": ("Problème", "✖"),
    "unknown": ("Non vérifié", "?"),
}

TITLES = {
    "arnaque": "Analyse de fiabilité d'un site",
    "audit": "Audit de sécurité d'un site",
}


def category_of(check: str) -> str:
    """Rubrique du rapport à laquelle appartient une vérification."""
    if check in CONNECTION_CHECKS:
        return "connexion"
    if check in PROTECTION_CHECKS or check.startswith("Cookie"):
        return "protection"
    return "identite"


# Titres en mots simples pour les vérifications qui ne sont pas des en-têtes.
# Le terme technique reste entre parenthèses pour la personne qui gère le site.
PLAIN_LABELS = {
    "Certificat SSL": "Carte d'identité du site (certificat SSL)",
    "Émetteur du certificat": "Organisme qui a délivré la carte d'identité",
    "Version TLS": "Niveau de chiffrement (TLS)",
    "Connexion HTTPS": "Connexion sécurisée (HTTPS)",
    "Redirection HTTP -> HTTPS": "Renvoi vers la version sécurisée du site",
    "En-têtes HTTP": "Consignes de sécurité du site (en-têtes)",
    "Résolution DNS": "Existence du nom dans l'annuaire d'Internet (DNS)",
    "Chaîne de redirections": "Parcours du lien (redirections)",
    "Âge du domaine": "Ancienneté du nom du site",
}

# Pour chaque vérification : ce que c'est et pourquoi ça compte, sans jargon.
WHY = {
    "Certificat SSL": "Le certificat est la carte d'identité du site. S'il est expiré ou invalide, "
                      "les navigateurs affichent un avertissement et les visiteurs n'osent plus continuer.",
    "Émetteur du certificat": "C'est l'organisme qui a délivré la carte d'identité du site. "
                              "Une carte « faite maison » n'est pas reconnue par les navigateurs.",
    "Version TLS": "C'est la solidité de l'enveloppe qui protège les échanges avec le site. "
                   "Les anciennes versions peuvent être ouvertes par un pirate.",
    "Connexion HTTPS": "HTTPS ferme l'enveloppe : sans lui, ce que vous envoyez au site "
                       "(mot de passe, carte bancaire) peut être lu en chemin.",
    "Redirection HTTP -> HTTPS": "Quand quelqu'un tape l'adresse sans le cadenas, le site doit le renvoyer "
                                 "vers la version sécurisée. Sinon la visite reste exposée.",
    "En-têtes HTTP": "Ce sont les consignes de sécurité que le site envoie à votre navigateur. "
                     "Sans réponse du site, on ne peut pas les vérifier.",
    "strict-transport-security": "Cette consigne dit au navigateur de ne jamais utiliser la version "
                                 "non sécurisée du site, même si on le lui propose.",
    "content-security-policy": "C'est la liste des sources autorisées à afficher du contenu sur le site. "
                               "Elle limite les dégâts si un pirate glisse un faux contenu.",
    "x-content-type-options": "Empêche le navigateur de deviner la nature d'un fichier, "
                              "pour qu'un fichier piégé ne soit pas pris pour un programme.",
    "x-frame-options": "Empêche un autre site d'afficher celui-ci caché dans une page piégée, "
                       "pour vous faire cliquer sans le savoir.",
    "referrer-policy": "Limite ce qui est transmis aux autres sites sur les pages que vous visitez.",
    "server": "Le site annonce quel logiciel il utilise et sa version. "
              "Cela aide un pirate à chercher les failles connues de cette version.",
    "x-powered-by": "Le site annonce la technologie qu'il utilise. "
                    "Cela aide un pirate à choisir ses attaques.",
    "Résolution DNS": "Le DNS est l'annuaire d'Internet : il transforme le nom du site en adresse. "
                      "Un nom absent de l'annuaire ne mène nulle part.",
    "Imitation de marque": "Les arnaqueurs copient le nom d'une marque connue en changeant une lettre, "
                           "pour tromper les visiteurs pressés.",
    "Forme de l'adresse": "Certains trucs dans une adresse (un arobase, beaucoup de tirets) servent "
                          "à cacher la vraie destination du lien.",
    "Chaîne de redirections": "Un lien peut vous envoyer d'un site à l'autre sans que vous le voyiez. "
                              "Les arnaqueurs s'en servent pour cacher la destination finale.",
    "Âge du domaine": "Le nom d'un site est enregistré à une date précise. "
                      "Les sites frauduleux utilisent souvent des noms créés très récemment.",
}
COOKIE_WHY = ("Un cookie est un petit fichier que le site garde dans votre navigateur "
              "(par exemple pour vous reconnaître une fois connecté). Mal protégé, il peut être volé.")


def label_for(check: str) -> str:
    return LABELS.get(check) or PLAIN_LABELS.get(check, check)


def why_for(check: str) -> str:
    """Explication en mots simples, ou chaîne vide si la vérification n'en a pas."""
    if check.startswith("Cookie"):
        return COOKIE_WHY
    return WHY.get(check, "")


def _state(finding) -> str:
    return "unknown" if finding.inconclusive else finding.status


def _e(text) -> str:
    return html.escape(str(text), quote=True)


def _item(finding) -> str:
    state = _state(finding)
    label, symbol = STATE_TEXT[state]
    why = why_for(finding.check)
    why = f'<p class="why"><strong>Pourquoi c\'est important :</strong> {_e(why)}</p>' if why else ""
    advice = ""
    if finding.advice and state != "ok":
        advice = f'<p class="advice"><strong>Que faire :</strong> {_e(finding.advice)}</p>'
    return (
        f'<li class="item {state}">'
        f'<span class="badge {state}"><span aria-hidden="true">{symbol}</span> {label}</span>'
        f'<div><h4>{_e(label_for(finding.check))}</h4>'
        f'<p>{_e(finding.message)}</p>{why}{advice}</div></li>'
    )


def _priority_items(findings: list) -> list:
    """Points à traiter : problèmes d'abord, puis améliorations. Les non vérifiés sont exclus."""
    todo = [f for f in findings if not f.inconclusive and f.status in ("fail", "warning")]
    return sorted(todo, key=lambda f: 0 if f.status == "fail" else 1)


def _summary_cards(findings: list) -> str:
    counts = {"ok": 0, "warning": 0, "fail": 0, "unknown": 0}
    for f in findings:
        counts[_state(f)] += 1
    cards = []
    for state in ("ok", "warning", "fail", "unknown"):
        label, _ = STATE_TEXT[state]
        cards.append(
            f'<div class="card {state}"><span class="number">{counts[state]}</span>'
            f'<span>{label}</span></div>'
        )
    return '<div class="cards">' + "".join(cards) + "</div>"


def _risk_block(risk) -> str:
    reasons = "".join(
        f"<li><strong>+{points}</strong> {_e(message)}</li>" for points, message in risk.reasons
    ) or "<li>Aucun indice de fraude détecté par les vérifications.</li>"
    note = ""
    if risk.unverified:
        note = (f'<p class="note">{risk.unverified} vérification(s) n\'ont pas pu aboutir : '
                "le score peut être sous-estimé.</p>")
    return (
        '<section><h2>Indice de risque de fraude</h2>'
        f'<div class="risk {risk.level}">'
        f'<p class="score"><span class="big">{risk.score}</span> / 100 '
        f'<span class="level">Niveau {_e(risk.level)}</span></p>'
        f'<div class="bar" role="img" aria-label="Score {risk.score} sur 100">'
        f'<div class="fill" style="width:{risk.score}%"></div></div>'
        f"<ul>{reasons}</ul>{note}"
        "<p class=\"note\">Un score est un indice, pas une preuve : un site peut obtenir un "
        "bon score et être frauduleux, ou l'inverse.</p></div></section>"
    )


def plain_summary(findings: list, risk=None):
    """Verdict en mots simples : (niveau, phrase d'accroche, lignes d'explication).

    niveau : "good", "caution", "danger" ou "unknown".
    Avec un score de risque (mode anti-arnaque), le verdict suit le score ;
    sans score (mode audit), il suit le nombre de problèmes trouvés.
    """
    conclusive = [f for f in findings if not f.inconclusive]
    unverified = len(findings) - len(conclusive)

    if not conclusive:
        return ("unknown", "Analyse impossible pour le moment.", [
            "Aucune vérification n'a pu aboutir (connexion Internet coupée ou site injoignable).",
            "Réessayez dans quelques minutes.",
        ])

    lines = []
    if risk is not None:
        if risk.level == "élevé":
            level = "danger"
            headline = "Prudence : plusieurs signes d'arnaque possibles."
            action = "Ne saisissez aucune information personnelle ou bancaire sur ce site."
        elif risk.level == "moyen":
            level = "caution"
            headline = "Soyez prudent : un signe inquiétant a été détecté."
            action = ("Avant de payer ou de saisir des informations, vérifiez l'adresse officielle "
                      "du service par un autre moyen.")
        else:
            level = "good"
            headline = "Aucun signe d'arnaque détecté parmi les vérifications faites."
            action = "Restez attentif : un site peut être frauduleux sans laisser de signe visible ici."
        lines += [message for _, message in sorted(risk.reasons, key=lambda r: -r[0])[:3]]
        lines.append(action)
    else:
        fails = [f for f in conclusive if f.status == "fail"]
        warnings = [f for f in conclusive if f.status == "warning"]
        if fails:
            level, headline = "danger", "Des problèmes importants sont à corriger."
        elif warnings:
            level, headline = "caution", "Le site est correct, mais il peut être mieux protégé."
        else:
            level, headline = "good", "Aucun problème détecté sur les points vérifiés."
        if fails or warnings:
            lines.append(f"{len(fails)} problème(s) important(s) et "
                         f"{len(warnings)} amélioration(s) possible(s).")
            lines.append("Les conseils « Que faire » sont à transmettre à la personne qui gère le site.")

    if unverified:
        lines.append(f"{unverified} vérification(s) n'ont pas pu être faites : le résultat est incomplet.")
    return level, headline, lines


CLEAR_SYMBOLS = {"good": "✔", "caution": "!", "danger": "✖", "unknown": "?"}


def _clear_block(findings: list, risk) -> str:
    level, headline, lines = plain_summary(findings, risk)
    items = "".join(f"<li>{_e(line)}</li>" for line in lines)
    return (
        f'<section class="clair {level}"><h2>En clair</h2>'
        f'<p class="headline"><span aria-hidden="true">{CLEAR_SYMBOLS[level]}</span> {_e(headline)}</p>'
        f"<ul>{items}</ul></section>"
    )


def render_html(url: str, findings: list, risk=None, mode: str = "arnaque", now=None,
                back_url=None) -> str:
    """Construit la page HTML complète du rapport.

    back_url : si fourni, ajoute un lien « Analyser un autre site » en haut (version web).
    """
    now = now or datetime.now()
    host = get_hostname(url)
    title = TITLES.get(mode, TITLES["arnaque"])

    # Points à traiter
    priority = _priority_items(findings)
    if priority:
        heading = "À corriger en priorité" if mode == "audit" else "Points d'attention"
        priority_html = (
            f"<section><h2>{heading}</h2><ul class=\"items\">"
            + "".join(_item(f) for f in priority) + "</ul></section>"
        )
    else:
        priority_html = (
            "<section><h2>Points d'attention</h2>"
            "<p>Aucun point à corriger parmi les vérifications qui ont pu aboutir.</p></section>"
        )

    # Détail par rubrique
    detail = []
    for key, group_title in GROUPS:
        items = [f for f in findings if category_of(f.check) == key]
        if items:
            detail.append(
                f'<section><h3>{group_title}</h3><ul class="items">'
                + "".join(_item(f) for f in items) + "</ul></section>"
            )
    detail_html = "<section><h2>Détail des vérifications</h2>" + "".join(detail) + "</section>"

    back = (f'<p class="back"><a href="{_e(back_url)}">← Analyser un autre site</a></p>'
            if back_url else "")
    body = (
        back
        + f"<header><p class=\"kicker\">WebGuard</p><h1>{title}</h1>"
        f'<p class="site">{_e(host)}</p>'
        f'<p class="date">Analyse du {now.strftime("%d/%m/%Y à %H:%M")}</p></header>'
        + _clear_block(findings, risk)
        + _summary_cards(findings)
        + (_risk_block(risk) if risk is not None else "")
        + priority_html
        + detail_html
        + '<footer><p>Analyse passive : WebGuard consulte uniquement des informations publiques, '
        "comme le ferait un navigateur. Ce rapport est un outil d'aide, il ne remplace pas "
        "l'avis d'un professionnel de la sécurité.</p>"
        f"<p>Généré par WebGuard {__version__}.</p></footer>"
    )

    return (
        '<!doctype html>\n<html lang="fr">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{title} : {_e(host)}</title>\n<style>{CSS}</style>\n</head>\n"
        f"<body><main>{body}</main></body>\n</html>\n"
    )


CSS = """
:root{--bg:#f6f7f9;--panel:#fff;--text:#1c2430;--muted:#5b6675;--line:#dde2e8;
--ok:#1a7f4b;--ok-bg:#e3f4ea;--warn:#8a5a00;--warn-bg:#fdf0d5;
--fail:#b3261e;--fail-bg:#fbe4e2;--unknown:#4a5568;--unknown-bg:#e8ecf1;--accent:#1f4e8c}
@media (prefers-color-scheme:dark){:root{--bg:#12161c;--panel:#1b222b;--text:#e8edf3;
--muted:#9aa6b5;--line:#2c3541;--ok:#56c58a;--ok-bg:#16301f;--warn:#e6b450;--warn-bg:#35290f;
--fail:#ff8a80;--fail-bg:#3a1a18;--unknown:#aab4c2;--unknown-bg:#242c37;--accent:#7fb0ee}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:860px;margin:0 auto;padding:24px 16px 48px}
header{margin-bottom:20px}
.kicker{margin:0;color:var(--accent);font-weight:700;letter-spacing:.08em;text-transform:uppercase;font-size:.8rem}
h1{margin:.2rem 0 .3rem;font-size:1.7rem;line-height:1.2}
h2{margin:0 0 .6rem;font-size:1.25rem}
h3{margin:1.2rem 0 .5rem;font-size:1.05rem;color:var(--muted)}
h4{margin:0 0 .15rem;font-size:1rem}
.site{margin:0;font-size:1.25rem;font-weight:600;overflow-wrap:anywhere}
.date{margin:.2rem 0 0;color:var(--muted);font-size:.9rem}
section{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:16px}
.back{margin:0 0 12px}.back a{color:var(--accent);font-weight:600}
.clair{border-left:6px solid var(--unknown)}
.clair.good{border-left-color:var(--ok);background:var(--ok-bg)}
.clair.caution{border-left-color:var(--warn);background:var(--warn-bg)}
.clair.danger{border-left-color:var(--fail);background:var(--fail-bg)}
.clair.unknown{background:var(--unknown-bg)}
.headline{margin:.1rem 0 .5rem;font-size:1.25rem;font-weight:700}
.clair ul{margin:.2rem 0 0;padding-left:1.2rem}
.why{margin-top:.25rem !important;color:var(--muted);font-size:.93rem}
section section{background:none;border:0;border-radius:0;padding:0;margin:0}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
.card{border-radius:12px;padding:12px;text-align:center;display:flex;flex-direction:column;font-weight:600}
.card .number{font-size:1.8rem;line-height:1.1}
.card.ok{background:var(--ok-bg);color:var(--ok)}
.card.warning{background:var(--warn-bg);color:var(--warn)}
.card.fail{background:var(--fail-bg);color:var(--fail)}
.card.unknown{background:var(--unknown-bg);color:var(--unknown)}
.items{list-style:none;margin:0;padding:0}
.item{display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-top:1px solid var(--line)}
.item:first-child{border-top:0}
.item p{margin:0;overflow-wrap:anywhere}
.advice{margin-top:.3rem !important;color:var(--muted)}
.badge{flex:0 0 7.5rem;text-align:center;border-radius:999px;padding:2px 8px;font-size:.82rem;font-weight:700}
.badge.ok{background:var(--ok-bg);color:var(--ok)}
.badge.warning{background:var(--warn-bg);color:var(--warn)}
.badge.fail{background:var(--fail-bg);color:var(--fail)}
.badge.unknown{background:var(--unknown-bg);color:var(--unknown)}
.score{margin:0 0 .5rem}.big{font-size:2.4rem;font-weight:800;line-height:1}
.level{margin-left:.6rem;font-weight:700}
.risk.faible .level,.risk.faible .fill{color:var(--ok);background:none}
.risk.moyen .level{color:var(--warn)}.risk.élevé .level{color:var(--fail)}
.bar{height:12px;border-radius:999px;background:var(--unknown-bg);overflow:hidden;margin-bottom:.8rem}
.fill{height:100%;background:var(--accent)}
.risk.faible .fill{background:var(--ok)}.risk.moyen .fill{background:var(--warn)}
.risk.élevé .fill{background:var(--fail)}
.risk ul{margin:.2rem 0 .6rem;padding-left:1.2rem}
.note{color:var(--muted);font-size:.9rem;margin:.3rem 0 0}
footer{color:var(--muted);font-size:.85rem;margin-top:24px}
@media (max-width:520px){.item{flex-direction:column;gap:6px}.badge{flex:none}}
@media print{body{background:#fff;color:#000}section,.card{break-inside:avoid;border-color:#bbb}}
"""
