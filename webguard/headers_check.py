"""Vérification des en-têtes de sécurité HTTP et de la redirection HTTP -> HTTPS.

Requêtes passives uniquement (équivalent à ce que ferait un navigateur).
"""
import ssl
import urllib.error
import urllib.request

from . import netguard
from .models import Finding
from .ssl_check import describe_verification_error
from .utils import get_hostname, make_ssl_context

USER_AGENT = "WebGuard/0.1 (outil pedagogique; analyse passive)"

# nom de l'en-tête -> (explication, conseil)
SECURITY_HEADERS = {
    "strict-transport-security": (
        "Force le navigateur à n'utiliser que HTTPS.",
        "Ajouter : Strict-Transport-Security: max-age=31536000; includeSubDomains",
    ),
    "content-security-policy": (
        "Limite les sources de scripts et réduit le risque d'attaque XSS.",
        "Définir une politique Content-Security-Policy adaptée au site.",
    ),
    "x-content-type-options": (
        "Empêche le navigateur de deviner le type des fichiers.",
        "Ajouter : X-Content-Type-Options: nosniff",
    ),
    "x-frame-options": (
        "Protège contre le détournement de clics (clickjacking).",
        "Ajouter : X-Frame-Options: DENY (ou SAMEORIGIN).",
    ),
    "referrer-policy": (
        "Contrôle les informations envoyées aux autres sites.",
        "Ajouter : Referrer-Policy: strict-origin-when-cross-origin",
    ),
}


def analyze_headers(headers: dict) -> list:
    """Analyse un dictionnaire d'en-têtes de réponse HTTP (hors ligne)."""
    lowered = {k.lower(): v for k, v in headers.items()}
    findings = []

    for name, (why, advice) in SECURITY_HEADERS.items():
        # X-Frame-Options peut être remplacé par frame-ancestors dans la CSP
        if name == "x-frame-options" and "frame-ancestors" in lowered.get(
            "content-security-policy", ""
        ):
            findings.append(Finding(name, "ok", "Protection anti-clickjacking via la CSP."))
            continue
        if name in lowered:
            findings.append(Finding(name, "ok", "Présent."))
        else:
            findings.append(Finding(name, "warning", f"Absent. {why}", advice))

    server = lowered.get("server", "")
    if any(ch.isdigit() for ch in server):
        findings.append(Finding(
            "server", "warning",
            f"Le serveur révèle sa version : {server!r}.",
            "Masquer la version du serveur pour limiter les informations données aux attaquants.",
        ))
    if "x-powered-by" in lowered:
        findings.append(Finding(
            "x-powered-by", "warning",
            f"Technologie exposée : {lowered['x-powered-by']!r}.",
            "Supprimer l'en-tête X-Powered-By.",
        ))
    return findings


def analyze_cookies(set_cookie_headers: list) -> list:
    """Vérifie les attributs de sécurité des cookies (Secure, HttpOnly, SameSite)."""
    findings = []
    for raw in set_cookie_headers:
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        missing = [a for a in ("secure", "httponly", "samesite") if a not in attrs]
        if missing:
            findings.append(Finding(
                f"Cookie « {name} »", "warning",
                "Attributs manquants : " + ", ".join(missing) + ".",
                "Ajouter Secure, HttpOnly et SameSite aux cookies sensibles (session, connexion).",
            ))
        else:
            findings.append(Finding(f"Cookie « {name} »", "ok", "Attributs de sécurité présents."))
    return findings


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Empêche le suivi automatique des redirections pour pouvoir les observer."""

    def redirect_request(self, *args, **kwargs):
        return None


def _fetch(url: str, timeout: float):
    """Retourne (code, objet headers). Gère les codes d'erreur HTTP sans lever."""
    context = make_ssl_context()
    if netguard.is_enabled():
        # Mode web : connexions limitées aux adresses publiques (voir netguard.py).
        handlers = netguard.guarded_handlers(context)
    else:
        handlers = [urllib.request.HTTPSHandler(context=context)]
    opener = urllib.request.build_opener(_NoRedirect, *handlers)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.headers
    except urllib.error.HTTPError as err:  # 3xx/4xx/5xx
        return err.code, err.headers


def check_headers(url: str, timeout: float = 8.0) -> list:
    """Récupère la page d'accueil en HTTPS et analyse en-têtes et cookies."""
    host = get_hostname(url)
    try:
        status, headers = _fetch(f"https://{host}/", timeout)
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            finding = describe_verification_error(exc.reason, check="En-têtes HTTP")
            finding.message = "Analyse impossible : " + finding.message
            return [finding]
        return [Finding("En-têtes HTTP", "warning", f"Impossible de récupérer la page ({exc.reason}).",
                        inconclusive=True)]
    except OSError as exc:
        return [Finding("En-têtes HTTP", "warning", f"Impossible de récupérer la page ({exc}).",
                        inconclusive=True)]

    findings = analyze_headers(dict(headers.items()))
    findings += analyze_cookies(headers.get_all("Set-Cookie") or [])
    return findings


def check_https_redirect(url: str, timeout: float = 8.0) -> list:
    """Vérifie que http://site redirige bien vers https://."""
    host = get_hostname(url)
    try:
        status, headers = _fetch(f"http://{host}/", timeout)
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ConnectionRefusedError):
            return [Finding(
                "Redirection HTTP -> HTTPS", "ok",
                "Le port HTTP est fermé (seul HTTPS est utilisé).",
            )]
        # Autre erreur (DNS, délai, proxy...) : on ne peut pas conclure.
        return [Finding(
            "Redirection HTTP -> HTTPS", "warning",
            "Impossible de vérifier la redirection (site injoignable en HTTP).",
            "Vérifier la connexion Internet et réessayer.",
            inconclusive=True,
        )]

    location = headers.get("Location", "")
    if status in (301, 302, 307, 308) and location.lower().startswith("https://"):
        return [Finding("Redirection HTTP -> HTTPS", "ok", f"Redirection vers HTTPS (code {status}).")]
    return [Finding(
        "Redirection HTTP -> HTTPS", "fail",
        "Le site reste accessible en HTTP non chiffré.",
        "Rediriger tout le trafic HTTP vers HTTPS (redirection 301).",
    )]
