"""Suivi de la chaîne de redirections d'un lien.

Les arnaqueurs enchaînent souvent des redirections pour masquer la destination
finale. On suit chaque étape, une par une, et on l'affiche.
"""
import ssl
import urllib.error
from urllib.parse import urljoin, urlparse

from .headers_check import _fetch
from .models import Finding
from .netguard import UnknownHost, UnsafeTarget
from .ssl_check import describe_verification_error
from .utils import normalize_url

CHECK = "Chaîne de redirections"
REDIRECT_CODES = (301, 302, 303, 307, 308)
MAX_HOPS = 8     # au-delà, on considère le lien suspect
MANY_HOPS = 3    # au-delà, on affiche un avertissement
MAX_SHOWN_LEN = 60


# --------------------------------------------------------------------------
# Partie "analyse" : pas d'Internet nécessaire, facile à tester
# --------------------------------------------------------------------------

def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def same_site(host_a: str, host_b: str) -> bool:
    """Vrai si les deux noms désignent le même site (www ou sous-domaine compris).

    >>> same_site("example.com", "www.example.com")
    True
    >>> same_site("example.com", "exemple-faux.com")
    False
    """
    a = host_a[4:] if host_a.startswith("www.") else host_a
    b = host_b[4:] if host_b.startswith("www.") else host_b
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _short(url: str) -> str:
    parsed = urlparse(url)
    path = "" if parsed.path in ("", "/") else parsed.path
    text = f"{parsed.hostname}{path}"
    if len(text) > MAX_SHOWN_LEN:
        text = text[: MAX_SHOWN_LEN - 3] + "..."
    return text


def analyze_redirect_chain(chain: list, problem=None) -> Finding:
    """Analyse une chaîne [(url, code), ...] et retourne un résultat unique."""
    redirects = len(chain) - 1
    route = " -> ".join(_short(url) for url, _ in chain)

    if redirects == 0 and problem is None:
        return Finding(CHECK, "ok", "Aucune redirection : la page répond directement.")

    status = "ok"
    notes = []

    def raise_to(level):
        nonlocal status
        order = {"ok": 0, "warning": 1, "fail": 2}
        if order[level] > order[status]:
            status = level

    if problem == "loop":
        notes.append("boucle de redirections")
        raise_to("fail")
    elif problem == "too_many":
        notes.append(f"plus de {MAX_HOPS} redirections")
        raise_to("fail")
    elif redirects > MANY_HOPS:
        notes.append(f"{redirects} redirections, c'est beaucoup")
        raise_to("warning")

    first_host, last_host = _host(chain[0][0]), _host(chain[-1][0])
    if not same_site(first_host, last_host):
        notes.append(f"le lien mène vers un autre site ({last_host})")
        raise_to("warning")

    for (current, _), (following, _) in zip(chain, chain[1:]):
        if current.startswith("https://") and following.startswith("http://"):
            notes.append("passage d'HTTPS à HTTP non chiffré")
            raise_to("warning")
            break

    message = f"{redirects} redirection(s) : {route}"
    if notes:
        message += " (" + " ; ".join(notes) + ")"
    advice = ""
    if status != "ok":
        advice = ("Vérifier où mène réellement le lien avant de saisir des informations "
                  "personnelles ou bancaires.")
    return Finding(CHECK, status, message, advice)


# --------------------------------------------------------------------------
# Partie "réseau" : visite réellement les adresses
# --------------------------------------------------------------------------

def follow_redirects(start_url: str, timeout: float = 8.0, max_hops: int = MAX_HOPS):
    """Suit les redirections une par une.

    Retourne (chaîne, problème) où chaîne = [(url, code), ...] et
    problème vaut None, "loop" ou "too_many".
    """
    chain = []
    seen = set()
    url = start_url
    while True:
        if url in seen:
            return chain, "loop"
        seen.add(url)

        status, headers = _fetch(url, timeout)
        chain.append((url, status))

        location = headers.get("Location")
        if status not in REDIRECT_CODES or not location:
            return chain, None
        if len(chain) > max_hops:
            return chain, "too_many"
        url = urljoin(url, location)  # gère aussi les adresses relatives (/page)


def _strip_credentials(url: str) -> str:
    """Retire « identifiant@ » d'une adresse avant de la visiter.

    Dans « https://paypal.com@evil.com/ », le vrai site est evil.com : l'identifiant
    n'est qu'un leurre, et on ne doit pas l'envoyer au serveur.
    """
    parsed = urlparse(url)
    if parsed.username is None and parsed.password is None:
        return url
    host = parsed.hostname or ""
    if ":" in host:  # adresse IPv6
        host = f"[{host}]"
    netloc = host + (f":{parsed.port}" if parsed.port else "")
    return parsed._replace(netloc=netloc).geturl()


def check_redirect_chain(url: str, timeout: float = 8.0) -> list:
    """Suit le lien donné et décrit le parcours."""
    start = _strip_credentials(normalize_url(url))
    try:
        chain, problem = follow_redirects(start, timeout)
    except (urllib.error.URLError, UnsafeTarget) as exc:
        blocked = exc if isinstance(exc, UnsafeTarget) else getattr(exc, "reason", None)
        if isinstance(blocked, UnsafeTarget) and not isinstance(blocked, UnknownHost):
            return [Finding(
                CHECK, "warning",
                "Le lien mène vers une adresse que l'analyse refuse de visiter "
                "(réseau privé ou port inhabituel) : suivi arrêté.",
                "Un site public qui renvoie vers une adresse interne est anormal : prudence.",
            )]
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            return [describe_verification_error(exc.reason, check=CHECK)]
        return [Finding(CHECK, "warning", f"Impossible de suivre le lien ({exc.reason}).", inconclusive=True)]
    except OSError as exc:
        return [Finding(CHECK, "warning", f"Impossible de suivre le lien ({exc}).", inconclusive=True)]
    return [analyze_redirect_chain(chain, problem)]
