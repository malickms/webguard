"""Détection des faux sites qui imitent un vrai nom (typosquatting) et des adresses suspectes.

Exemples d'imitations : paypa1.com, g00gle.com, paypla.com, paypal-secure-login.com,
paypal.com.verification-compte.net.

Ce sont des heuristiques : un résultat est un indice, jamais une preuve. La liste de
marques ci-dessous est volontairement courte : tu peux l'agrandir.
"""
import ipaddress
from urllib.parse import urlparse

from .models import Finding
from .utils import normalize_url

CHECK = "Imitation de marque"
CHECK_URL = "Forme de l'adresse"

# Sites souvent imités dans les arnaques (voyage, banque, achats, administrations).
KNOWN_DOMAINS = (
    "paypal.com", "booking.com", "airbnb.com", "airbnb.fr", "expedia.com",
    "tripadvisor.com", "airfrance.fr", "sncf-connect.com", "amazon.com", "amazon.fr",
    "amazon.ca", "ebay.com", "aliexpress.com", "leboncoin.fr", "vinted.fr",
    "google.com", "facebook.com", "instagram.com", "whatsapp.com", "linkedin.com",
    "apple.com", "microsoft.com", "netflix.com", "orange.fr", "laposte.fr",
    "ameli.fr", "caf.fr", "impots.gouv.fr", "canada.ca", "canadapost.ca",
    "desjardins.com", "bmo.com", "td.com",
)

# Deuxièmes niveaux courants (co.uk, gouv.fr...) pour retrouver le « vrai » nom.
SECOND_LEVELS = {"co", "com", "org", "net", "gov", "gouv", "ac", "edu"}

MIN_BRAND_LENGTH = 4         # marques plus courtes ignorées (trop de faux positifs)
MIN_TYPO_BRAND_LENGTH = 6    # pour la détection de faute de frappe
MANY_SUBDOMAINS = 4
MANY_HYPHENS = 3


# --------------------------------------------------------------------------
# Outils de comparaison
# --------------------------------------------------------------------------

def edit_distance(a: str, b: str) -> int:
    """Nombre de modifications (ajout, retrait, remplacement, inversion) entre deux mots.

    >>> edit_distance("paypal", "paypla")
    1
    >>> edit_distance("google", "gogle")
    1
    >>> edit_distance("kitten", "sitting")
    3
    """
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)  # lettres inversées
    return d[len(a)][len(b)]


def homoglyph_variants(label: str) -> set:
    """Versions « corrigées » d'un nom où des chiffres ou lettres jouent un autre rôle.

    >>> "paypal" in homoglyph_variants("paypa1")
    True
    >>> "google" in homoglyph_variants("g00gle")
    True
    """
    base = label.replace("0", "o").replace("3", "e").replace("5", "s").replace("4", "a")
    variants = set()
    for replacement in ("l", "i"):  # un « 1 » peut imiter un « l » ou un « i »
        version = base.replace("1", replacement)
        variants.add(version)
        variants.add(version.replace("rn", "m").replace("vv", "w"))
        variants.add(version.replace("-", ""))
    return variants


def split_domain(host: str):
    """Sépare un nom en (sous-domaines, nom principal, extension).

    >>> split_domain("www.paypal.com")
    (['www'], 'paypal', 'com')
    >>> split_domain("shop.example.co.uk")
    (['shop'], 'example', 'co.uk')
    """
    labels = host.lower().strip(".").split(".")
    if len(labels) < 2:
        return [], labels[0], ""
    suffix_size = 1
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVELS:
        suffix_size = 2
    suffix = ".".join(labels[-suffix_size:])
    main = labels[-suffix_size - 1]
    return labels[: -suffix_size - 1], main, suffix


def official_domain(host: str):
    """Retourne le domaine connu auquel appartient ce nom, ou None."""
    host = host.lower().strip(".")
    for known in KNOWN_DOMAINS:
        if host == known or host.endswith("." + known):
            return known
    return None


# --------------------------------------------------------------------------
# Analyse
# --------------------------------------------------------------------------

def find_lookalike(host: str):
    """Cherche la marque imitée. Retourne (type, domaine_connu) ou None.

    Types, du plus grave au moins grave : "lookalike" (lettres modifiées),
    "contains" (marque dans le nom), "other_extension" (même nom, autre extension).
    """
    subdomains, main, suffix = split_domain(host)
    tokens = set(main.split("-"))
    for label in subdomains:
        tokens.update(label.split("-"))

    best = None
    rank = {"lookalike": 3, "contains": 2, "other_extension": 1}
    for known in KNOWN_DOMAINS:
        brand = split_domain(known)[1]
        if len(brand) < MIN_BRAND_LENGTH:
            continue

        kind = None
        if main == brand:
            kind = "other_extension"
        elif brand in homoglyph_variants(main):
            kind = "lookalike"
        elif len(brand) >= MIN_TYPO_BRAND_LENGTH and edit_distance(main, brand) == 1:
            kind = "lookalike"
        elif brand in tokens:
            kind = "contains"

        if kind and (best is None or rank[kind] > rank[best[0]]):
            best = (kind, known)
    return best


def analyze_brand(host: str) -> Finding:
    """Résultat de la comparaison d'un nom avec les marques connues."""
    official = official_domain(host)
    if official:
        return Finding(CHECK, "ok", f"Domaine officiel d'une marque connue : {official}.")

    match = find_lookalike(host)
    advice = ("Ne saisissez aucune information personnelle ou bancaire avant d'avoir "
              "vérifié l'adresse officielle du service.")
    if match is None:
        return Finding(
            CHECK, "ok",
            f"Ne ressemble à aucune des {len(KNOWN_DOMAINS)} marques de la liste (liste limitée).",
        )

    kind, known = match
    if kind == "lookalike":
        return Finding(
            CHECK, "fail",
            f"Le nom « {host} » ressemble à « {known} » avec des lettres modifiées : imitation possible.",
            advice,
        )
    if kind == "contains":
        return Finding(
            CHECK, "warning",
            f"Le nom contient « {split_domain(known)[1]} » mais n'appartient pas à {known}.",
            advice,
        )
    return Finding(
        CHECK, "warning",
        f"Même nom que {known} avec une autre extension : à vérifier (peut être légitime).",
        advice,
    )


def analyze_url_shape(url: str) -> Finding:
    """Repère les astuces classiques dans la forme de l'adresse."""
    parsed = urlparse(normalize_url(url))
    host = (parsed.hostname or "").lower()
    subdomains = split_domain(host)[0]
    notes = []

    if "@" in parsed.netloc:
        notes.append("contient un « @ » : le vrai site est celui écrit après le « @ »")
    if any(label.startswith("xn--") for label in host.split(".")):
        notes.append("caractères internationaux (xn--), parfois utilisés pour imiter des lettres")
    if host.count("-") >= MANY_HYPHENS:
        notes.append("beaucoup de tirets")
    if len(subdomains) >= MANY_SUBDOMAINS:
        notes.append("beaucoup de sous-domaines")

    if notes:
        return Finding(
            CHECK_URL, "warning",
            "Adresse inhabituelle : " + " ; ".join(notes) + ".",
            "Les adresses des sites fiables sont en général courtes et lisibles.",
        )
    return Finding(CHECK_URL, "ok", "Forme d'adresse normale.")


def check_lookalike(url: str) -> list:
    """Vérifie l'imitation de marque et la forme de l'adresse."""
    parsed = urlparse(normalize_url(url))
    host = (parsed.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        return []  # adresse IP : déjà signalée par les autres vérifications
    except ValueError:
        pass
    return [analyze_brand(host), analyze_url_shape(url)]
