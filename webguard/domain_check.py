"""Âge du domaine, via RDAP (le successeur moderne du WHOIS).

Pourquoi c'est utile : les sites frauduleux utilisent souvent des domaines créés
depuis très peu de temps. Ce n'est qu'un indice, jamais une preuve.

Bibliothèque standard uniquement : aucune dépendance à installer.
"""
import ipaddress
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone

from .models import Finding
from .utils import get_hostname, make_ssl_context

# Fichier officiel de l'IANA qui indique, pour chaque extension (.com, .fr...),
# quel serveur RDAP interroger.
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
USER_AGENT = "WebGuard/0.1 (outil pedagogique; analyse passive)"

VERY_RECENT_DAYS = 30   # en dessous : échec (risque élevé)
RECENT_DAYS = 180       # en dessous : avertissement
MAX_LOOKUPS = 6         # nombre maximum de noms essayés pour un même site

CHECK = "Âge du domaine"


# --------------------------------------------------------------------------
# Partie "analyse" : pas d'Internet nécessaire, facile à tester
# --------------------------------------------------------------------------

def candidate_domains(hostname: str) -> list:
    """Liste des noms à essayer, du plus long au plus court.

    On ne sait pas où s'arrête le « vrai » nom de domaine (example.com ou
    example.co.uk ?). On essaie donc de retirer les sous-domaines un par un
    jusqu'à ce que le registre reconnaisse le nom.

    >>> candidate_domains("www.example.com")
    ['www.example.com', 'example.com']
    """
    labels = hostname.lower().strip(".").split(".")
    count = max(len(labels) - 1, 1)
    return [".".join(labels[i:]) for i in range(count)][:MAX_LOOKUPS]


def find_rdap_server(bootstrap: dict, domain: str):
    """Trouve l'adresse du serveur RDAP pour l'extension du domaine."""
    extension = domain.rsplit(".", 1)[-1].lower()
    for extensions, urls in bootstrap.get("services", []):
        if extension in [e.lower() for e in extensions]:
            https_urls = [u for u in urls if u.startswith("https://")]
            server = (https_urls or urls)[0]
            return server if server.endswith("/") else server + "/"
    return None


def parse_registration_date(rdap_data: dict):
    """Extrait la date de création d'une réponse RDAP (ou None)."""
    for event in rdap_data.get("events", []):
        if event.get("eventAction") == "registration":
            raw = event.get("eventDate", "")
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return None
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
    return None


def _human_age(days: int) -> str:
    if days < 60:
        return f"{days} jour(s)"
    if days < 730:
        return f"environ {days // 30} mois"
    return f"environ {days // 365} ans"


def analyze_domain_age(created, now=None) -> Finding:
    """Transforme une date de création en résultat lisible."""
    if created is None:
        return Finding(
            CHECK, "warning",
            "Date de création introuvable dans le registre.",
            "Certaines extensions ne publient pas cette information.",
            inconclusive=True,
        )
    now = now or datetime.now(timezone.utc)
    days = (now - created).days
    date_text = created.strftime("%d/%m/%Y")
    age = _human_age(days)

    if days < VERY_RECENT_DAYS:
        return Finding(
            CHECK, "fail",
            f"Domaine très récent : créé le {date_text} ({age}).",
            "Les sites frauduleux utilisent souvent des domaines tout neufs. "
            "Ce n'est pas une preuve, mais cela invite à la prudence.",
        )
    if days < RECENT_DAYS:
        return Finding(
            CHECK, "warning",
            f"Domaine récent : créé le {date_text} ({age}).",
            "Vérifier la réputation du site avant de lui faire confiance.",
        )
    return Finding(CHECK, "ok", f"Domaine ancien : créé le {date_text} ({age}).")


# --------------------------------------------------------------------------
# Partie "réseau" : interroge Internet
# --------------------------------------------------------------------------

def _get_json(url: str, timeout: float = 8.0) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json, application/json"},
    )
    with urllib.request.urlopen(request, timeout=timeout, context=make_ssl_context()) as response:
        return json.load(response)


def check_domain_age(url: str, timeout: float = 8.0) -> list:
    """Interroge le registre RDAP et analyse l'âge du domaine."""
    host = get_hostname(url)

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass  # c'est un nom de domaine : cas normal
    else:
        return [Finding(
            CHECK, "warning",
            "Le site est désigné par une adresse IP, pas par un nom de domaine.",
            "Les sites légitimes utilisent presque toujours un nom de domaine.",
        )]

    try:
        bootstrap = _get_json(BOOTSTRAP_URL, timeout)
        for domain in candidate_domains(host):
            server = find_rdap_server(bootstrap, domain)
            if server is None:
                return [Finding(
                    CHECK, "warning",
                    "Cette extension de domaine n'a pas de service RDAP public.",
                    "Impossible d'estimer l'âge du domaine automatiquement.",
                    inconclusive=True,
                )]
            try:
                data = _get_json(f"{server}domain/{domain}", timeout)
            except urllib.error.HTTPError as err:
                if err.code == 404:
                    continue  # ce n'est pas le bon niveau de nom : on retire un sous-domaine
                raise
            return [analyze_domain_age(parse_registration_date(data))]
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return [Finding(
            CHECK, "warning",
            f"Impossible de consulter le registre ({exc.__class__.__name__}).",
            "Vérifier la connexion Internet et réessayer.",
            inconclusive=True,
        )]

    return [Finding(CHECK, "warning", "Domaine introuvable dans le registre RDAP.", inconclusive=True)]
