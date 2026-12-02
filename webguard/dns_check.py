"""Résolution DNS : le nom de domaine existe-t-il, et vers quoi pointe-t-il ?

Le DNS est l'annuaire d'Internet : il traduit un nom (example.com) en adresses IP.
Bibliothèque standard uniquement.
"""
import ipaddress
import socket

from .models import Finding
from .utils import get_hostname

CHECK = "Résolution DNS"
MAX_SHOWN = 4  # nombre maximum d'adresses affichées dans le rapport

# Nom réservé par l'IANA pour les exemples : il se résout toujours si Internet fonctionne.
CONTROL_HOST = "example.com"


def analyze_addresses(addresses: list) -> Finding:
    """Analyse la liste d'adresses IP obtenues pour un nom de domaine.

    Un site public ne devrait pas pointer vers une adresse privée ou locale
    (192.168.x.x, 127.0.0.1...) : ces adresses ne sont pas joignables depuis Internet.
    """
    parsed = [ipaddress.ip_address(a) for a in addresses]
    non_public = [str(ip) for ip in parsed if not ip.is_global]

    if non_public:
        return Finding(
            CHECK, "warning",
            "Le nom pointe vers une adresse non publique : " + ", ".join(non_public) + ".",
            "Un site accessible sur Internet doit pointer vers une adresse publique. "
            "Configuration erronée ou nom détourné : à vérifier.",
        )

    shown = ", ".join(str(ip) for ip in parsed[:MAX_SHOWN])
    extra = len(parsed) - MAX_SHOWN
    if extra > 0:
        shown += f" (+{extra} autre(s))"
    return Finding(CHECK, "ok", f"Le nom pointe vers {len(parsed)} adresse(s) IP : {shown}.")


def _dns_is_working() -> bool:
    """Vrai si un nom qui existe sûrement se résout.

    Sert à distinguer « ce domaine n'existe pas » de « je n'ai pas de connexion » :
    sans cette précaution, une coupure réseau ferait croire que tous les sites sont faux.
    """
    try:
        socket.getaddrinfo(CONTROL_HOST, None, proto=socket.IPPROTO_TCP)
        return True
    except OSError:
        return False


def check_dns(url: str) -> list:
    """Interroge le DNS pour le nom de domaine du site."""
    host = get_hostname(url)

    try:
        ipaddress.ip_address(host)
        return []  # le site est donné par une adresse IP : rien à résoudre
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        if exc.errno == socket.EAI_NONAME and _dns_is_working():
            return [Finding(
                CHECK, "fail",
                "Ce nom de domaine n'existe pas (aucune adresse trouvée).",
                "Vérifier l'orthographe de l'adresse. Un nom qui n'existe pas ne mène à aucun site.",
            )]
        return [Finding(
            CHECK, "warning",
            "Résolution DNS impossible (erreur temporaire, DNS indisponible ou pas de connexion).",
            "Vérifier la connexion Internet et réessayer.",
            inconclusive=True,
        )]
    except (UnicodeError, OSError):
        return [Finding(CHECK, "warning", "Nom de domaine invalide ou illisible.", inconclusive=True)]

    addresses = sorted({info[4][0].split("%")[0] for info in infos})
    return [analyze_addresses(addresses)]
