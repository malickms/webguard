"""Fonctions utilitaires : normalisation d'URL et extraction du nom d'hôte."""
import ssl
from urllib.parse import urlparse


def make_ssl_context() -> ssl.SSLContext:
    """Contexte TLS standard (vérification complète du certificat).

    Si le paquet optionnel `certifi` est installé, ses autorités de confiance
    s'ajoutent à celles du système. Cela évite des fausses alertes, notamment
    sous Windows où le magasin de certificats peut être incomplet.
    """
    context = ssl.create_default_context()
    try:
        import certifi

        context.load_verify_locations(cafile=certifi.where())
    except ImportError:
        pass
    return context


def normalize_url(raw: str) -> str:
    """Ajoute https:// si l'utilisateur n'a pas mis de schéma.

    >>> normalize_url("example.com")
    'https://example.com'
    >>> normalize_url("http://example.com/a")
    'http://example.com/a'
    """
    raw = raw.strip()
    if not raw:
        raise ValueError("URL vide")
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"URL invalide : {raw!r}")
    return raw


def get_hostname(url: str) -> str:
    """Retourne le nom d'hôte d'une URL."""
    host = urlparse(normalize_url(url)).hostname
    if not host:
        raise ValueError(f"Impossible d'extraire l'hôte de {url!r}")
    return host
