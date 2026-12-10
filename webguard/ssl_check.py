"""Vérification du certificat SSL/TLS (connexion standard, sans scan intrusif)."""
import socket
import ssl
from datetime import datetime, timezone

from . import netguard
from .models import Finding
from .utils import make_ssl_context

EXPIRY_WARNING_DAYS = 30

# Codes OpenSSL : 20 = émetteur local introuvable, 21 = première chaîne non vérifiable.
# Ces deux cas peuvent venir de l'ordinateur de l'utilisateur autant que du site.
INCONCLUSIVE_VERIFY_CODES = (20, 21)


def describe_verification_error(exc: ssl.SSLCertVerificationError, check: str = "Certificat SSL") -> Finding:
    """Transforme une erreur de vérification en résultat compréhensible.

    On distingue les cas où le site est réellement en faute (expiré, mauvais nom,
    auto-signé) de ceux où on ne peut pas conclure (autorité inconnue localement).
    """
    code = getattr(exc, "verify_code", None)
    message = getattr(exc, "verify_message", str(exc))
    if code in INCONCLUSIVE_VERIFY_CODES:
        return Finding(
            check, "warning",
            f"Chaîne de confiance non vérifiable ({message}).",
            "Soit le serveur envoie une chaîne de certificats incomplète, soit votre "
            "ordinateur ou réseau ne reconnaît pas l'autorité (antivirus, proxy, magasin "
            "de certificats Windows). Comparez avec un navigateur et essayez : pip install certifi",
            inconclusive=True,
        )
    return Finding(
        check, "fail",
        f"Le certificat n'est pas valide : {message}.",
        "Un navigateur afficherait un avertissement : corriger le certificat.",
    )


def analyze_certificate(cert: dict, now=None) -> list:
    """Analyse un certificat (dict retourné par ssl.getpeercert()).

    Séparé de la partie réseau pour pouvoir être testé hors ligne.
    """
    now = now or datetime.now(timezone.utc)
    findings = []

    not_after = cert.get("notAfter")
    if not_after:
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
        days_left = (expiry - now).days
        if days_left < 0:
            findings.append(Finding(
                "Certificat SSL", "fail",
                f"Le certificat a expiré il y a {-days_left} jour(s).",
                "Renouveler le certificat immédiatement (Let's Encrypt est gratuit).",
            ))
        elif days_left <= EXPIRY_WARNING_DAYS:
            findings.append(Finding(
                "Certificat SSL", "warning",
                f"Le certificat expire dans {days_left} jour(s).",
                "Prévoir le renouvellement, idéalement automatique.",
            ))
        else:
            findings.append(Finding(
                "Certificat SSL", "ok",
                f"Certificat valide, expire dans {days_left} jours.",
            ))

    issuer = dict(x[0] for x in cert.get("issuer", ()))
    subject = dict(x[0] for x in cert.get("subject", ()))
    if issuer and issuer == subject:
        findings.append(Finding(
            "Émetteur du certificat", "warning",
            "Le certificat semble auto-signé.",
            "Utiliser un certificat émis par une autorité reconnue.",
        ))
    elif issuer:
        name = issuer.get("organizationName") or issuer.get("commonName", "inconnu")
        findings.append(Finding("Émetteur du certificat", "ok", f"Émis par : {name}."))

    return findings


def _open_socket(hostname: str, port: int, timeout: float):
    """Connexion TCP. En mode web, uniquement vers une adresse publique vérifiée."""
    if netguard.is_enabled():
        return netguard.connect_public(hostname, port, timeout)
    return socket.create_connection((hostname, port), timeout=timeout)


def check_ssl(hostname: str, port: int = 443, timeout: float = 5.0) -> list:
    """Se connecte en TLS au serveur et analyse son certificat."""
    context = make_ssl_context()
    try:
        with _open_socket(hostname, port, timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except ssl.SSLCertVerificationError as exc:
        return [describe_verification_error(exc)]
    except (socket.timeout, TimeoutError):
        return [Finding("Connexion HTTPS", "warning", "Délai dépassé lors de la connexion HTTPS.",
                        inconclusive=True)]
    except ssl.SSLError as exc:
        return [Finding(
            "Connexion HTTPS", "fail",
            f"Impossible d'établir une connexion HTTPS sécurisée ({exc.__class__.__name__}).",
            "Vérifier que le site propose bien HTTPS sur le port 443.",
        )]
    except ConnectionRefusedError:
        return [Finding(
            "Connexion HTTPS", "fail",
            "Le site refuse les connexions HTTPS (port 443 fermé).",
            "Activer HTTPS sur le serveur.",
        )]
    except OSError:
        # Réseau coupé, serveur injoignable... : on ne peut rien conclure sur le site.
        return [Finding(
            "Connexion HTTPS", "warning",
            "Connexion HTTPS impossible (réseau ou serveur injoignable).",
            "Vérifier la connexion Internet et réessayer.",
            inconclusive=True,
        )]

    findings = analyze_certificate(cert)
    if version in ("TLSv1", "TLSv1.1"):
        findings.append(Finding(
            "Version TLS", "fail", f"Version obsolète : {version}.",
            "Activer TLS 1.2 ou 1.3 et désactiver les anciennes versions.",
        ))
    else:
        findings.append(Finding("Version TLS", "ok", f"Version utilisée : {version}."))
    return findings
