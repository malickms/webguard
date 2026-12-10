"""Garde-fou réseau pour la version web : ne se connecter qu'à des sites publics.

Le problème (SSRF) : un site qui visite des adresses à la demande peut être détourné pour
atteindre des machines qui ne sont pas censées être joignables depuis Internet :
`localhost`, le réseau interne de l'hébergeur, ou l'adresse spéciale 169.254.169.254 qui,
chez beaucoup d'hébergeurs, donne accès à des secrets.

Protections ici :
1. On n'accepte que des adresses IP « globales » (publiques).
2. On ne se connecte qu'aux ports 80 et 443.
3. La vérification et la connexion se font sur la MÊME adresse IP : on résout le nom une
   seule fois, on contrôle le résultat, puis on se connecte à cette adresse. Sans cela, un
   attaquant pourrait répondre « adresse publique » au contrôle, puis « adresse privée »
   à la connexion (attaque dite « DNS rebinding »).
4. Cela s'applique aussi à chaque redirection suivie, car chaque saut passe par la même
   fonction de connexion.

Le mode « ligne de commande » reste libre (tu peux analyser un site sur ton propre réseau) :
ces règles ne s'activent que si on appelle `enable()`, ce que fait l'application web.
"""
import http.client
import ipaddress
import socket
import urllib.request

ALLOWED_PORTS = (80, 443)

_enabled = False


class UnsafeTarget(OSError):
    """Destination refusée par le garde-fou (hérite d'OSError : les vérifications
    existantes la traitent comme n'importe quelle erreur de connexion)."""


class UnknownHost(UnsafeTarget):
    """Le nom n'existe pas. Ce n'est pas dangereux (il n'y a rien à visiter), et c'est
    une information utile pour l'analyse : on le distingue d'une adresse privée."""


def enable() -> None:
    global _enabled
    _enabled = True


def disable() -> None:
    global _enabled
    _enabled = False


def is_enabled() -> bool:
    return _enabled


def is_public_ip(address: str) -> bool:
    """Vrai pour une adresse routable sur Internet (ni privée, ni locale, ni réservée).

    >>> is_public_ip("93.184.216.34")
    True
    >>> is_public_ip("127.0.0.1"), is_public_ip("10.0.0.5"), is_public_ip("169.254.169.254")
    (False, False, False)
    """
    try:
        ip = ipaddress.ip_address(address.split("%")[0])
    except ValueError:
        return False
    # Une adresse IPv6 « IPv4 mappée » (::ffff:10.0.0.1) est jugée sur son adresse IPv4.
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    # `is_global` seul ne suffit pas : Python classe par exemple le multicast comme « global ».
    return ip.is_global and not (
        ip.is_multicast or ip.is_reserved or ip.is_loopback
        or ip.is_link_local or ip.is_unspecified or ip.is_private
    )


def resolve_public(host: str, port: int) -> list:
    """Résout `host` et retourne ses adresses, à condition qu'elles soient TOUTES publiques.

    On refuse dès qu'une seule adresse est privée : une réponse mélangée est suspecte.
    """
    if port not in ALLOWED_PORTS:
        raise UnsafeTarget(f"port {port} non autorisé (seuls 80 et 443 le sont)")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnknownHost(f"nom introuvable : {host}") from exc
    addresses = []
    for family, _type, _proto, _canon, sockaddr in infos:
        address = sockaddr[0]
        if not is_public_ip(address):
            raise UnsafeTarget("adresse non publique refusée")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise UnsafeTarget(f"aucune adresse pour {host}")
    return addresses


def connect_public(host: str, port: int, timeout: float = 8.0) -> socket.socket:
    """Ouvre une connexion TCP vers une adresse publique vérifiée (et pas ailleurs)."""
    last_error = None
    for address in resolve_public(host, port):
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            last_error = exc
    raise last_error or UnsafeTarget(f"connexion impossible vers {host}")


# --- branchement sur urllib (pour les requêtes HTTP / HTTPS) --------------------

class _GuardedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = connect_public(self.host, self.port, self.timeout)


class _GuardedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        sock = connect_public(self.host, self.port, self.timeout)
        # server_hostname = le NOM du site (pas l'IP) pour que le certificat soit contrôlé.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class GuardedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_GuardedHTTPConnection, req)


class GuardedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_GuardedHTTPSConnection, req, context=self._context)


def guarded_handlers(ssl_context) -> list:
    """Gestionnaires urllib qui n'utilisent que `connect_public`.

    Le ProxyHandler vide empêche d'être redirigé vers un proxy défini dans l'environnement,
    qui contournerait le contrôle d'adresse.
    """
    return [
        urllib.request.ProxyHandler({}),
        GuardedHTTPHandler(),
        GuardedHTTPSHandler(context=ssl_context),
    ]
