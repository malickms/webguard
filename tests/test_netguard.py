import http.server
import socket
import threading
import urllib.error
from unittest.mock import patch

import pytest

from webguard import headers_check, netguard, ssl_check


@pytest.fixture(autouse=True)
def guard_off_around_each_test():
    """Le garde-fou est global : on le remet à zéro pour ne pas contaminer les autres tests."""
    netguard.disable()
    yield
    netguard.disable()


def infos(*addresses):
    """Réponse factice de socket.getaddrinfo."""
    result = []
    for address in addresses:
        if ":" in address:
            result.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, 0, 0, 0)))
        else:
            result.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0)))
    return result


# --- is_public_ip ------------------------------------------------------------

@pytest.mark.parametrize("address", [
    "93.184.216.34", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946", "::ffff:93.184.216.34",
])
def test_public_addresses_are_accepted(address):
    assert netguard.is_public_ip(address)


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1",   # local et réseaux privés
    "169.254.169.254",                                       # secrets des hébergeurs cloud
    "100.64.0.1",                                            # réseau partagé des opérateurs
    "0.0.0.0", "224.0.0.1", "255.255.255.255",
    "::1", "fe80::1", "fc00::1", "::ffff:10.0.0.1",         # dont IPv4 déguisée en IPv6
    "pas une adresse", "",
])
def test_non_public_addresses_are_refused(address):
    assert not netguard.is_public_ip(address)


# --- resolve_public ----------------------------------------------------------

def test_resolve_public_returns_addresses():
    with patch.object(netguard.socket, "getaddrinfo", return_value=infos("93.184.216.34")):
        assert netguard.resolve_public("example.com", 443) == ["93.184.216.34"]


def test_resolve_refuses_private_address():
    with patch.object(netguard.socket, "getaddrinfo", return_value=infos("10.0.0.5")):
        with pytest.raises(netguard.UnsafeTarget):
            netguard.resolve_public("interne.example.com", 443)


def test_resolve_refuses_mixed_answers():
    """Une seule adresse privée parmi des publiques suffit à refuser."""
    with patch.object(netguard.socket, "getaddrinfo", return_value=infos("93.184.216.34", "127.0.0.1")):
        with pytest.raises(netguard.UnsafeTarget):
            netguard.resolve_public("piege.example.com", 443)


@pytest.mark.parametrize("port", [22, 25, 3306, 6379, 8080, 8443])
def test_resolve_refuses_unusual_ports_before_any_dns(port):
    with patch.object(netguard.socket, "getaddrinfo", side_effect=AssertionError("pas de DNS")):
        with pytest.raises(netguard.UnsafeTarget):
            netguard.resolve_public("example.com", port)


def test_unknown_name_is_distinguished_from_private_address():
    error = socket.gaierror(socket.EAI_NONAME, "inconnu")
    with patch.object(netguard.socket, "getaddrinfo", side_effect=error):
        with pytest.raises(netguard.UnknownHost):
            netguard.resolve_public("nexiste-pas.example", 443)
    assert issubclass(netguard.UnknownHost, netguard.UnsafeTarget)


# --- connect_public ----------------------------------------------------------

def test_connection_goes_to_the_verified_ip_not_to_the_name():
    seen = {}

    def fake_connection(address, timeout=None):
        seen["address"] = address
        return "SOCKET"

    with patch.object(netguard.socket, "getaddrinfo", return_value=infos("93.184.216.34")), \
         patch.object(netguard.socket, "create_connection", fake_connection):
        assert netguard.connect_public("example.com", 443) == "SOCKET"
    assert seen["address"] == ("93.184.216.34", 443)


def test_dns_rebinding_is_defeated_by_resolving_only_once():
    """Un attaquant répond « publique » au contrôle puis « privée » à la connexion :
    ici on ne résout qu'une fois, donc la seconde réponse n'est jamais utilisée."""
    answers = [infos("93.184.216.34"), infos("127.0.0.1")]
    calls = []

    def rebinding_dns(*args, **kwargs):
        calls.append(args)
        return answers[len(calls) - 1]

    connected = []
    with patch.object(netguard.socket, "getaddrinfo", rebinding_dns), \
         patch.object(netguard.socket, "create_connection",
                      lambda address, timeout=None: connected.append(address) or "SOCKET"):
        netguard.connect_public("rebinding.example.com", 443)
    assert len(calls) == 1
    assert connected == [("93.184.216.34", 443)]


def test_connection_tries_next_address_when_first_fails():
    attempts = []

    def flaky(address, timeout=None):
        attempts.append(address[0])
        if len(attempts) == 1:
            raise OSError("injoignable")
        return "SOCKET"

    with patch.object(netguard.socket, "getaddrinfo",
                      return_value=infos("93.184.216.34", "93.184.216.35")), \
         patch.object(netguard.socket, "create_connection", flaky):
        assert netguard.connect_public("example.com", 443) == "SOCKET"
    assert attempts == ["93.184.216.34", "93.184.216.35"]


def test_connection_raises_last_error_when_all_fail():
    with patch.object(netguard.socket, "getaddrinfo", return_value=infos("93.184.216.34")), \
         patch.object(netguard.socket, "create_connection", side_effect=ConnectionRefusedError()):
        with pytest.raises(ConnectionRefusedError):
            netguard.connect_public("example.com", 443)


# --- activation --------------------------------------------------------------

def test_guard_is_off_by_default_and_can_be_toggled():
    assert not netguard.is_enabled()
    netguard.enable()
    assert netguard.is_enabled()
    netguard.disable()
    assert not netguard.is_enabled()


# --- branchement réel sur les requêtes HTTP (sans réseau externe) -------------

@pytest.mark.parametrize("url", [
    "http://10.0.0.5/",
    "http://192.168.1.1/",
    "http://169.254.169.254/latest/meta-data/",
    "https://127.0.0.1/",
    "http://[::1]/",
    "http://example.com:8080/",      # port exotique : refusé avant même de chercher l'adresse
])
def test_guarded_fetch_refuses_internal_destinations(url):
    netguard.enable()
    with pytest.raises(urllib.error.URLError) as excinfo:
        headers_check._fetch(url, 2)
    assert isinstance(excinfo.value.reason, netguard.UnsafeTarget)


@pytest.fixture
def local_server(monkeypatch):
    """Vrai petit serveur HTTP sur cette machine (127.0.0.1, port libre)."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    yield f"http://127.0.0.1:{server.server_address[1]}/"
    server.shutdown()
    server.server_close()


def test_without_guard_the_local_server_is_reachable(local_server):
    status, _ = headers_check._fetch(local_server, 3)
    assert status == 200


def test_with_guard_the_same_local_server_is_refused(local_server):
    netguard.enable()
    with pytest.raises(urllib.error.URLError) as excinfo:
        headers_check._fetch(local_server, 3)
    assert isinstance(excinfo.value.reason, netguard.UnsafeTarget)


def test_check_ssl_uses_the_guarded_connection_when_enabled():
    netguard.enable()
    with patch.object(netguard, "connect_public", side_effect=netguard.UnsafeTarget("refusé")) as guarded, \
         patch.object(ssl_check.socket, "create_connection", side_effect=AssertionError("connexion directe")):
        finding = ssl_check.check_ssl("example.com")[0]
    assert guarded.called
    assert finding.inconclusive


def test_check_ssl_is_unchanged_when_guard_is_off():
    with patch.object(ssl_check.socket, "create_connection", side_effect=ConnectionRefusedError()) as direct:
        finding = ssl_check.check_ssl("example.com")[0]
    assert direct.called
    assert finding.status == "fail" and not finding.inconclusive
