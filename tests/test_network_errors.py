"""Quand le site ne répond pas, le rapport ne doit pas le traiter comme coupable."""
import socket
import urllib.error
from unittest.mock import patch

from webguard import headers_check, ssl_check


# --- en-têtes HTTP -----------------------------------------------------------

def test_headers_timeout_is_inconclusive_warning():
    with patch.object(headers_check, "_fetch", side_effect=urllib.error.URLError("timed out")):
        finding = headers_check.check_headers("example.com")[0]
    assert finding.status == "warning"
    assert finding.inconclusive


def test_headers_os_error_is_inconclusive_warning():
    with patch.object(headers_check, "_fetch", side_effect=TimeoutError("timed out")):
        finding = headers_check.check_headers("example.com")[0]
    assert finding.status == "warning"
    assert finding.inconclusive


# --- connexion HTTPS ---------------------------------------------------------

def test_https_timeout_is_inconclusive():
    with patch.object(ssl_check.socket, "create_connection", side_effect=socket.timeout()):
        finding = ssl_check.check_ssl("example.com")[0]
    assert finding.status == "warning"
    assert finding.inconclusive


def test_https_network_unreachable_is_inconclusive():
    with patch.object(ssl_check.socket, "create_connection", side_effect=OSError("réseau inaccessible")):
        finding = ssl_check.check_ssl("example.com")[0]
    assert finding.status == "warning"
    assert finding.inconclusive


def test_https_port_closed_is_a_real_failure():
    with patch.object(ssl_check.socket, "create_connection", side_effect=ConnectionRefusedError()):
        finding = ssl_check.check_ssl("example.com")[0]
    assert finding.status == "fail"
    assert not finding.inconclusive
