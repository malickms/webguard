import socket
from unittest.mock import patch

from webguard import dns_check
from webguard.dns_check import analyze_addresses, check_dns


def test_public_addresses_are_ok():
    finding = analyze_addresses(["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"])
    assert finding.status == "ok"
    assert "2 adresse(s)" in finding.message


def test_private_address_is_warning():
    assert analyze_addresses(["192.168.1.10"]).status == "warning"


def test_loopback_address_is_warning():
    assert analyze_addresses(["127.0.0.1"]).status == "warning"


def test_mixed_public_and_private_is_warning():
    assert analyze_addresses(["93.184.216.34", "10.0.0.5"]).status == "warning"


def test_many_addresses_are_summarised():
    finding = analyze_addresses([f"93.184.216.{n}" for n in range(1, 8)])
    assert "autre(s)" in finding.message


def fake_infos(*addresses):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addresses]


def test_check_dns_success():
    with patch.object(dns_check.socket, "getaddrinfo", return_value=fake_infos("93.184.216.34")):
        assert check_dns("example.com")[0].status == "ok"


def test_check_dns_unknown_domain_fails():
    error = socket.gaierror(socket.EAI_NONAME, "inconnu")
    with patch.object(dns_check.socket, "getaddrinfo", side_effect=error):
        assert check_dns("domaine-inexistant.test")[0].status == "fail"


def test_check_dns_temporary_error_is_only_a_warning():
    error = socket.gaierror(socket.EAI_AGAIN, "erreur temporaire")
    with patch.object(dns_check.socket, "getaddrinfo", side_effect=error):
        assert check_dns("example.com")[0].status == "warning"


def test_check_dns_ip_address_has_nothing_to_resolve():
    with patch.object(dns_check.socket, "getaddrinfo", side_effect=AssertionError("pas de DNS")):
        assert check_dns("http://93.184.216.34/") == []
