import urllib.error
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from webguard import domain_check
from webguard.domain_check import (
    analyze_domain_age,
    candidate_domains,
    check_domain_age,
    find_rdap_server,
    parse_registration_date,
)

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)

BOOTSTRAP = {
    "services": [
        [["com", "net"], ["https://rdap.registry.test/com/v1/"]],
        [["fr"], ["http://rdap.nic.test/fr/", "https://rdap.nic.test/fr/"]],
    ]
}


def days_ago(n):
    return NOW - timedelta(days=n)


# --- candidate_domains -------------------------------------------------------

def test_candidates_remove_subdomains_one_by_one():
    assert candidate_domains("www.example.com") == ["www.example.com", "example.com"]


def test_candidates_simple_domain():
    assert candidate_domains("example.com") == ["example.com"]


def test_candidates_handle_two_part_extensions():
    assert "example.co.uk" in candidate_domains("shop.example.co.uk")


def test_candidates_keep_registrable_name_for_deep_subdomains():
    assert "e.com" in candidate_domains("a.b.c.d.e.com")


# --- find_rdap_server --------------------------------------------------------

def test_find_server_for_extension():
    assert find_rdap_server(BOOTSTRAP, "example.com") == "https://rdap.registry.test/com/v1/"


def test_find_server_prefers_https():
    assert find_rdap_server(BOOTSTRAP, "exemple.fr") == "https://rdap.nic.test/fr/"


def test_find_server_unknown_extension():
    assert find_rdap_server(BOOTSTRAP, "example.zz") is None


# --- parse_registration_date -------------------------------------------------

def test_parse_registration_date():
    data = {"events": [
        {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
        {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
    ]}
    assert parse_registration_date(data).year == 1995


def test_parse_without_registration_event():
    assert parse_registration_date({"events": []}) is None
    assert parse_registration_date({}) is None


def test_parse_invalid_date():
    data = {"events": [{"eventAction": "registration", "eventDate": "pas une date"}]}
    assert parse_registration_date(data) is None


# --- analyze_domain_age ------------------------------------------------------

def test_very_recent_domain_fails():
    assert analyze_domain_age(days_ago(5), now=NOW).status == "fail"


def test_recent_domain_warns():
    assert analyze_domain_age(days_ago(100), now=NOW).status == "warning"


def test_old_domain_is_ok():
    assert analyze_domain_age(days_ago(3000), now=NOW).status == "ok"


def test_unknown_date_warns():
    assert analyze_domain_age(None, now=NOW).status == "warning"


# --- check_domain_age (réseau simulé) ----------------------------------------

def fake_get_json(url, timeout=8.0):
    if url == domain_check.BOOTSTRAP_URL:
        return BOOTSTRAP
    if url.endswith("domain/www.example.com"):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
    if url.endswith("domain/example.com"):
        return {"events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"}]}
    raise AssertionError(f"URL inattendue : {url}")


def test_check_falls_back_to_parent_domain():
    with patch.object(domain_check, "_get_json", side_effect=fake_get_json):
        result = check_domain_age("www.example.com")
    assert result[0].status == "ok"
    assert "1995" in result[0].message


def test_check_network_error_is_warning_not_failure():
    with patch.object(domain_check, "_get_json", side_effect=urllib.error.URLError("hors ligne")):
        result = check_domain_age("example.com")
    assert result[0].status == "warning"
    assert result[0].inconclusive


def test_unknown_creation_date_is_inconclusive():
    assert analyze_domain_age(None, now=NOW).inconclusive


def test_known_creation_date_is_conclusive():
    assert not analyze_domain_age(days_ago(5), now=NOW).inconclusive


def test_check_extension_without_rdap():
    with patch.object(domain_check, "_get_json", return_value=BOOTSTRAP):
        result = check_domain_age("example.zz")
    assert result[0].status == "warning"


def test_check_ip_address_needs_no_network():
    with patch.object(domain_check, "_get_json", side_effect=AssertionError("pas de réseau")):
        result = check_domain_age("http://192.0.2.10/")
    assert result[0].status == "warning"
