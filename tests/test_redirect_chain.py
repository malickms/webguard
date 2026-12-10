import urllib.error
from unittest.mock import patch

from webguard import redirect_chain
from webguard.netguard import UnknownHost, UnsafeTarget
from webguard.redirect_chain import (
    analyze_redirect_chain,
    check_redirect_chain,
    _strip_credentials,
    follow_redirects,
    same_site,
)


def fake_fetch_factory(routes):
    """routes : {url: (code, adresse_suivante_ou_None)}"""
    def fake_fetch(url, timeout):
        code, location = routes[url]
        return code, ({"Location": location} if location else {})
    return fake_fetch


# --- same_site ---------------------------------------------------------------

def test_www_is_same_site():
    assert same_site("example.com", "www.example.com")


def test_subdomain_is_same_site():
    assert same_site("login.example.com", "example.com")


def test_different_domain_is_other_site():
    assert not same_site("example.com", "example.com.faux-site.net")


# --- follow_redirects --------------------------------------------------------

def test_follow_simple_redirect():
    routes = {
        "https://a.com/": (301, "https://www.a.com/"),
        "https://www.a.com/": (200, None),
    }
    with patch.object(redirect_chain, "_fetch", fake_fetch_factory(routes)):
        chain, problem = follow_redirects("https://a.com/")
    assert [url for url, _ in chain] == ["https://a.com/", "https://www.a.com/"]
    assert problem is None


def test_follow_relative_location():
    routes = {
        "https://a.com/": (302, "/accueil"),
        "https://a.com/accueil": (200, None),
    }
    with patch.object(redirect_chain, "_fetch", fake_fetch_factory(routes)):
        chain, _ = follow_redirects("https://a.com/")
    assert chain[-1][0] == "https://a.com/accueil"


def test_follow_detects_loop():
    routes = {
        "https://a.com/": (302, "https://b.com/"),
        "https://b.com/": (302, "https://a.com/"),
    }
    with patch.object(redirect_chain, "_fetch", fake_fetch_factory(routes)):
        _, problem = follow_redirects("https://a.com/")
    assert problem == "loop"


def test_follow_stops_after_too_many_redirects():
    def endless(url, timeout):
        number = int(url.split("//s")[1].split(".")[0])
        return 302, {"Location": f"https://s{number + 1}.com/"}

    with patch.object(redirect_chain, "_fetch", endless):
        chain, problem = follow_redirects("https://s0.com/")
    assert problem == "too_many"
    assert len(chain) <= redirect_chain.MAX_HOPS + 1


# --- analyze_redirect_chain --------------------------------------------------

def test_no_redirect_is_ok():
    finding = analyze_redirect_chain([("https://a.com/", 200)])
    assert finding.status == "ok"


def test_redirect_to_www_is_ok():
    chain = [("https://a.com/", 301), ("https://www.a.com/", 200)]
    assert analyze_redirect_chain(chain).status == "ok"


def test_redirect_to_other_site_warns():
    chain = [("https://lien-court.com/x", 302), ("https://autre-site.net/offre", 200)]
    finding = analyze_redirect_chain(chain)
    assert finding.status == "warning"
    assert "autre-site.net" in finding.message


def test_downgrade_to_http_warns():
    chain = [("https://a.com/", 302), ("http://a.com/page", 200)]
    finding = analyze_redirect_chain(chain)
    assert finding.status == "warning"
    assert "HTTP non chiffré" in finding.message


def test_many_redirects_warn():
    chain = [(f"https://a.com/{n}", 302) for n in range(5)] + [("https://a.com/fin", 200)]
    assert analyze_redirect_chain(chain).status == "warning"


def test_loop_fails():
    chain = [("https://a.com/", 302), ("https://b.com/", 302)]
    assert analyze_redirect_chain(chain, problem="loop").status == "fail"


def test_route_is_shown_in_message():
    chain = [("https://a.com/", 301), ("https://www.a.com/", 200)]
    assert "a.com -> www.a.com" in analyze_redirect_chain(chain).message


# --- check_redirect_chain ----------------------------------------------------

def test_network_error_is_only_a_warning():
    with patch.object(redirect_chain, "follow_redirects", side_effect=urllib.error.URLError("hors ligne")):
        finding = check_redirect_chain("a.com")[0]
    assert finding.status == "warning"
    assert finding.inconclusive


def test_check_adds_https_when_missing():
    seen = {}

    def spy(start, timeout):
        seen["start"] = start
        return [(start, 200)], None

    with patch.object(redirect_chain, "follow_redirects", spy):
        check_redirect_chain("a.com")
    assert seen["start"] == "https://a.com"


# --- adresses refusées par le garde-fou, identifiants dans l'adresse -----------

def test_redirect_to_internal_address_is_a_real_warning():
    error = urllib.error.URLError(UnsafeTarget("adresse non publique refusée"))
    with patch.object(redirect_chain, "follow_redirects", side_effect=error):
        finding = check_redirect_chain("a.com")[0]
    assert finding.status == "warning"
    assert not finding.inconclusive          # c'est un indice sur le site, pas une panne
    assert "refuse de visiter" in finding.message


def test_redirect_to_unknown_name_is_only_inconclusive():
    error = urllib.error.URLError(UnknownHost("nom introuvable"))
    with patch.object(redirect_chain, "follow_redirects", side_effect=error):
        finding = check_redirect_chain("a.com")[0]
    assert finding.inconclusive


def test_credentials_are_removed_before_visiting():
    assert _strip_credentials("https://paypal.com@evil.com/login") == "https://evil.com/login"
    assert _strip_credentials("https://u:p@a.com:443/x?y=1") == "https://a.com:443/x?y=1"
    assert _strip_credentials("https://a.com/x") == "https://a.com/x"


def test_check_visits_the_real_destination_not_the_decoy():
    seen = {}

    def spy(start, timeout):
        seen["start"] = start
        return [(start, 200)], None

    with patch.object(redirect_chain, "follow_redirects", spy):
        check_redirect_chain("https://paypal.com@evil.com/login")
    assert seen["start"] == "https://evil.com/login"
