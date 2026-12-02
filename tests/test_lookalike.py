import pytest

from webguard.lookalike import (
    analyze_brand,
    analyze_url_shape,
    check_lookalike,
    edit_distance,
    official_domain,
    split_domain,
)


# --- outils ------------------------------------------------------------------

@pytest.mark.parametrize("a,b,expected", [
    ("abc", "abc", 0),
    ("paypal", "paypla", 1),     # lettres inversées
    ("google", "gogle", 1),      # lettre manquante
    ("amazon", "amazen", 1),     # lettre remplacée
    ("kitten", "sitting", 3),
])
def test_edit_distance(a, b, expected):
    assert edit_distance(a, b) == expected


def test_split_domain_simple():
    assert split_domain("www.paypal.com") == (["www"], "paypal", "com")


def test_split_domain_two_part_extension():
    assert split_domain("shop.example.co.uk") == (["shop"], "example", "co.uk")
    assert split_domain("impots.gouv.fr") == ([], "impots", "gouv.fr")


def test_split_domain_single_label():
    assert split_domain("localhost") == ([], "localhost", "")


def test_official_domain_and_subdomain():
    assert official_domain("paypal.com") == "paypal.com"
    assert official_domain("www.paypal.com") == "paypal.com"
    assert official_domain("impots.gouv.fr") == "impots.gouv.fr"


def test_official_domain_rejects_trick():
    assert official_domain("paypal.com.evil.net") is None


# --- analyze_brand -----------------------------------------------------------

@pytest.mark.parametrize("host", ["paypal.com", "www.paypal.com", "mail.google.com"])
def test_official_domains_are_ok(host):
    assert analyze_brand(host).status == "ok"
    assert "officiel" in analyze_brand(host).message


@pytest.mark.parametrize("host", [
    "paypa1.com",        # chiffre à la place d'une lettre
    "g00gle.com",        # zéros à la place des o
    "paypla.com",        # lettres inversées
    "gogle.com",         # lettre manquante
    "amazn.com",         # lettre manquante
    "pay-pal.com",       # tiret ajouté
    "bookinq.com",       # lettre remplacée
])
def test_lookalikes_fail(host):
    assert analyze_brand(host).status == "fail", host


@pytest.mark.parametrize("host", [
    "paypal-secure-login.com",       # marque dans le nom
    "paypal.com.verification.net",   # marque en sous-domaine
    "paypal.evil-site.com",
    "booking.confirmation-info.com",
])
def test_brand_inside_name_warns(host):
    assert analyze_brand(host).status == "warning", host


def test_same_name_other_extension_warns():
    finding = analyze_brand("paypal.xyz")
    assert finding.status == "warning"
    assert "autre extension" in finding.message


@pytest.mark.parametrize("host", ["monsupersite.fr", "wikipedia.org", "example.com", "notgoogle.com"])
def test_unrelated_names_are_ok(host):
    assert analyze_brand(host).status == "ok", host


def test_short_brands_are_ignored():
    assert analyze_brand("tdx.com").status == "ok"


# --- analyze_url_shape -------------------------------------------------------

def test_normal_url_is_ok():
    assert analyze_url_shape("https://www.example.com/page").status == "ok"


def test_at_sign_trick_warns():
    finding = analyze_url_shape("https://paypal.com@evil.com/login")
    assert finding.status == "warning"
    assert "@" in finding.message


def test_punycode_warns():
    assert analyze_url_shape("xn--pypal-4ve.com").status == "warning"


def test_many_hyphens_warns():
    assert analyze_url_shape("promo-vol-pas-cher-2026.com").status == "warning"


def test_many_subdomains_warns():
    assert analyze_url_shape("a.b.c.d.example.com").status == "warning"


# --- check_lookalike ---------------------------------------------------------

def test_check_returns_two_findings():
    assert len(check_lookalike("paypa1.com")) == 2


def test_check_skips_ip_addresses():
    assert check_lookalike("http://93.184.216.34/") == []
