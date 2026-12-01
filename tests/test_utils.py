import pytest

from webguard.utils import get_hostname, normalize_url


def test_normalize_adds_https():
    assert normalize_url("example.com") == "https://example.com"


def test_normalize_keeps_scheme():
    assert normalize_url("http://example.com/a") == "http://example.com/a"


@pytest.mark.parametrize("bad", ["", "   ", "ftp://example.com"])
def test_normalize_rejects_invalid(bad):
    with pytest.raises(ValueError):
        normalize_url(bad)


def test_get_hostname():
    assert get_hostname("https://www.example.com/page?x=1") == "www.example.com"
