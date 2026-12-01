from unittest.mock import patch

from webguard import headers_check


def test_unreachable_http_is_not_reported_ok():
    with patch.object(headers_check, "_fetch", side_effect=OSError("network down")):
        result = headers_check.check_https_redirect("example.com")
    assert result[0].status == "warning"


def test_refused_http_port_is_ok():
    import urllib.error

    err = urllib.error.URLError(ConnectionRefusedError())
    with patch.object(headers_check, "_fetch", side_effect=err):
        result = headers_check.check_https_redirect("example.com")
    assert result[0].status == "ok"


def test_redirect_to_https_is_ok():
    class H(dict):
        def get(self, k, d=None):
            return super().get(k, d)

    with patch.object(headers_check, "_fetch", return_value=(301, H(Location="https://example.com/"))):
        result = headers_check.check_https_redirect("example.com")
    assert result[0].status == "ok"


def test_plain_http_page_fails():
    with patch.object(headers_check, "_fetch", return_value=(200, {})):
        result = headers_check.check_https_redirect("example.com")
    assert result[0].status == "fail"
