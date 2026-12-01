from webguard.headers_check import analyze_cookies, analyze_headers


def statuses(findings):
    return {f.check: f.status for f in findings}


def test_missing_headers_are_warnings():
    result = statuses(analyze_headers({}))
    assert result["strict-transport-security"] == "warning"
    assert result["content-security-policy"] == "warning"


def test_present_headers_are_ok():
    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    }
    assert all(f.status == "ok" for f in analyze_headers(headers))


def test_frame_ancestors_replaces_x_frame_options():
    headers = {"Content-Security-Policy": "frame-ancestors 'none'"}
    assert statuses(analyze_headers(headers))["x-frame-options"] == "ok"


def test_server_version_leak_detected():
    result = statuses(analyze_headers({"Server": "Apache/2.4.41"}))
    assert result["server"] == "warning"


def test_server_without_version_not_flagged():
    assert "server" not in statuses(analyze_headers({"Server": "nginx"}))


def test_x_powered_by_flagged():
    assert statuses(analyze_headers({"X-Powered-By": "PHP/8.1"}))["x-powered-by"] == "warning"


def test_insecure_cookie():
    findings = analyze_cookies(["sessionid=abc123; Path=/"])
    assert findings[0].status == "warning"
    assert "secure" in findings[0].message


def test_secure_cookie():
    findings = analyze_cookies(["sessionid=abc; Secure; HttpOnly; SameSite=Lax"])
    assert findings[0].status == "ok"
