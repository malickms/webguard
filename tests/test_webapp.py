import html
import threading
from unittest.mock import patch

import pytest

from webguard import netguard, webapp
from webguard.models import Finding
from webguard.webapp import (
    PRIVATE_MESSAGE,
    SECURITY_HEADERS,
    InvalidTarget,
    RateLimiter,
    create_app,
    ensure_public,
    parse_target,
    render_index,
    run_checks_parallel,
)


@pytest.fixture(autouse=True)
def guard_off_around_each_test():
    netguard.disable()
    yield
    netguard.disable()


def sample_findings():
    return [
        Finding("Certificat SSL", "ok", "Valide."),
        Finding("Imitation de marque", "fail", "Imitation détectée"),
    ]


class Runner:
    """Remplace les vraies vérifications (pas de réseau) et note ce qu'on lui demande."""

    def __init__(self):
        self.calls = []

    def __call__(self, url, mode):
        self.calls.append((url, mode))
        return sample_findings()


def make_app(**kwargs):
    options = dict(enforce_guard=False, check_runner=Runner(),
                   resolver=lambda host, port: ["93.184.216.34"])
    options.update(kwargs)
    return create_app(**options)


def post(client, url="example.com", mode="arnaque", **extra):
    data = {"url": url, "mode": mode}
    data.update(extra)
    return client.post("/analyse", data=data)


# --- pages et en-têtes -------------------------------------------------------

def test_index_shows_the_form():
    response = make_app().test_client().get("/")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'action="/analyse"' in body and 'name="url"' in body
    assert 'value="arnaque" checked' in body
    assert 'lang="fr"' in body


def test_health_endpoint():
    response = make_app().test_client().get("/health")
    assert response.status_code == 200 and response.get_data(as_text=True) == "ok"


@pytest.mark.parametrize("method,path,kwargs", [
    ("get", "/", {}),
    ("get", "/health", {}),
    ("get", "/inexistant", {}),
    ("post", "/analyse", {"data": {"url": "example.com"}}),
    ("post", "/analyse", {"data": {"url": ""}}),
])
def test_every_response_carries_security_headers(method, path, kwargs):
    response = getattr(make_app().test_client(), method)(path, **kwargs)
    for name, value in SECURITY_HEADERS.items():
        assert response.headers.get(name) == value, name


def test_csp_forbids_scripts_and_framing():
    csp = SECURITY_HEADERS["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "script-src" not in csp


def test_pages_contain_no_script_tag():
    client = make_app().test_client()
    assert "<script" not in client.get("/").get_data(as_text=True)
    assert "<script" not in post(client).get_data(as_text=True)


# --- analyse -----------------------------------------------------------------

def test_valid_request_returns_the_report():
    runner = Runner()
    response = post(make_app(check_runner=runner).test_client(), "https://www.example.com/page")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert runner.calls == [("https://www.example.com/page", "arnaque")]
    assert "En clair" in body and "www.example.com" in body
    assert "Indice de risque de fraude" in body
    assert 'href="/"' in body


def test_audit_requires_confirmation():
    runner = Runner()
    client = make_app(check_runner=runner).test_client()
    response = post(client, mode="audit")
    assert response.status_code == 400
    assert "propriétaire" in response.get_data(as_text=True)
    assert runner.calls == []


def test_audit_with_confirmation_has_no_fraud_score():
    runner = Runner()
    response = post(make_app(check_runner=runner).test_client(), mode="audit", confirm="1")
    assert response.status_code == 200
    assert runner.calls == [("https://example.com", "audit")]
    assert "Indice de risque de fraude" not in response.get_data(as_text=True)


def test_unknown_mode_is_refused():
    runner = Runner()
    response = post(make_app(check_runner=runner).test_client(), mode="nimporte")
    assert response.status_code == 400 and runner.calls == []


@pytest.mark.parametrize("target", [
    "localhost", "http://127.0.0.1/", "10.0.0.5", "http://[::1]/", "169.254.169.254",
    "http://example.com:8080/", "ftp://example.com", "",
])
def test_unsafe_or_invalid_targets_are_refused_without_analysis(target):
    runner = Runner()
    response = post(make_app(check_runner=runner).test_client(), target)
    assert response.status_code == 400
    assert runner.calls == []


def test_name_pointing_to_private_address_is_refused():
    def private_resolver(host, port):
        raise netguard.UnsafeTarget("privée")

    runner = Runner()
    response = post(make_app(check_runner=runner, resolver=private_resolver).test_client(), "interne.example.com")
    assert response.status_code == 400
    assert PRIVATE_MESSAGE in html.unescape(response.get_data(as_text=True))
    assert runner.calls == []


def test_nonexistent_name_is_analysed_not_refused():
    def unknown(host, port):
        raise netguard.UnknownHost("nom introuvable")

    runner = Runner()
    response = post(make_app(check_runner=runner, resolver=unknown).test_client(), "nexiste-pas.example.com")
    assert response.status_code == 200 and len(runner.calls) == 1


def test_error_page_escapes_what_the_visitor_typed():
    payload = '"><script>alert(1)</script>'
    body = post(make_app().test_client(), payload).get_data(as_text=True)
    assert "<script>alert(1)" not in body
    assert "&lt;script&gt;" in body


def test_oversized_request_is_rejected():
    response = post(make_app().test_client(), "a" * 10000)
    assert response.status_code == 413


# --- limitation de débit -----------------------------------------------------

def test_rate_limit_returns_429_with_retry_after():
    client = make_app(limiter=RateLimiter(2, 60)).test_client()
    assert post(client).status_code == 200
    assert post(client).status_code == 200
    blocked = post(client)
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1


def test_rate_limit_is_per_visitor():
    client = make_app(limiter=RateLimiter(1, 60)).test_client()
    first = client.post("/analyse", data={"url": "example.com"}, environ_overrides={"REMOTE_ADDR": "1.1.1.1"})
    other = client.post("/analyse", data={"url": "example.com"}, environ_overrides={"REMOTE_ADDR": "2.2.2.2"})
    again = client.post("/analyse", data={"url": "example.com"}, environ_overrides={"REMOTE_ADDR": "1.1.1.1"})
    assert (first.status_code, other.status_code, again.status_code) == (200, 200, 429)


def test_forwarded_header_cannot_be_used_to_dodge_the_limit_by_default():
    client = make_app(limiter=RateLimiter(1, 60)).test_client()
    first = post_with_forwarded(client, "1.1.1.1")
    second = post_with_forwarded(client, "2.2.2.2")
    assert (first.status_code, second.status_code) == (200, 429)


def test_forwarded_header_is_used_behind_a_trusted_proxy():
    client = make_app(limiter=RateLimiter(1, 60), trust_proxy=True).test_client()
    statuses = [post_with_forwarded(client, ip).status_code for ip in ("1.1.1.1", "2.2.2.2", "1.1.1.1")]
    assert statuses == [200, 200, 429]


def post_with_forwarded(client, ip):
    return client.post("/analyse", data={"url": "example.com"}, headers={"X-Forwarded-For": ip})


def test_busy_service_answers_503():
    inner = []
    holder = {}

    def runner(url, mode):
        inner.append(post(holder["app"].test_client()))   # 2e analyse pendant que la 1re occupe la place
        return sample_findings()

    holder["app"] = make_app(check_runner=runner, max_concurrent=1)
    outer = post(holder["app"].test_client())
    assert outer.status_code == 200
    assert inner[0].status_code == 503


# --- RateLimiter -------------------------------------------------------------

def test_limiter_window_expires():
    limiter = RateLimiter(2, 10)
    assert limiter.allow("a", now=0) and limiter.allow("a", now=1)
    assert not limiter.allow("a", now=5)
    assert limiter.allow("a", now=10.5)


def test_limiter_retry_after():
    limiter = RateLimiter(1, 60)
    limiter.allow("a", now=0)
    assert limiter.retry_after("a", now=20) == 41
    assert limiter.retry_after("inconnu", now=20) == 1


def test_limiter_fails_closed_when_flooded_with_new_keys():
    limiter = RateLimiter(5, 60, max_keys=3)
    assert all(limiter.allow(f"ip{i}", now=0) for i in range(3))
    assert not limiter.allow("ip-nouvelle", now=1)        # saturé : on refuse
    assert limiter.allow("ip-nouvelle", now=100)          # les anciennes ont expiré : place libérée


# --- parse_target / ensure_public --------------------------------------------

@pytest.mark.parametrize("raw,url,host", [
    ("example.com", "https://example.com", "example.com"),
    ("  Example.com  ", "https://Example.com", "example.com"),
    ("https://www.example.com/page?x=1", "https://www.example.com/page?x=1", "www.example.com"),
    ("http://example.com:80/", "http://example.com:80/", "example.com"),
    ("https://example.com:443", "https://example.com:443", "example.com"),
    ("example.com.", "https://example.com.", "example.com"),
    ("93.184.216.34", "https://93.184.216.34", "93.184.216.34"),
    ("https://paypal.com@evil.com/login", "https://paypal.com@evil.com/login", "evil.com"),
])
def test_parse_target_accepts(raw, url, host):
    assert parse_target(raw) == (url, host)


def test_parse_target_converts_international_names():
    url, host = parse_target("bücher.de")
    assert host == "xn--bcher-kva.de"
    assert "xn--bcher-kva.de" in url


@pytest.mark.parametrize("raw", [
    "", "   ", "a" * 301, "exa mple.com", "exa\nmple.com",
    "localhost", "intranet", "http://", "ftp://example.com",
    "http://127.0.0.1/", "http://[::1]/", "10.0.0.5", "192.168.1.1", "169.254.169.254", "0.0.0.0",
    "http://example.com:8080", "http://example.com:22", "http://example.com:99999",
    "-bad-.com", "a..b.com", "exa$mple.com",
])
def test_parse_target_refuses(raw):
    with pytest.raises(InvalidTarget):
        parse_target(raw)


def test_private_ip_message_is_generic():
    with pytest.raises(InvalidTarget) as excinfo:
        parse_target("10.0.0.5")
    assert str(excinfo.value) == PRIVATE_MESSAGE


def test_ensure_public_skips_ip_literals():
    ensure_public("93.184.216.34", resolver=lambda *a: (_ for _ in ()).throw(AssertionError("pas de DNS")))


def test_ensure_public_refuses_private_resolution():
    def resolver(host, port):
        raise netguard.UnsafeTarget("privée")

    with pytest.raises(InvalidTarget):
        ensure_public("interne.example.com", resolver)


def test_ensure_public_lets_unknown_names_through():
    def resolver(host, port):
        raise netguard.UnknownHost("introuvable")

    ensure_public("nexiste-pas.example.com", resolver)


# --- page d'accueil ----------------------------------------------------------

def test_index_escapes_value_and_error():
    body = render_index(error="<b>x</b>", value='"><i>')
    assert "<b>x</b>" not in body and "<i>" not in body


def test_index_selects_audit_mode_when_asked():
    assert 'value="audit" checked' in render_index(mode="audit")


def test_source_link_only_accepts_https():
    assert "Code source" in make_app(source_url="https://github.com/x/y").test_client().get("/").get_data(as_text=True)
    assert "Code source" not in make_app(source_url="javascript:alert(1)").test_client().get("/").get_data(as_text=True)


# --- exécution parallèle -----------------------------------------------------

def test_parallel_run_keeps_order_and_survives_errors_and_timeouts():
    release = threading.Event()

    def ok():
        return [Finding("A", "ok", "a")]

    def boom():
        raise RuntimeError("bug interne")

    def hang():
        release.wait(2)
        return [Finding("C", "ok", "c")]

    def ok_too():
        return [Finding("D", "ok", "d")]

    with patch.object(webapp, "build_checks", return_value=[ok, boom, hang, ok_too]):
        findings = run_checks_parallel("https://example.com", "arnaque", deadline=0.3)
    release.set()
    assert [f.check for f in findings] == ["A", "Analyse partielle", "Analyse partielle", "D"]
    assert all(f.inconclusive for f in findings[1:3])
    assert "bug interne" not in " ".join(f.message for f in findings)   # pas de fuite de détails


def test_parallel_run_really_runs_checks_at_the_same_time():
    both_started = threading.Barrier(2, timeout=2)

    def first():
        both_started.wait()
        return [Finding("A", "ok", "a")]

    def second():
        both_started.wait()
        return [Finding("B", "ok", "b")]

    with patch.object(webapp, "build_checks", return_value=[first, second]):
        findings = run_checks_parallel("https://example.com", "arnaque", deadline=3)
    assert [f.check for f in findings] == ["A", "B"]   # si c'était séquentiel, la barrière bloquerait


# --- activation du garde-fou -------------------------------------------------

def test_create_app_enables_the_guard_by_default():
    create_app(check_runner=Runner(), resolver=lambda *a: [])
    assert netguard.is_enabled()


def test_enforce_guard_false_leaves_it_off():
    make_app()
    assert not netguard.is_enabled()
