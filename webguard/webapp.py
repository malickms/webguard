"""Interface web de WebGuard (Flask).

Une page où l'on colle une adresse ; le rapport « En clair » s'affiche dans le navigateur.

Un site qui visite des adresses à la demande est une cible d'abus : il faut le protéger.
Protections de cette application :
- netguard : connexions uniquement vers des adresses publiques, ports 80/443 (anti-SSRF) ;
- validation stricte de l'adresse saisie (pas de localhost, de réseau privé, de port exotique) ;
- limitation du nombre d'analyses par visiteur, et du nombre d'analyses simultanées ;
- durée maximale d'une analyse (les vérifications tournent en parallèle) ;
- en-têtes de sécurité sur toutes les pages (le site applique ce qu'il recommande aux autres) ;
- l'audit exige une confirmation d'autorisation.
"""
import ipaddress
import logging
import re
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlparse

from flask import Flask, Response, request

from . import netguard
from .cli import MODES, build_checks
from .models import Finding
from .report import CSS, _e, render_html
from .risk_score import compute_risk
from .utils import normalize_url

log = logging.getLogger("webguard")

MAX_URL_LENGTH = 300
RATE_MAX_REQUESTS = 10          # analyses autorisées...
RATE_WINDOW_SECONDS = 600       # ...par fenêtre de 10 minutes et par visiteur
MAX_CONCURRENT_ANALYSES = 4
ANALYSIS_DEADLINE_SECONDS = 25

PRIVATE_MESSAGE = ("Cette adresse ne correspond pas à un site public : "
                   "l'analyse est refusée par sécurité.")

# Les en-têtes que WebGuard recommande aux autres sites, appliqués à ses propres pages.
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; style-src 'unsafe-inline'; "
                                "form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cache-Control": "no-store",
}

HOST_PATTERN = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$")


# --------------------------------------------------------------------------
# Limitation du nombre d'analyses par visiteur
# --------------------------------------------------------------------------

class RateLimiter:
    """Autorise au plus `max_requests` demandes par `window_seconds` et par clé (adresse IP).

    Garde tout en mémoire. Si trop de clés différentes arrivent (attaque), on refuse les
    nouvelles plutôt que de laisser la mémoire grossir sans limite.

    Attention : l'état n'est pas partagé entre processus. En production, lancer un SEUL
    processus (gunicorn --workers 1, avec des threads), sinon chaque processus compterait
    de son côté et la limite réelle serait multipliée.
    """

    def __init__(self, max_requests: int, window_seconds: float, max_keys: int = 10000):
        self.max_requests = max_requests
        self.window = window_seconds
        self.max_keys = max_keys
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now=None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits.get(key)
            if hits is None:
                if len(self._hits) >= self.max_keys:
                    self._purge(now)
                    if len(self._hits) >= self.max_keys:
                        return False
                hits = self._hits[key] = deque()
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.max_requests:
                return False
            hits.append(now)
            return True

    def retry_after(self, key: str, now=None) -> int:
        """Nombre de secondes à attendre avant que `key` puisse réessayer."""
        now = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits.get(key)
            if not hits or len(hits) < self.max_requests:
                return 1
            return max(1, int(self.window - (now - hits[0])) + 1)

    def _purge(self, now: float) -> None:
        expired = [k for k, hits in self._hits.items() if not hits or now - hits[-1] >= self.window]
        for key in expired:
            del self._hits[key]


# --------------------------------------------------------------------------
# Validation de l'adresse saisie
# --------------------------------------------------------------------------

class InvalidTarget(ValueError):
    """Adresse refusée. Le message est écrit pour être montré tel quel au visiteur."""


def parse_target(raw: str):
    """Vérifie la forme de l'adresse. Retourne (url, nom_d_hôte).

    Syntaxe seulement, sans réseau. Refuse localhost, les noms sans point, les adresses
    IP privées et les ports autres que 80/443. Les adresses avec « identifiant@ » sont
    acceptées : c'est une astuce d'arnaque classique, donc justement à analyser.
    """
    raw = (raw or "").strip()
    if not raw:
        raise InvalidTarget("Saisissez l'adresse d'un site, par exemple : exemple.com")
    if len(raw) > MAX_URL_LENGTH:
        raise InvalidTarget("Cette adresse est trop longue.")
    if any(c.isspace() or ord(c) < 32 for c in raw):
        raise InvalidTarget("Adresse invalide : elle ne doit pas contenir d'espace.")

    try:
        url = normalize_url(raw)
        parsed = urlparse(url)
        port = parsed.port
        host = parsed.hostname
    except ValueError:
        raise InvalidTarget("Adresse invalide. Exemple : exemple.com") from None
    if not host:
        raise InvalidTarget("Adresse invalide. Exemple : exemple.com")
    if port not in (None, 80, 443):
        raise InvalidTarget("Seuls les ports standard (80 et 443) sont acceptés.")

    host = host.rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if not netguard.is_public_ip(str(ip)):
            raise InvalidTarget(PRIVATE_MESSAGE)
        return url, host

    if not host.isascii():
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise InvalidTarget("Adresse invalide : caractères non reconnus.") from None
        userinfo = ""
        if parsed.username is not None or parsed.password is not None:
            userinfo = parsed.netloc.rsplit("@", 1)[0] + "@"
        netloc = userinfo + ascii_host + (f":{port}" if port else "")
        url = parsed._replace(netloc=netloc).geturl()
        host = ascii_host

    if len(host) > 253 or "." not in host or not HOST_PATTERN.match(host):
        raise InvalidTarget("Saisissez un nom de site complet, par exemple : exemple.com")
    return url, host


def ensure_public(host: str, resolver=None) -> None:
    """Refuse un nom qui pointe vers une adresse non publique.

    Un nom qui n'existe pas du tout est accepté : l'analyse le signalera (c'est utile,
    par exemple pour une faute de frappe), et il n'y a rien à visiter.
    """
    try:
        ipaddress.ip_address(host)
        return  # adresse IP : déjà jugée dans parse_target
    except ValueError:
        pass
    resolver = resolver or netguard.resolve_public
    try:
        resolver(host, 443)
    except netguard.UnknownHost:
        return
    except netguard.UnsafeTarget:
        raise InvalidTarget(PRIVATE_MESSAGE) from None


# --------------------------------------------------------------------------
# Exécution des vérifications, en parallèle et avec une durée maximale
# --------------------------------------------------------------------------

def _timeout_finding() -> Finding:
    return Finding(
        "Analyse partielle", "warning",
        "Une vérification a pris trop de temps et a été abandonnée.",
        "Réessayez plus tard.", inconclusive=True,
    )


def _error_finding() -> Finding:
    return Finding(
        "Analyse partielle", "warning",
        "Une vérification a rencontré une erreur interne.",
        "Réessayez plus tard.", inconclusive=True,
    )


def run_checks_parallel(url: str, mode: str, deadline: float = ANALYSIS_DEADLINE_SECONDS) -> list:
    """Lance toutes les vérifications en même temps et attend au plus `deadline` secondes.

    L'ordre des résultats est celui du rapport. Une vérification trop lente ou en erreur
    devient un résultat « non vérifié » : le rapport reste complet et lisible.
    """
    checks = build_checks(url, mode)
    executor = ThreadPoolExecutor(max_workers=len(checks), thread_name_prefix="webguard")
    futures = [executor.submit(check) for check in checks]
    done, _ = wait(futures, timeout=deadline)
    executor.shutdown(wait=False, cancel_futures=True)

    findings = []
    for future in futures:
        if future not in done:
            findings.append(_timeout_finding())
            continue
        try:
            findings += future.result()
        except Exception:  # une vérification qui plante ne doit pas faire planter la page
            log.exception("vérification en erreur")
            findings.append(_error_finding())
    return findings


# --------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------

INDEX_CSS = """
.lead{color:var(--muted);margin:.4rem 0 0;font-size:1.05rem}
form label{display:block;font-weight:600;margin-bottom:.35rem}
input[type=text]{width:100%;padding:12px 14px;font:inherit;font-size:1.05rem;border:1px solid var(--line);
border-radius:10px;background:var(--bg);color:var(--text)}
input[type=text]:focus,button:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
fieldset{border:0;padding:0;margin:1rem 0 .4rem}
legend{font-weight:600;margin-bottom:.4rem;padding:0}
.choice{display:flex;gap:10px;align-items:flex-start;font-weight:400;margin:.4rem 0;padding:10px 12px;
border:1px solid var(--line);border-radius:10px;cursor:pointer}
.choice span{display:block}
.check{display:flex;gap:10px;align-items:flex-start;font-weight:400;color:var(--muted);font-size:.93rem;
margin:.2rem 0 0}
button{margin-top:.9rem;width:100%;padding:12px;font:inherit;font-size:1.05rem;font-weight:700;border:0;
border-radius:10px;background:var(--accent);color:#fff;cursor:pointer}
button:hover{filter:brightness(1.12)}
.hint{color:var(--muted);font-size:.88rem;margin:.6rem 0 0;text-align:center}
.error{border-left:6px solid var(--fail);background:var(--fail-bg)}
.error p{margin:0;font-weight:600}
@media (prefers-color-scheme:dark){button{color:#0b1220}}
"""


def render_index(error: str = "", value: str = "", mode: str = "arnaque", source_url=None) -> str:
    """Page d'accueil : le formulaire."""
    error_html = f'<section class="error" role="alert"><p>{_e(error)}</p></section>' if error else ""
    audit = mode == "audit"
    source = (f' · <a href="{_e(source_url)}">Code source</a>' if source_url else "")
    return (
        '<!doctype html>\n<html lang="fr">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>WebGuard : ce site est-il fiable ?</title>\n"
        f"<style>{CSS}{INDEX_CSS}</style>\n</head>\n<body><main>"
        '<header><p class="kicker">WebGuard</p><h1>Ce site est-il fiable ?</h1>'
        '<p class="lead">Collez l\'adresse d\'un site : WebGuard vérifie des informations publiques '
        "et vous donne un verdict en clair.</p></header>"
        + error_html
        + '<section><form method="post" action="/analyse">'
        '<label for="url">Adresse du site à vérifier</label>'
        '<input id="url" name="url" type="text" inputmode="url" autocomplete="off" '
        'autocapitalize="off" spellcheck="false" maxlength="300" placeholder="exemple.com" '
        f'value="{_e(value)}" required>'
        "<fieldset><legend>Que voulez-vous savoir ?</legend>"
        f'<label class="choice"><input type="radio" name="mode" value="arnaque"{"" if audit else " checked"}>'
        "<span><strong>Ce site est-il fiable ?</strong> Cherche les signes d'arnaque : imitation de "
        "marque, nom récent, redirections suspectes.</span></label>"
        f'<label class="choice"><input type="radio" name="mode" value="audit"{" checked" if audit else ""}>'
        "<span><strong>Mon site est-il bien protégé ?</strong> Audit de sécurité, sans les tests "
        "anti-arnaque.</span></label></fieldset>"
        '<label class="check"><input type="checkbox" name="confirm" value="1">'
        "<span>Pour l'audit : je suis le propriétaire de ce site ou j'ai son autorisation.</span></label>"
        '<button type="submit">Analyser</button>'
        '<p class="hint">L\'analyse peut durer jusqu\'à 30 secondes.</p></form></section>'
        "<section><h2>Ce que fait WebGuard</h2>"
        "<p>Il consulte uniquement des informations publiques, comme le ferait un navigateur : "
        "certificat, protections du site, ancienneté du nom, ressemblance avec des marques connues. "
        "Il ne cherche pas à entrer dans le site et ne teste aucune faille. Le résultat est un "
        "indice, jamais une preuve.</p></section>"
        f"<footer><p>Projet pédagogique{source}</p></footer>"
        "</main></body>\n</html>\n"
    )


def _safe_source_url(url):
    return url if url and url.startswith("https://") else None


# --------------------------------------------------------------------------
# Application
# --------------------------------------------------------------------------

def create_app(*, enforce_guard: bool = True, limiter=None, check_runner=None, resolver=None,
               trust_proxy: bool = False, source_url=None,
               max_concurrent: int = MAX_CONCURRENT_ANALYSES) -> Flask:
    """Construit l'application.

    enforce_guard : active netguard (toujours True en production ; False seulement en test).
    trust_proxy   : à activer UNIQUEMENT derrière un proxy de l'hébergeur, pour lire la vraie
                    adresse du visiteur dans X-Forwarded-For. Sinon un visiteur pourrait
                    falsifier cet en-tête pour contourner la limitation.
    """
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 4096
    if trust_proxy:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
    if enforce_guard:
        netguard.enable()

    limiter = limiter or RateLimiter(RATE_MAX_REQUESTS, RATE_WINDOW_SECONDS)
    run = check_runner or run_checks_parallel
    slots = threading.BoundedSemaphore(max_concurrent)
    source = _safe_source_url(source_url)

    def page(html: str, status: int = 200) -> Response:
        return Response(html, status=status, mimetype="text/html")

    @app.after_request
    def add_security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @app.get("/")
    def index():
        return page(render_index(source_url=source))

    @app.get("/health")
    def health():
        return Response("ok", mimetype="text/plain")

    @app.post("/analyse")
    def analyse():
        raw = request.form.get("url", "")[:MAX_URL_LENGTH]
        mode = request.form.get("mode", "arnaque")

        def refuse(message: str, status: int) -> Response:
            return page(render_index(message, raw, mode if mode in MODES else "arnaque", source), status)

        if mode not in MODES:
            return refuse("Choix d'analyse inconnu.", 400)
        if mode == "audit" and not request.form.get("confirm"):
            return refuse("Pour un audit, cochez la case confirmant que vous êtes le propriétaire "
                          "du site ou que vous avez son autorisation.", 400)
        try:
            url, host = parse_target(raw)
        except InvalidTarget as exc:
            return refuse(str(exc), 400)

        key = request.remote_addr or "inconnu"
        if not limiter.allow(key):
            response = refuse("Trop d'analyses en peu de temps. Réessayez dans quelques minutes.", 429)
            response.headers["Retry-After"] = str(limiter.retry_after(key))
            return response
        try:
            ensure_public(host, resolver)
        except InvalidTarget as exc:
            return refuse(str(exc), 400)

        if not slots.acquire(blocking=False):
            return refuse("Le service est occupé. Réessayez dans un instant.", 503)
        try:
            findings = run(url, mode)
        finally:
            slots.release()

        risk = compute_risk(findings) if mode == "arnaque" else None
        return page(render_html(url, findings, risk, mode=mode, back_url="/"))

    return app
