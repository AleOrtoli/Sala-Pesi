"""Security controller: tutti i controlli di sicurezza HTTP, separati dall'app.

Usa:
    from security import SecurityController
    SecurityController().init_app(app)

Il controller NON contiene logica di business: si limita a
  - forzare lo schema https dietro Apache (che termina il TLS),
  - gestire il prefisso /app (senza mod_headers),
  - impostare gli header di sicurezza su tutte le risposte,
  - bloccare CRLF injection in query string/header,
  - validare i redirect (open redirect),
  - nascondere le versioni nell'header Server.

Configurazione (app.config, tutte opzionali):
  SECURITY_FORCE_HTTPS        bool  (default True)
  SECURITY_APP_PREFIX         str   es. "/app" (default "")
  SECURITY_EXTRA_ORIGINS      list  origini aggiuntive per CSP (es. Keycloak)
  SECURITY_HSTS_MAX_AGE       int   (default 600, alzare dopo i test)
  SECURITY_CSP_REPORT_ONLY    bool  (default False)
  SECURITY_SERVER_HEADER      str   (default "WebServer")
  SECURITY_REDIRECT_HOSTS     list  host ammessi nei redirect assoluti
  SECURITY_TRUSTED_HOSTS      list  host ammessi nell'header Host (default None = nessun controllo)
  SECURITY_SESSION_MINUTES    int   durata della sessione (default 30)
  SECURITY_ORIGIN_CHECK       bool  rifiuta POST con Origin/Referer di altri siti (default True)
"""
import re
import uuid
from datetime import timedelta
from urllib.parse import urlparse

from flask import abort, current_app, g, make_response, request
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.serving import WSGIRequestHandler

_CRL_PATTERN = re.compile(r"[\r\n]|%(?:25)*0[da]", re.IGNORECASE)


# --------------------------------------------------------------------------
# Utility riusabili anche dall'app
# --------------------------------------------------------------------------

def contains_crlf(value: str) -> bool:
    if not value:
        return False
    return bool(_CRL_PATTERN.search(value))


def sanitize_header_value(value: str, max_length: int = 256) -> str:
    if not value:
        return ""
    if contains_crlf(value):
        abort(400, description="Caratteri CRLF non consentiti")
    cleaned = value.strip()
    if len(cleaned) > max_length:
        abort(400, description="Valore header troppo lungo")
    return cleaned


def is_safe_redirect_url(target: str, allowed_hosts=("localhost", "127.0.0.1")) -> bool:
    if not target:
        return False
    clean = sanitize_header_value(target, max_length=512)
    parsed = urlparse(clean)

    # Solo percorsi relativi interni: '/x' ma non '//x' ne' '/\x'
    if not parsed.scheme and not parsed.netloc:
        return (
            clean.startswith("/")
            and not clean.startswith("//")
            and not clean.startswith("/\\")
        )

    # Altrimenti solo host esplicitamente consentiti
    return parsed.scheme in ("http", "https") and parsed.hostname in allowed_hosts


# --------------------------------------------------------------------------
# Middleware WSGI
# --------------------------------------------------------------------------
class ForceHttps:
    """Apache termina il TLS e inoltra in HTTP a 127.0.0.1: dichiara https."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        environ["wsgi.url_scheme"] = "https"
        return self.wsgi_app(environ, start_response)


class PrefixMiddleware:
    """Imposta SCRIPT_NAME (es. /app) cosi' url_for() genera URL col prefisso.

    Serve perche' X-Forwarded-Prefix richiederebbe mod_headers. Se Apache non
    toglie il prefisso (ProxyPass /app/ -> /), lo togliamo qui.
    """

    def __init__(self, wsgi_app, prefix):
        self.wsgi_app = wsgi_app
        self.prefix = prefix.rstrip("/")

    def __call__(self, environ, start_response):
        environ["SCRIPT_NAME"] = self.prefix
        path = environ.get("PATH_INFO", "")
        if path == self.prefix or path.startswith(self.prefix + "/"):
            environ["PATH_INFO"] = path[len(self.prefix):] or "/"
        return self.wsgi_app(environ, start_response)


class HiddenVersionRequestHandler(WSGIRequestHandler):
    """Nasconde le versioni di Werkzeug e Python nell'header Server (dev server)."""

    server_name = "WebServer"

    def version_string(self):
        return self.server_name


# --------------------------------------------------------------------------
# Controller
# --------------------------------------------------------------------------
class SecurityController:
    ALLOWED_METHODS = {"GET", "HEAD", "POST", "OPTIONS"}

    def __init__(self, app=None):
        self.headers = {}
        self.server_header = "WebServer"
        self.redirect_hosts = ("localhost", "127.0.0.1")
        if app is not None:
            self.init_app(app)

    # -- setup ------------------------------------------------------------
    def init_app(self, app):
        c = app.config
        c.setdefault("SECURITY_FORCE_HTTPS", True)
        c.setdefault("SECURITY_APP_PREFIX", "")
        c.setdefault("SECURITY_EXTRA_ORIGINS", [])
        c.setdefault("SECURITY_HSTS_MAX_AGE", 600)
        c.setdefault("SECURITY_CSP_REPORT_ONLY", False)
        c.setdefault("SECURITY_SERVER_HEADER", "WebServer")
        c.setdefault("SECURITY_REDIRECT_HOSTS", ["localhost", "127.0.0.1"])
        c.setdefault("SECURITY_TRUSTED_HOSTS", None)
        c.setdefault("SECURITY_SESSION_MINUTES", 30)
        c.setdefault("SECURITY_ORIGIN_CHECK", True)

        c.update(
            SESSION_COOKIE_SECURE=True,
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
            SESSION_COOKIE_NAME="__Host-gym_session",
            # Il prefisso __Host- richiede Path=/ e nessun Domain
            SESSION_COOKIE_PATH="/",
            SESSION_COOKIE_DOMAIN=None,
            PERMANENT_SESSION_LIFETIME=timedelta(minutes=int(c["SECURITY_SESSION_MINUTES"])),
            PREFERRED_URL_SCHEME="https",
            # Limite al corpo delle richieste (in Apache: LimitRequestBody)
            MAX_CONTENT_LENGTH=1024 * 1024,
        )

        # Host fidati (Flask >= 3.1): un Host non in elenco da' 400
        if c["SECURITY_TRUSTED_HOSTS"]:
            c["TRUSTED_HOSTS"] = list(c["SECURITY_TRUSTED_HOSTS"])

        self.server_header = c["SECURITY_SERVER_HEADER"]
        HiddenVersionRequestHandler.server_name = self.server_header
        self.redirect_hosts = tuple(c["SECURITY_REDIRECT_HOSTS"])
        self.headers = self._build_headers(c)

        wsgi = app.wsgi_app
        if c["SECURITY_APP_PREFIX"]:
            wsgi = PrefixMiddleware(wsgi, c["SECURITY_APP_PREFIX"])
        if c["SECURITY_FORCE_HTTPS"]:
            wsgi = ForceHttps(wsgi)
        # Apache (mod_proxy) aggiunge X-Forwarded-For / X-Forwarded-Host da solo.
        app.wsgi_app = ProxyFix(wsgi, x_for=1, x_host=1)

        app.before_request(self._before_request)
        app.after_request(self._after_request)
        app.extensions["security_controller"] = self

    def _build_headers(self, c):
        origins = " ".join(c["SECURITY_EXTRA_ORIGINS"])
        extra = f" {origins}" if origins else ""
        csp = (
            "default-src 'self'; "
            "base-uri 'self'; "
            "object-src 'none'; "
            f"form-action 'self'{extra}; "
            f"connect-src 'self'{extra}; "
            f"frame-ancestors 'self'{extra}"
        )
        headers = {
            "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff",
            # Valore basso e senza includeSubDomains/preload (alzare a regime)
            "Strict-Transport-Security": f"max-age={int(c['SECURITY_HSTS_MAX_AGE'])}",
            "X-XSS-Protection": "0",
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
            "Content-Security-Policy": csp,
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin",
        }
        if c["SECURITY_CSP_REPORT_ONLY"]:
            headers["Content-Security-Policy-Report-Only"] = csp
        return headers

    # -- hook -------------------------------------------------------------
    def _before_request(self):
        if request.method not in self.ALLOWED_METHODS:
            abort(405)

        qs = request.query_string.decode("latin-1", errors="ignore")
        if contains_crlf(qs):
            abort(400, description="Caratteri CRLF non consentiti nella query")
        for name, val in request.headers.items():
            if contains_crlf(name) or contains_crlf(val):
                abort(400, description="Caratteri CRLF non consentiti negli header")

        # Difesa CSRF di base: un POST deve venire dallo stesso sito.
        # Non sostituisce un token CSRF (Flask-WTF), ma non richiede modifiche ai template.
        if request.method == "POST" and current_app.config["SECURITY_ORIGIN_CHECK"]:
            source = request.headers.get("Origin") or request.headers.get("Referer")
            if source and urlparse(source).netloc != request.host:
                abort(403, description="Origine della richiesta non valida")

        # Validato qui cosi' un valore errato da' 400 (e non 500);
        # se manca lo generiamo, per correlare i log di Apache, Flask e OPA
        g.request_id = sanitize_header_value(
            request.headers.get("X-Request-Id", ""), max_length=128
        ) or uuid.uuid4().hex

    def _after_request(self, response):
        for name, value in self.headers.items():
            # i file statici possono essere messi in cache
            if request.endpoint == "static" and name in ("Cache-Control", "Pragma"):
                continue
            response.headers[name] = value
        response.headers["Server"] = self.server_header

        if getattr(g, "request_id", ""):
            response.headers["X-Request-Id"] = g.request_id

        # Controllo finale: nessun CRLF negli header in uscita
        for name, val in response.headers.items():
            if contains_crlf(name) or contains_crlf(val):
                bad = make_response("Header di risposta non valido rilevato", 500)
                for n, v in self.headers.items():
                    bad.headers[n] = v
                return bad
        return response

    # -- API per l'app ----------------------------------------------------
    def is_safe_redirect(self, target: str) -> bool:
        return is_safe_redirect_url(target, self.redirect_hosts)