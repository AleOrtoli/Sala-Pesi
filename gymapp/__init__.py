from datetime import datetime

import click
from flask import Flask, render_template, request
from flask_limiter import Limiter
from werkzeug.exceptions import HTTPException

from security import SecurityController

from .auth import init_oidc
from .config import build_config
from .extensions import csrf, db


def client_ip() -> str:
    """IP del client per il rate limiting.

    Dietro Apache l'indirizzo che Flask vede e' 127.0.0.1: in quel caso si usa l'ultimo elemento di
    X-Forwarded-For, cioe' quello aggiunto da Apache (i valori a sinistra li puo' scrivere il client).
    """
    remote = request.remote_addr or "127.0.0.1"
    if remote in ("127.0.0.1", "::1"):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[-1].strip() or remote
    return remote


# Limite generale per IP; i file statici non contano. Contatori in memoria: bastano per un solo processo
# (con piu' worker gunicorn si usa storage_uri="redis://...").
limiter = Limiter(
    client_ip,
    default_limits=["300 per hour", "60 per minute"],
    storage_uri="memory://",
    headers_enabled=False,
    default_limits_exempt_when=lambda: (request.endpoint or "").endswith("static"),
)


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(build_config())

    from urllib.parse import urlparse
    _gym_host = urlparse(app.config.get("OIDC_REDIRECT_URI") or "").hostname
    _hosts = ["localhost"] + ([_gym_host] if _gym_host and _gym_host != "localhost" else [])
    app.config["SECURITY_TRUSTED_HOSTS"] = _hosts
    app.config["SECURITY_REDIRECT_HOSTS"] = _hosts + ["127.0.0.1"]

    # Tutti i controlli HTTP di sicurezza vivono nel controller separato
    SecurityController().init_app(app)

    limiter.init_app(app)
    db.init_app(app)
    csrf.init_app(app)
    init_oidc(app)

    from .views import admin, main, trainer

    app.register_blueprint(main)
    app.register_blueprint(trainer)
    app.register_blueprint(admin)

    # Limite piu' severo sugli endpoint di autenticazione (anti brute force, oltre a quello di Keycloak)
    for endpoint, view in list(app.view_functions.items()):
        if any(k in endpoint for k in ("login", "callback", "authorize")):
            app.view_functions[endpoint] = limiter.limit("10 per minute")(view)
            app.logger.info("Rate limit 10/minuto su %s", endpoint)

    @app.context_processor
    def inject_subject():
        from .policy import current_subject

        return {"me": current_subject()}

    @app.errorhandler(HTTPException)
    def http_error(exc):
        # Non mostrare dettagli interni per gli errori 5xx
        desc = exc.description if (exc.code or 500) < 500 else "Errore interno"
        return render_template("error.html", code=exc.code, name=exc.name, description=desc), exc.code

    @app.cli.command("init-db")
    def init_db():
        """Crea le tabelle e inserisce dati iniziali (esercizi e fasce)."""
        from datetime import timedelta

        from .models import Exercise, Slot

        db.create_all()
        if Exercise.query.count() == 0:
            for name, group in [
                ("Panca piana", "Petto"), ("Squat", "Gambe"), ("Stacco da terra", "Schiena"),
                ("Lat machine", "Schiena"), ("Military press", "Spalle"), ("Curl bilanciere", "Bicipiti"),
                ("Pushdown ai cavi", "Tricipiti"), ("Leg press", "Gambe"), ("Rematore", "Schiena"),
            ]:
                db.session.add(Exercise(name=name, muscle_group=group))
        if Slot.query.count() == 0:
            today = datetime.now().replace(minute=0, second=0, microsecond=0)
            for d in range(1, 8):
                for hour in (8, 10, 12, 17, 19):
                    start = (today + timedelta(days=d)).replace(hour=hour)
                    db.session.add(Slot(starts_at=start, ends_at=start + timedelta(hours=2), capacity=10))
        db.session.commit()
        click.echo("Database inizializzato")

    return app