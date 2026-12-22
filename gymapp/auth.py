"""Login OpenID Connect (Authorization Code + PKCE) verso Keycloak e richiesta dei
permessi a Keycloak Authorization Services (PDP)."""
import secrets
from datetime import date, datetime
from urllib.parse import urlencode

import requests
from authlib.integrations.base_client import OAuthError
from authlib.integrations.flask_client import OAuth
from flask import Blueprint, abort, current_app, redirect, request, session, url_for

from security import is_safe_redirect_url

from .extensions import db
from .models import User
from .policy import DISPLAY_ROLES, has_permission, permissions_from_response

oauth = OAuth()
bp = Blueprint("auth", __name__)

UMA_GRANT = "urn:ietf:params:oauth:grant-type:uma-ticket"


def init_oidc(app):
    oauth.init_app(app)
    issuer = app.config["KEYCLOAK_ISSUER"]
    oauth.register(
        name="keycloak",
        client_id=app.config["KEYCLOAK_CLIENT_ID"],
        client_secret=app.config["KEYCLOAK_CLIENT_SECRET"],
        server_metadata_url=f"{issuer}/.well-known/openid-configuration",
        client_kwargs={
            "scope": "openid profile email",
            "code_challenge_method": "S256",  # PKCE
        },
    )
    app.register_blueprint(bp)


def _redirect_uri() -> str:
    return current_app.config.get("OIDC_REDIRECT_URI") or url_for("auth.callback", _external=True)


def fetch_permissions(access_token: str) -> set:
    """Chiede a Keycloak (PDP) tutti i permessi dell'utente: {"risorsa#scope", ...}.

    Usa il grant UMA con response_mode=permissions: Keycloak valuta le policy del client
    gym-app per l'utente del token e restituisce solo cio' che e' consentito.
    """
    cfg = current_app.config
    metadata = oauth.keycloak.load_server_metadata()
    try:
        resp = requests.post(
            metadata["token_endpoint"],
            data={
                "grant_type": UMA_GRANT,
                "audience": cfg["KEYCLOAK_CLIENT_ID"],
                "response_mode": "permissions",
                "client_id": cfg["KEYCLOAK_CLIENT_ID"],
                "client_secret": cfg["KEYCLOAK_CLIENT_SECRET"],
            },
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=5,
            verify=cfg.get("KEYCLOAK_CA_BUNDLE") or True,
        )
    except requests.RequestException:
        current_app.logger.exception("Keycloak (PDP) non raggiungibile")
        abort(502, description="Servizio di autorizzazione non raggiungibile")

    if resp.status_code == 403:  # access_denied: nessun permesso concesso
        current_app.logger.warning("Keycloak PDP: nessun permesso concesso all'utente")
        return set()
    if not resp.ok:
        current_app.logger.error("Keycloak PDP: HTTP %s %s", resp.status_code, resp.text[:300])
        abort(502, description="Errore del servizio di autorizzazione")
    try:
        return permissions_from_response(resp.json())
    except ValueError:
        current_app.logger.error("Keycloak PDP: risposta non JSON")
        abort(502, description="Risposta non valida dal servizio di autorizzazione")


@bp.get("/login")
def login():
    nxt = request.args.get("next")
    session["post_login"] = nxt if nxt and is_safe_redirect_url(nxt) else None
    nonce = secrets.token_urlsafe(24)
    session["oidc_nonce"] = nonce
    return oauth.keycloak.authorize_redirect(_redirect_uri(), nonce=nonce)


@bp.get("/auth/callback")
def callback():
    nonce = session.pop("oidc_nonce", None)
    post_login = session.pop("post_login", None)
    try:
        token = oauth.keycloak.authorize_access_token()
         #TEST
        print("ID_TOKEN:", token["id_token"], flush=True)
        print("ACCESS_TOKEN:", token["access_token"], flush=True)
        claims = token.get("userinfo") or oauth.keycloak.parse_id_token(token, nonce=nonce)
    except OAuthError:
        abort(401, description="Autenticazione non riuscita")

    # Autorizzazione: la decisione e' di Keycloak, non dell'app
    perms = fetch_permissions(token["access_token"])
    if not perms:
        abort(403, description="Nessun permesso assegnato a questo utente")

    raw_roles = claims.get("roles") or claims.get("realm_access", {}).get("roles", [])
    roles = {r for r in raw_roles if isinstance(r, str)} & DISPLAY_ROLES  # solo per mostrarli

    sub = claims["sub"]
    user = User.query.filter_by(sub=sub).one_or_none() or User(sub=sub)
    user.username = (claims.get("preferred_username") or sub)[:80]
    user.email = (claims.get("email") or "")[:254] or None
    user.full_name = (claims.get("name") or "")[:120] or None
    user.last_login = datetime.utcnow()
    # Istantanea di due permessi Keycloak: servono alle regole che riguardano ALTRI utenti
    # (es. chi puo' essere assegnato come trainer). Sempre ricalcolati a ogni login.
    user.can_train = has_permission(perms, "staff:assignable")
    user.membership_exempt = has_permission(perms, "staff:membership-exempt")
    # Attributo opzionale dal token: se presente ha precedenza sul valore DB
    raw_exp = claims.get("membership_expiry")
    if raw_exp:
        try:
            user.membership_expiry = date.fromisoformat(str(raw_exp)[:10])
        except ValueError:
            pass
    db.session.add(user)
    db.session.commit()

    session.clear()  # nuova sessione dopo il login (anti session fixation)
    session["uid"] = user.id
    session["roles"] = sorted(roles)
    session["perms"] = sorted(perms)
    session.permanent = True

    target = post_login if post_login and is_safe_redirect_url(post_login) else url_for("main.dashboard")
    return redirect(target)


@bp.post("/logout")
def logout():
    session.clear()
    metadata = oauth.keycloak.load_server_metadata()
    end_session = metadata.get("end_session_endpoint")
    if not end_session:
        return redirect(url_for("main.index"))

    params = urlencode(
        {
            "client_id": current_app.config["KEYCLOAK_CLIENT_ID"],
            "post_logout_redirect_uri": url_for("main.index", _external=True),
        }
    )
    return redirect(f"{end_session}?{params}")
