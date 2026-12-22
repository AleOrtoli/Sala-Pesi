"""Costruisce la configurazione. I segreti arrivano da Vault.

Per sviluppo senza Vault: GYM_ALLOW_ENV_SECRETS=1 e variabili d'ambiente
SECRET_KEY, OIDC_CLIENT_SECRET (e DB_USER/DB_PASSWORD se usi PostgreSQL).
"""
import os
from urllib.parse import urlparse

from sqlalchemy.engine import URL

from . import vault_client


def _load_secrets() -> dict:
    if os.environ.get("VAULT_ADDR"):
        client = vault_client.get_client()
        return vault_client.read_kv(
            client,
            os.environ.get("VAULT_KV_MOUNT", "secret"),
            os.environ.get("VAULT_KV_PATH", "gym/app"),
        )
    if os.environ.get("GYM_ALLOW_ENV_SECRETS") == "1":
        return {
            "secret_key": os.environ["SECRET_KEY"],
            "oidc_client_secret": os.environ["OIDC_CLIENT_SECRET"],
            "db_user": os.environ.get("DB_USER", ""),
            "db_password": os.environ.get("DB_PASSWORD", ""),
        }
    raise RuntimeError(
        "VAULT_ADDR non impostato: i segreti vanno letti da Vault "
        "(solo per sviluppo: GYM_ALLOW_ENV_SECRETS=1)."
    )


def _database_uri(secrets: dict) -> str:
    host = os.environ.get("DB_HOST")
    if not host:
        return "sqlite:///gym_dev.db"  # solo sviluppo
    query = {"sslmode": os.environ.get("DB_SSLMODE", "verify-full")}
    if os.environ.get("DB_SSLROOTCERT"):
        # libpq su Windows accetta anche '/': evita problemi di escape dei backslash
        query["sslrootcert"] = os.path.abspath(os.environ["DB_SSLROOTCERT"]).replace("\\", "/")
    return URL.create(
        "postgresql+psycopg2",
        username=secrets["db_user"],
        password=secrets["db_password"],
        host=host,
        port=int(os.environ.get("DB_PORT", "5432")),
        database=os.environ.get("DB_NAME", "gym"),
        query=query,
    ).render_as_string(hide_password=False)


def build_config() -> dict:
    secrets = _load_secrets()
    if not os.environ.get("KEYCLOAK_ISSUER"):
        raise RuntimeError(
            "KEYCLOAK_ISSUER non impostato: esegui  set -a; source .env.app; set +a"
        )
    issuer = os.environ["KEYCLOAK_ISSUER"].rstrip("/")
    parsed_issuer = urlparse(issuer)
    keycloak_origin = f"{parsed_issuer.scheme}://{parsed_issuer.netloc}"
    cfg = {
        "SECRET_KEY": secrets["secret_key"],
        "SQLALCHEMY_DATABASE_URI": _database_uri(secrets),
        "SQLALCHEMY_ENGINE_OPTIONS": {"pool_pre_ping": True},
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "PERMANENT_SESSION_LIFETIME": 30 * 60,
        "WTF_CSRF_TIME_LIMIT": 3600,
        # OIDC / Keycloak
        "KEYCLOAK_ISSUER": issuer,
        "KEYCLOAK_CLIENT_ID": os.environ.get("KEYCLOAK_CLIENT_ID", "gym-app"),
        "KEYCLOAK_CLIENT_SECRET": secrets["oidc_client_secret"],
        "KEYCLOAK_CA_BUNDLE": os.environ.get("KEYCLOAK_CA_BUNDLE"),
        "OIDC_REDIRECT_URI": os.environ.get("OIDC_REDIRECT_URI"),
        # Security controller
        "SECURITY_APP_PREFIX": os.environ.get("APP_PREFIX", ""),
        "SECURITY_EXTRA_ORIGINS": [keycloak_origin],
        "SECURITY_HSTS_MAX_AGE": int(os.environ.get("HSTS_MAX_AGE", "600")),
        # Policy ABAC: le regole stanno in OPA (policy/*.rego), l'app le interroga
        "OPA_URL": os.environ["OPA_URL"].rstrip("/") if os.environ.get("OPA_URL") else "",
        # mTLS verso OPA: certificato client (fullchain) e chiave privata, entrambi su disco
        "OPA_CLIENT_CERT": os.path.abspath(os.environ["OPA_CLIENT_CERT"]) if os.environ.get("OPA_CLIENT_CERT") else "",
        "OPA_CLIENT_KEY": os.path.abspath(os.environ["OPA_CLIENT_KEY"]) if os.environ.get("OPA_CLIENT_KEY") else "",
        "OPA_CA_BUNDLE": os.path.abspath(os.environ["OPA_CA_BUNDLE"]) if os.environ.get("OPA_CA_BUNDLE") else None,
        "OPA_TIMEOUT": float(os.environ.get("OPA_TIMEOUT", "3")),
    }
    if not cfg["OPA_URL"] or not os.path.isfile(cfg["OPA_CLIENT_CERT"] or "") or not os.path.isfile(cfg["OPA_CLIENT_KEY"] or ""):
        raise RuntimeError(
            "OPA_URL, OPA_CLIENT_CERT o OPA_CLIENT_KEY mancanti o file inesistenti: le policy ABAC "
            "non possono essere valutate (fail-closed). Esegui scripts/15_issue_opa_client.sh."
        )
    # I certificati sono di una CA interna: requests deve fidarsi solo di quella
    if cfg["KEYCLOAK_CA_BUNDLE"]:
        cfg["KEYCLOAK_CA_BUNDLE"] = os.path.abspath(cfg["KEYCLOAK_CA_BUNDLE"])
        os.environ["REQUESTS_CA_BUNDLE"] = cfg["KEYCLOAK_CA_BUNDLE"]
    return cfg