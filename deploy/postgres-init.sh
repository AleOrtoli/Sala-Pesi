#!/bin/bash
# Eseguito da PostgreSQL solo alla prima inizializzazione del volume.
# Crea due database separati con utenti distinti a privilegi minimi:
#   gym      -> utente gym_app    (applicazione)
#   keycloak -> utente keycloak   (Keycloak)
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<SQL
CREATE ROLE gym_app   LOGIN PASSWORD '${GYM_APP_DB_PASSWORD}';
CREATE ROLE keycloak  LOGIN PASSWORD '${KEYCLOAK_DB_PASSWORD}';
CREATE DATABASE gym      OWNER gym_app;
CREATE DATABASE keycloak OWNER keycloak;
REVOKE ALL ON DATABASE gym      FROM PUBLIC;
REVOKE ALL ON DATABASE keycloak FROM PUBLIC;
SQL

