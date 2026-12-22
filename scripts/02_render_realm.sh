#!/usr/bin/env bash
# 1) genera (se mancano) il client secret OIDC e le password iniziali degli utenti demo,
#    solo su disco in .secrets/, mai nel repository
# 2) produce keycloak/gym-realm.json partendo dal template
# 3) crea il file .env per docker compose con password casuali (se non esiste)
# Il realm viene importato solo al primo avvio di Keycloak: questo script NON modifica
# un realm gia' importato.
# Uso:  ./scripts/02_render_realm.sh                              (GYM_HOST di default: localhost)
#       GYM_HOST=gym.localtest.me ./scripts/02_render_realm.sh    (stesso nome usato in 01_gen_certs.sh)
# Login con Google (facoltativo): salvare in .secrets/ i file google_client_id e
# google_client_secret (una riga ciascuno, creati a mano con permessi 600).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

GYM_HOST="${GYM_HOST:-localhost}"
umask 077
mkdir -p .secrets

# --- segreti generati una volta sola ---
if [[ ! -f .secrets/oidc_client_secret ]]; then
  openssl rand -base64 48 | tr -d '=+/\n' > .secrets/oidc_client_secret
fi
SECRET="$(tr -d '\r\n' < .secrets/oidc_client_secret)"

# password iniziali degli utenti demo (temporanee: Keycloak chiede il cambio e il TOTP al primo accesso).
# Rispettano la policy del realm: almeno 12 caratteri, una maiuscola, una cifra, diverse dallo username.
gen_pwd() { echo "$(openssl rand -base64 24 | tr -d '=+/\n' | cut -c1-16)A1"; }
for u in member trainer admin; do
  if [[ ! -f ".secrets/demo_password_${u}" ]]; then gen_pwd > ".secrets/demo_password_${u}"; fi
done
PWD_MEMBER="$(tr -d '\r\n' < .secrets/demo_password_member)"
PWD_TRAINER="$(tr -d '\r\n' < .secrets/demo_password_trainer)"
PWD_ADMIN="$(tr -d '\r\n' < .secrets/demo_password_admin)"

# Google (IdP esterno): se i file mancano, il login con Google non funzionera' finche' non vengono creati
if [[ -s .secrets/google_client_id && -s .secrets/google_client_secret ]]; then
  G_ID="$(tr -d '\r\n' < .secrets/google_client_id)"
  G_SECRET="$(tr -d '\r\n' < .secrets/google_client_secret)"
else
  G_ID="NON_CONFIGURATO"
  G_SECRET="NON_CONFIGURATO"
  echo "ATTENZIONE: .secrets/google_client_id e google_client_secret mancanti: login con Google non configurato."
fi

# escape dei caratteri speciali per sed (|, \, &)
esc() { printf '%s' "$1" | sed -e 's/[\\|&]/\\&/g'; }

sed -e "s|__OIDC_CLIENT_SECRET__|$(esc "$SECRET")|g" \
    -e "s|__GYM_HOST__|$(esc "$GYM_HOST")|g" \
    -e "s|__DEMO_PASSWORD_MEMBER__|$(esc "$PWD_MEMBER")|g" \
    -e "s|__DEMO_PASSWORD_TRAINER__|$(esc "$PWD_TRAINER")|g" \
    -e "s|__DEMO_PASSWORD_ADMIN__|$(esc "$PWD_ADMIN")|g" \
    -e "s|__GOOGLE_CLIENT_ID__|$(esc "$G_ID")|g" \
    -e "s|__GOOGLE_CLIENT_SECRET__|$(esc "$G_SECRET")|g" \
    keycloak/gym-realm.template.json > keycloak/gym-realm.json
chmod 644 keycloak/gym-realm.json   # deve essere leggibile dal container Keycloak

# nessun segnaposto deve restare nel file renderizzato
if grep -q '__[A-Z_]*__' keycloak/gym-realm.json; then
  echo "ERRORE: segnaposto non sostituiti in keycloak/gym-realm.json:" >&2
  grep -o '__[A-Z_]*__' keycloak/gym-realm.json | sort -u >&2
  rm -f keycloak/gym-realm.json
  exit 1
fi

if [[ ! -f .env ]]; then
  {
    echo "GYM_HOST=${GYM_HOST}"
    echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
    echo "GYM_APP_DB_PASSWORD=$(openssl rand -hex 24)"
    echo "KEYCLOAK_DB_PASSWORD=$(openssl rand -hex 24)"
    echo "KC_ADMIN_USER=kcadmin"
    echo "KC_ADMIN_PASSWORD=$(openssl rand -hex 16)"
  } > .env
  echo ".env creato (password casuali)."
else
  echo ".env gia' presente."
  OLD_HOST="$(grep -E '^GYM_HOST=' .env | head -1 | cut -d= -f2- | tr -d '\r')"
  if [[ "$OLD_HOST" != "$GYM_HOST" ]]; then
    # cambio di host: aggiorna SOLO la riga GYM_HOST (le password restano)
    if grep -qE '^GYM_HOST=' .env; then sed -i "s|^GYM_HOST=.*|GYM_HOST=${GYM_HOST}|" .env
    else echo "GYM_HOST=${GYM_HOST}" >> .env; fi
    echo ".env: GYM_HOST '${OLD_HOST}' -> '${GYM_HOST}' (password invariate)."
  fi
fi

# .env.app (percorsi e URL, nessun segreto): creato dall'esempio con l'host scelto, se non esiste
if [[ ! -f .env.app ]]; then
  sed -e "s|^KEYCLOAK_ISSUER=.*|KEYCLOAK_ISSUER=https://${GYM_HOST}:8443/realms/gym|" \
      -e "s|^OIDC_REDIRECT_URI=.*|OIDC_REDIRECT_URI=https://${GYM_HOST}/app/auth/callback|" \
      .env.app.example > .env.app
  echo ".env.app creato per host '${GYM_HOST}'."
else
  echo ".env.app gia' presente: controlla a mano KEYCLOAK_ISSUER e OIDC_REDIRECT_URI (host '${GYM_HOST}')."
fi
echo "Realm renderizzato per host '${GYM_HOST}'. Le password iniziali degli utenti demo sono in .secrets/demo_password_*."
echo "Prossimo passo: docker compose up -d"