#!/usr/bin/env bash
# Ruota il secret_id AppRole di gym-app:
#   1) ne crea uno nuovo, 2) verifica che faccia login, 3) lo scrive in .secrets/vault_secret_id,
#   4) revoca i secret_id precedenti. L'app rilegge il file a ogni login: nessun riavvio.
# Uso: ./scripts/07_rotate_secret_id.sh        (consigliato: ogni settimana; TTL del secret_id: 720h)
# NIENTE root token: lo script entra in Vault come AppRole 'gym-rotate', la cui policy
# permette solo di gestire i secret_id di gym-app (creato da 03_vault_setup.sh).
# Il token di rotazione dura 5 minuti e viene revocato a fine script.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
umask 077

if command -v python >/dev/null 2>&1; then PY=python; else PY=python3; fi
ROLE=gym-app
SID_FILE=.secrets/vault_secret_id
RID_FILE=.secrets/vault_role_id
ROT_RID_FILE=.secrets/vault_rotate_role_id
ROT_SID_FILE=.secrets/vault_rotate_secret_id
for f in "$RID_FILE" "$ROT_RID_FILE" "$ROT_SID_FILE"; do
  [[ -s "$f" ]] || { echo "ERRORE: manca $f (esegui ./scripts/03_vault_setup.sh)"; exit 1; }
done

# V0: nessun token (serve solo per il login); V: con il token di rotazione
V0() {
  docker compose exec -T \
    -e VAULT_ADDR=https://vault:8200 -e VAULT_CACERT=/certs/ca-chain.crt \
    vault vault "$@"
}
TOKEN=""
V() {
  docker compose exec -T \
    -e VAULT_ADDR=https://vault:8200 -e VAULT_CACERT=/certs/ca-chain.crt \
    -e VAULT_TOKEN="$TOKEN" vault vault "$@"
}
jq_py() { "$PY" -c "import sys,json; d=json.load(sys.stdin); $1" | tr -d '\r'; }

# 0) login come gym-rotate (token da 5 minuti, solo policy gym-rotate)
ROT_RID="$(tr -d '\r\n' < "$ROT_RID_FILE")"
ROT_SID="$(tr -d '\r\n' < "$ROT_SID_FILE")"
TOKEN="$(V0 write -field=token auth/approle/login role_id="$ROT_RID" secret_id="$ROT_SID" | tr -d '\r\n')" \
  || { echo "ERRORE: login di gym-rotate fallito (Vault sigillato? esegui 03_vault_setup.sh)"; exit 1; }
[[ -n "$TOKEN" ]] || { echo "ERRORE: token di rotazione non ottenuto"; exit 1; }
trap 'V token revoke -self >/dev/null 2>&1 || true' EXIT

# 1) accessor dei secret_id esistenti (se non ce ne sono Vault risponde con errore: lista vuota)
OLD="$(V list -format=json "auth/approle/role/$ROLE/secret-id" 2>/dev/null | jq_py "print('\n'.join(d))" || true)"

# 2) nuovo secret_id
NEW_JSON="$(V write -f -format=json "auth/approle/role/$ROLE/secret-id")"
NEW_SID="$(printf '%s' "$NEW_JSON" | jq_py "print(d['data']['secret_id'])")"
NEW_ACC="$(printf '%s' "$NEW_JSON" | jq_py "print(d['data']['secret_id_accessor'])")"
[[ -n "$NEW_SID" && -n "$NEW_ACC" ]] || { echo "ERRORE: nuovo secret_id non ottenuto"; exit 1; }

# 3) verifica: il nuovo secret_id deve permettere il login di gym-app. Se fallisce, lo revoco e mi fermo.
RID="$(tr -d '\r\n' < "$RID_FILE")"
if ! V0 write -format=json auth/approle/login role_id="$RID" secret_id="$NEW_SID" >/dev/null 2>&1; then
  V write "auth/approle/role/$ROLE/secret-id-accessor/destroy" secret_id_accessor="$NEW_ACC" >/dev/null 2>&1 || true
  echo "ERRORE: il nuovo secret_id non fa login. Nessuna modifica; il vecchio e' ancora valido."
  exit 1
fi

# 4) scrittura atomica (stesso volume), permessi 600
TMP="$(mktemp .secrets/.sid.XXXXXX)"
printf '%s' "$NEW_SID" > "$TMP"
chmod 600 "$TMP" 2>/dev/null || true
mv -f "$TMP" "$SID_FILE"

# 5) revoca dei vecchi secret_id (tutti tranne il nuovo)
N=0
while IFS= read -r ACC; do
  [[ -z "$ACC" || "$ACC" == "$NEW_ACC" ]] && continue
  V write "auth/approle/role/$ROLE/secret-id-accessor/destroy" secret_id_accessor="$ACC" >/dev/null 2>&1 && N=$((N+1)) || true
done <<< "$OLD"

echo "$(date -u +%FT%TZ) rotazione secret_id $ROLE (come gym-rotate, senza root token): nuovo accessor ${NEW_ACC:0:8}..., revocati $N vecchi" | tee -a .secrets/rotation.log