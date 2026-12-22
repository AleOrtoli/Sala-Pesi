#!/usr/bin/env bash
# Revoca il root token di Vault (dopo aver eseguito 03_vault_setup.sh almeno una volta).
# Dopo la revoca: 03_vault_setup.sh fa solo l'unseal e 07_rotate_secret_id.sh usa 'gym-rotate'.
# Per riavere un accesso totale serve generare un nuovo root token con le chiavi di unseal:
#   docker compose exec vault vault operator generate-root   (con VAULT_ADDR e VAULT_CACERT)
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
umask 077
if command -v python >/dev/null 2>&1; then PY=python; else PY=python3; fi
[[ -f .secrets/vault-init.json ]] || { echo "ERRORE: manca .secrets/vault-init.json"; exit 1; }
for f in .secrets/vault_rotate_role_id .secrets/vault_rotate_secret_id; do
  [[ -s "$f" ]] || { echo "ERRORE: manca $f: esegui prima ./scripts/03_vault_setup.sh (nuova versione)"; exit 1; }
done
read -r -p "Revoco il root token di Vault? (scrivi si) " A
[[ "$A" == "si" ]] || { echo "Annullato."; exit 0; }
TOKEN="$("$PY" -c "import json; print(json.load(open('.secrets/vault-init.json')).get('root_token',''))" | tr -d '\r')"
[[ -n "$TOKEN" ]] || { echo "Root token gia' rimosso dal file."; exit 0; }
docker compose exec -T -e VAULT_ADDR=https://vault:8200 -e VAULT_CACERT=/certs/ca-chain.crt \
  -e VAULT_TOKEN="$TOKEN" vault vault token revoke -self
# toglie il root token dal file (restano le chiavi di unseal)
"$PY" - <<'PY'
import json
p='.secrets/vault-init.json'
d=json.load(open(p)); d.pop('root_token',None)
json.dump(d,open(p,'w'),indent=2)
PY
echo "Root token revocato e rimosso da .secrets/vault-init.json."