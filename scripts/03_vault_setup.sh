#!/usr/bin/env bash
# Inizializza Vault (TLS), abilita audit, KV v2, policy minima e AppRole per l'app,
# e carica i segreti dell'applicazione. Ripetibile senza danni.
# Crea anche l'AppRole 'gym-rotate' (policy minima) che usa 07_rotate_secret_id.sh
# al posto del root token.
#
# Le chiavi di unseal NON restano su disco: al primo avvio le mostra una volta, poi le digiti tu.
# Il root token resta in .secrets/ finche' non lanci ./scripts/12_revoke_root.sh.
# Dopo il primo setup si puo' revocare il root token con ./scripts/12_revoke_root.sh:
# da quel momento questo script fa solo l'unseal (chiavi da tastiera).
# In produzione: Shamir distribuito, auto-unseal (KMS/HSM), root token revocato.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash: non convertire i percorsi del container (/certs/...)
cd "$(dirname "$0")/.."
umask 077
mkdir -p .secrets
# shellcheck disable=SC1091
source .env

# Windows (python.org) espone 'python'; molte distro Linux solo 'python3'
if command -v python >/dev/null 2>&1; then PY=python; else PY=python3; fi

V() {
  docker compose exec -T \
    -e VAULT_ADDR=https://vault:8200 -e VAULT_CACERT=/certs/ca-chain.crt \
    -e VAULT_TOKEN="${VAULT_TOKEN:-}" vault vault "$@"
}

# 'vault status' esce con 2 se sigillato: ignoriamo l'exit code e leggiamo il JSON.
vstatus() { V status -format=json 2>/dev/null || true; }
jget()    { "$PY" -c "import sys,json; print(str(json.load(sys.stdin)['$1']).lower())" | tr -d '\r'; }
jfile()   { "$PY" -c "import json; d=json.load(open('.secrets/vault-init.json')); print($1)" | tr -d '\r'; }

echo "Attendo Vault..."
for _ in $(seq 1 30); do
  [[ -n "$(vstatus)" ]] && break
  sleep 2
done
[[ -n "$(vstatus)" ]] || { echo "ERRORE: Vault non raggiungibile (docker compose logs vault)"; exit 1; }

ST="$(vstatus)"
INIT="$(printf '%s' "$ST" | jget initialized)" || { echo "ERRORE: risposta di Vault non valida: $ST"; exit 1; }
if [[ "$INIT" != "true" ]]; then
  echo "Inizializzo Vault..."
  # scrive su file temporaneo: se l'init fallisce non si tocca il file esistente
  V operator init -key-shares=3 -key-threshold=2 -format=json > .secrets/vault-init.tmp \
    || { rm -f .secrets/vault-init.tmp; echo "ERRORE: init di Vault fallito"; exit 1; }
  mv -f .secrets/vault-init.tmp .secrets/vault-init.json
fi
[[ -f .secrets/vault-init.json ]] || {
  echo "ERRORE: Vault e' gia' inizializzato ma manca .secrets/vault-init.json."
  echo "Se e' un laboratorio vuoto: docker compose down -v && docker compose up -d, poi rilancia."
  exit 1
}

# Chiavi di unseal ancora nel file (primo avvio o vecchia installazione): le mostro UNA volta,
# tu le salvi in luoghi diversi (password manager, USB, carta) e poi le tolgo dal file.
if "$PY" -c "import json,sys; sys.exit(0 if json.load(open('.secrets/vault-init.json')).get('unseal_keys_b64') else 1)"; then
  echo
  echo "=== CHIAVI DI UNSEAL (servono 2 su 3): salvale in posti DIVERSI ==="
  "$PY" -c "import json; [print(i+1, k) for i,k in enumerate(json.load(open('.secrets/vault-init.json'))['unseal_keys_b64'])]" | tr -d '\r'
  echo "==================================================================="
  read -r -p "Le hai salvate altrove? Le tolgo da .secrets/vault-init.json (scrivi si) " A
  if [[ "$A" == "si" ]]; then
    "$PY" - <<'PY'
import json
p='.secrets/vault-init.json'
d=json.load(open(p)); d.pop('unseal_keys_b64',None); d.pop('unseal_keys_hex',None)
json.dump(d,open(p,'w'),indent=2)
PY
    echo "Chiavi rimosse dal file."
  else
    echo "ATTENZIONE: le chiavi restano nel file (limite di laboratorio)."
  fi
  clear 2>/dev/null || true
fi

# Unseal: le chiavi si digitano/incollano da tastiera (non compaiono a schermo ne' nella history).
# 'vault operator unseal' non legge da pipe (serve un terminale): la chiave va come argomento.
if [[ "$(vstatus | jget sealed)" == "true" ]]; then
  echo "Vault sigillato: servono 2 chiavi di unseal."
  for n in 1 2; do
    read -r -s -p "Chiave di unseal $n/2: " K; echo
    V operator unseal "$K" >/dev/null || { unset K; echo "ERRORE: chiave non accettata"; exit 1; }
    unset K
  done
  [[ "$(vstatus | jget sealed)" == "false" ]] || { echo "ERRORE: Vault ancora sigillato"; exit 1; }
  echo "Vault sbloccato."
fi

export VAULT_TOKEN
VAULT_TOKEN="$(jfile "d.get('root_token','')")"

# Root token gia' revocato (12_revoke_root.sh): Vault e' sbloccato, la configurazione resta com'e'.
if [[ -z "$VAULT_TOKEN" ]] || ! V token lookup >/dev/null 2>&1; then
  echo "Root token revocato o assente: eseguito solo l'unseal. Vault pronto."
  exit 0
fi

V audit enable file file_path=/vault/logs/audit.log 2>/dev/null || true
V secrets enable -path=secret -version=2 kv 2>/dev/null || true

# Policy a privilegio minimo: l'app puo' solo LEGGERE secret/gym/app
V policy write gym-app - <<'POLICY'
path "secret/data/gym/app" {
  capabilities = ["read"]
}
POLICY

V auth enable approle 2>/dev/null || true
V write auth/approle/role/gym-app \
  token_policies=gym-app token_ttl=15m token_max_ttl=1h \
  secret_id_ttl=720h secret_id_num_uses=0 >/dev/null

V read -field=role_id auth/approle/role/gym-app/role-id | tr -d '\r' > .secrets/vault_role_id
V write -f -field=secret_id auth/approle/role/gym-app/secret-id | tr -d '\r' > .secrets/vault_secret_id

# --- Identita' per la rotazione: puo' SOLO gestire i secret_id di gym-app ---------------
# (il percorso con * copre secret-id, secret-id-accessor/lookup e secret-id-accessor/destroy
#  del solo ruolo gym-app: niente lettura dei segreti, niente modifica delle policy)
V policy write gym-rotate - <<'POLICY'
path "auth/approle/role/gym-app/secret-id*" {
  capabilities = ["update", "list"]
}
POLICY

V write auth/approle/role/gym-rotate \
  token_policies=gym-rotate token_ttl=5m token_max_ttl=10m \
  secret_id_ttl=0 secret_id_num_uses=0 >/dev/null

V read -field=role_id auth/approle/role/gym-rotate/role-id | tr -d '\r' > .secrets/vault_rotate_role_id
# il secret_id di rotazione si crea una sola volta (se esiste gia' non si tocca)
if [[ ! -s .secrets/vault_rotate_secret_id ]]; then
  V write -f -field=secret_id auth/approle/role/gym-rotate/secret-id | tr -d '\r' > .secrets/vault_rotate_secret_id
fi

# Segreti applicativi (passati via stdin, mai sulla riga di comando).
# Se esistono gia' non si toccano: cosi' la secret key di Flask resta stabile ai riavvii.
if V kv get -mount=secret gym/app >/dev/null 2>&1; then
  echo "Segreti gym/app gia' presenti in Vault: invariati."
else
  "$PY" - <<PY | V kv put -mount=secret gym/app - >/dev/null
import json
print(json.dumps({
  "secret_key": "$(openssl rand -hex 32)",
  "oidc_client_secret": open(".secrets/oidc_client_secret").read().strip(),
  "db_user": "gym_app",
  "db_password": "${GYM_APP_DB_PASSWORD}",
}))
PY
  echo "Segreti gym/app caricati in Vault."
fi

echo "Vault pronto. File per l'app: .secrets/vault_role_id e .secrets/vault_secret_id"
echo "File per la rotazione: .secrets/vault_rotate_role_id e .secrets/vault_rotate_secret_id"
echo "Chiavi di unseal: solo nei tuoi supporti (non in .secrets). Poi, se vuoi, ./scripts/12_revoke_root.sh"