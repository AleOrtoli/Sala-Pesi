#!/usr/bin/env bash
# Emette SOLO il certificato client con cui Flask si autentica a OPA (mTLS).
# Non tocca la PKI esistente: usa la Intermediate CA gia' presente e non rigenera nulla.
#
# Uscite:
#   keys/opa-client.key            chiave privata (permessi ristretti, mai in git)
#   certs/opa-client.crt           certificato (CN gym-opa-client, EKU clientAuth, 397 giorni)
#   certs/opa-client-fullchain.crt certificato + intermedia: quello che Flask presenta a OPA
#
# Uso:  ./scripts/15_issue_opa_client.sh
# Ripetibile: se il certificato esiste e non scade entro 30 giorni non fa nulla.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
umask 077

NAME=opa-client
CN=gym-opa-client
CERTS=certs
KEYS=keys
WORK=.pki_work_opa

for f in "$CERTS/intermediate-ca.crt" "$KEYS/intermediate-ca.key"; do
  [[ -s "$f" ]] || { echo "ERRORE: manca $f (la PKI va creata prima con 01_gen_certs.sh)"; exit 1; }
done

if [[ -s "$CERTS/$NAME.crt" && -s "$KEYS/$NAME.key" ]] \
   && openssl x509 -in "$CERTS/$NAME.crt" -noout -checkend $((30*86400)) >/dev/null 2>&1; then
  echo "Certificato $NAME presente e valido per piu' di 30 giorni: nulla da fare."
  exit 0
fi

mkdir -p "$WORK"; trap 'rm -rf "$WORK"' EXIT

echo "Emetto il certificato client di Flask per OPA (RSA 2048)..."
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$KEYS/$NAME.key" 2>/dev/null
openssl req -new -key "$KEYS/$NAME.key" -sha256 -subj "/O=Gym Lab/CN=$CN" -out "$WORK/$NAME.csr"
cat > "$WORK/$NAME.ext" <<EXT
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:$CN
EXT
openssl x509 -req -in "$WORK/$NAME.csr" -CA "$CERTS/intermediate-ca.crt" -CAkey "$KEYS/intermediate-ca.key" \
  -set_serial "0x$(openssl rand -hex 15)" -days 397 -sha256 -extfile "$WORK/$NAME.ext" \
  -out "$CERTS/$NAME.crt" 2>/dev/null
cat "$CERTS/$NAME.crt" "$CERTS/intermediate-ca.crt" > "$CERTS/$NAME-fullchain.crt"

# Verifiche: catena e coppia chiave/certificato
openssl verify -CAfile "$CERTS/ca-chain.crt" "$CERTS/$NAME.crt" >/dev/null 2>&1 \
  && echo "  OK  catena (ca-chain.crt)" || { echo "  KO  catena"; exit 1; }
a="$(openssl x509 -in "$CERTS/$NAME.crt" -noout -pubkey | openssl sha256 | awk '{print $NF}')"
b="$(openssl pkey -in "$KEYS/$NAME.key" -pubout | openssl sha256 | awk '{print $NF}')"
[[ "$a" == "$b" ]] && echo "  OK  chiave <-> certificato" || { echo "  KO  chiave <-> certificato"; exit 1; }
openssl x509 -in "$CERTS/$NAME.crt" -noout -subject -enddate

# Permessi come per le altre chiavi: solo proprietario/amministratori (su Windows: ACL NTFS)
chmod 600 "$KEYS/$NAME.key"
if command -v icacls >/dev/null 2>&1; then
  w="$(cygpath -w "$KEYS/$NAME.key")"
  icacls "$w" /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" "${USERNAME}:F" >/dev/null \
    && echo "  OK  ACL Windows su $KEYS/$NAME.key" || echo "  ATTENZIONE: controlla le ACL con  icacls $KEYS/$NAME.key"
fi
echo "Fatto. La chiave resta in keys/ (non copiarla altrove, non committarla)."