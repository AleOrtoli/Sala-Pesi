#!/usr/bin/env bash
# Crea la PKI di laboratorio con una catena di fiducia a tre livelli:
#
#   Root CA          RSA 4096   autofirmata        (10 anni, pathlen 1)
#     └─ Intermediate CA  RSA 3072   firmata dalla Root  (5 anni,  pathlen 0)
#          ├─ keycloak   RSA 2048   (397 giorni)
#          ├─ vault      RSA 2048
#          ├─ postgres   RSA 2048
#          ├─ opa        RSA 2048   (motore delle policy ABAC)
#          ├─ apache     RSA 2048
#          ├─ flask      RSA 2048   (server TLS di Flask, mTLS)
#          └─ apache-client RSA 2048 (client TLS di Apache verso Flask, mTLS)
#
# Uscite:
#   certs/   SOLO certificati (pubblici):
#              root-ca.crt, intermediate-ca.crt,
#              ca-chain.crt          = intermedia + root  -> trust store di TUTTI i client
#              <entita>.crt          = certificato foglia
#              <entita>-fullchain.crt = foglia + intermedia -> quello che i server presentano
#   keys/    TUTTO il materiale con chiavi, permessi solo amministratore/proprietario:
#              <nome>.key (privata)  <nome>.pub (pubblica)
#              root-ca.p12, intermediate-ca.p12  (backup cifrato delle sole CA, con password)
#   .secrets/p12_password   password dei 2 file .p12 delle CA (o la tua, con P12_PASSWORD=...)
#
# Uso:  ./scripts/01_gen_certs.sh                      (host = localhost)
#       GYM_HOST=gym.lab ./scripts/01_gen_certs.sh     (altro nome DNS o IP)
#       GYM_HOST=gym.lab GYM_IP=192.168.0.239 ./scripts/01_gen_certs.sh   (facoltativo: IP nei SAN; sconsigliato, dipende dalla rete)
# Se cambi GYM_HOST su una PKI gia' creata, le foglie di Apache e Keycloak il cui SAN non
# contiene piu' il nome richiesto vengono rigenerate (vecchie in certs/old_<data>/). Le CA restano.
#       P12_PASSWORD='la-mia-password' ./scripts/01_gen_certs.sh
# Ripetibile: non rigenera chiavi e certificati gia' esistenti.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash: non trasformare /O=... o /inheritance in percorsi Windows
cd "$(dirname "$0")/.."
umask 077

GYM_HOST="${GYM_HOST:-localhost}"
GYM_IP="${GYM_IP:-}"          # opzionale: IP aggiunto ai SAN
CERTS=certs
KEYS=keys
WORK=.pki_work
ENTITIES=(keycloak vault postgres apache opa flask apache-client)
ALL_KEYS=(root-ca intermediate-ca "${ENTITIES[@]}")

# --- 0) Controlli iniziali ---------------------------------------------------
if [[ -f "$CERTS/ca.crt" && ! -f "$CERTS/root-ca.crt" ]]; then
  echo "ERRORE: in certs/ c'e' la vecchia CA piatta (ca.crt) con le sue chiavi in chiaro."
  echo "        Cancella la vecchia cartella (laboratorio) e rilancia:  rm -rf certs"
  exit 1
fi

# Subject Alternative Name dell'host scelto (IP o DNS); localhost e' sempre incluso
if [[ "$GYM_HOST" =~ ^[0-9.]+$ ]]; then HOST_SAN="IP:${GYM_HOST}"
elif [[ "$GYM_HOST" == "localhost" ]]; then HOST_SAN=""
else HOST_SAN="DNS:${GYM_HOST}"; fi
[[ -n "$GYM_IP" ]] && HOST_SAN="${HOST_SAN:+$HOST_SAN,}IP:${GYM_IP}"
san() { if [[ -n "$HOST_SAN" ]]; then echo "${HOST_SAN},$1"; else echo "$1"; fi; }

mkdir -p "$CERTS" "$KEYS" "$WORK" .secrets
chmod 700 "$KEYS" "$WORK" .secrets
trap 'rm -rf "$WORK"' EXIT

# Password dei .p12: variabile d'ambiente > file esistente > casuale (salvata in .secrets/)
if [[ -n "${P12_PASSWORD:-}" ]]; then
  P12PASS="$P12_PASSWORD"
elif [[ -s .secrets/p12_password ]]; then
  P12PASS="$(tr -d '\r\n' < .secrets/p12_password)"
else
  P12PASS="$(openssl rand -base64 24 | tr -d '=+/\n')"
  printf '%s' "$P12PASS" > .secrets/p12_password
fi
export P12PASS

# --- 1) Funzioni -------------------------------------------------------------
genkey() {  # genkey <bit> <nome>: chiave RSA PKCS#8, nasce direttamente in keys/
  local out="$KEYS/$2.key"
  [[ -s "$out" ]] && return 0
  openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:$1" -out "$out" 2>/dev/null
  [[ -s "$out" ]] || { echo "ERRORE: generazione chiave $2 fallita"; exit 1; }
}

serial() { echo "0x$(openssl rand -hex 15)"; }   # seriali casuali: nessun file .srl

sign() {  # sign <csr> <ca.crt> <ca.key> <giorni> <extfile> <out.crt>
  openssl x509 -req -in "$1" -CA "$2" -CAkey "$3" -set_serial "$(serial)" \
    -days "$4" -sha256 -extfile "$5" -out "$6" 2>/dev/null
}

# --- 2) Root CA (RSA 4096, autofirmata) ---------------------------------------
if [[ ! -s "$CERTS/root-ca.crt" ]]; then
  echo "Creo la Root CA (RSA 4096)..."
  genkey 4096 root-ca
  cat > "$WORK/root.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_root
prompt = no
[dn]
O  = Gym Lab
CN = Gym Lab Root CA
[v3_root]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF
  openssl req -x509 -new -key "$KEYS/root-ca.key" -sha256 -days 3650 \
    -config "$WORK/root.cnf" -out "$CERTS/root-ca.crt"
fi

# --- 3) Intermediate CA (RSA 3072, firmata dalla Root) ------------------------
if [[ ! -s "$CERTS/intermediate-ca.crt" ]]; then
  echo "Creo la Intermediate CA (RSA 3072)..."
  genkey 3072 intermediate-ca
  openssl req -new -key "$KEYS/intermediate-ca.key" -sha256 \
    -subj "/O=Gym Lab/CN=Gym Lab Intermediate CA" -out "$WORK/intermediate.csr"
  cat > "$WORK/intermediate.ext" <<'EOF'
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
  sign "$WORK/intermediate.csr" "$CERTS/root-ca.crt" "$KEYS/root-ca.key" 1825 \
       "$WORK/intermediate.ext" "$CERTS/intermediate-ca.crt"
fi

# --- 4) Certificati delle entita' (RSA 2048, firmati dalla Intermediate) -------
san_ok() {  # san_ok <cert> <SAN richiesti "DNS:a,IP:b">: tutti presenti nel certificato?
  local have want w
  have="$(openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | tr -d ' \r')"
  IFS=',' read -ra want <<< "$2"
  for w in "${want[@]}"; do
    [[ "$w" == IP:* ]] && w="IPAddress:${w#IP:}"
    [[ "$have" == *"$w"* ]] || return 1
  done
}
issue() {  # issue <nome> <CN> <SAN> [EKU: serverAuth (default) | clientAuth]
  local name="$1" cn="$2" sans="$3" eku="${4:-serverAuth}"
  if [[ -s "$CERTS/$name.crt" && -s "$KEYS/$name.key" ]]; then
    # foglie dipendenti dall'host: se manca un SAN richiesto, rigenera (le altre restano)
    if [[ "$name" == "apache" || "$name" == "keycloak" || "$name" == "flask" ]] && ! san_ok "$CERTS/$name.crt" "$sans"; then
      local old="$CERTS/old_$(date +%Y%m%d_%H%M%S)"
      mkdir -p "$old"
      mv "$CERTS/$name.crt" "$CERTS/$name-fullchain.crt" "$old/" 2>/dev/null || true
      mv "$KEYS/$name.key" "$old/$name.key.old" 2>/dev/null || true
      echo "SAN di $name non aggiornati: rigenero (vecchi file in $old)."
    else
      return 0
    fi
  fi
  echo "Creo il certificato di $name (RSA 2048)..."
  genkey 2048 "$name"
  openssl req -new -key "$KEYS/$name.key" -sha256 \
    -subj "/O=Gym Lab/CN=$cn" -out "$WORK/$name.csr"
  cat > "$WORK/$name.ext" <<EOF
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = $eku
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = $sans
EOF
  sign "$WORK/$name.csr" "$CERTS/intermediate-ca.crt" "$KEYS/intermediate-ca.key" 397 \
       "$WORK/$name.ext" "$CERTS/$name.crt"
}

issue keycloak "keycloak"      "$(san 'DNS:localhost,DNS:keycloak,IP:127.0.0.1')"
issue vault    "vault"         "DNS:localhost,DNS:vault,IP:127.0.0.1,IP:172.28.20.10"
issue postgres "postgres"      "DNS:localhost,DNS:postgres,IP:127.0.0.1"
issue opa      "opa"           "DNS:localhost,DNS:opa,IP:127.0.0.1"
issue apache   "${GYM_HOST}"   "$(san 'DNS:localhost,IP:127.0.0.1')"
# mTLS tra Apache (reverse proxy) e Flask, sulla stessa macchina:
issue flask         "flask"         "$(san 'DNS:localhost,IP:127.0.0.1')"             # certificato SERVER di Flask (con ProxyPreserveHost On Apache verifica il nome GYM_HOST)
issue apache-client "apache-proxy"  "DNS:apache-proxy"        clientAuth     # certificato CLIENT che Apache presenta a Flask

# --- 5) File di catena (sempre rigenerati) -------------------------------------
# ca-chain.crt: trust store dei CLIENT (intermedia + root). Le entita' lo usano per
#               validare direttamente l'intera catena.
cat "$CERTS/intermediate-ca.crt" "$CERTS/root-ca.crt" > "$CERTS/ca-chain.crt"
# <entita>-fullchain.crt: cio' che il SERVER presenta (foglia + intermedia, senza root).
for n in "${ENTITIES[@]}"; do
  cat "$CERTS/$n.crt" "$CERTS/intermediate-ca.crt" > "$CERTS/$n-fullchain.crt"
done

# --- 6) Chiavi pubbliche e file .p12 in keys/ ----------------------------------
for n in "${ALL_KEYS[@]}"; do
  openssl pkey -in "$KEYS/$n.key" -pubout -out "$KEYS/$n.pub"
done
# Bundle PEM del client Apache (SOLO chiave + certificato) per SSLProxyMachineCertificateFile: resta in keys/.
# Niente intermedia nel file: Apache vuole coppie chiave/certificato, un certificato senza chiave blocca l'avvio.
cat "$KEYS/apache-client.key" "$CERTS/apache-client.crt" > "$KEYS/apache-client-bundle.pem"
# .p12 = chiave privata + certificato (+ catena), cifrato con password.
# Solo per le CA (backup da portare offline). I servizi usano i PEM: nessun .p12 per loro.
openssl pkcs12 -export -name root-ca -inkey "$KEYS/root-ca.key" -in "$CERTS/root-ca.crt" \
  -out "$KEYS/root-ca.p12" -passout env:P12PASS
openssl pkcs12 -export -name intermediate-ca -inkey "$KEYS/intermediate-ca.key" \
  -in "$CERTS/intermediate-ca.crt" -certfile "$CERTS/root-ca.crt" \
  -out "$KEYS/intermediate-ca.p12" -passout env:P12PASS

# --- 7) Isolamento: in certs/ devono restare solo certificati -------------------
shopt -s nullglob
for f in "$CERTS"/*.key "$CERTS"/*.pub "$CERTS"/*.p12 "$CERTS"/*.csr "$CERTS"/*.srl "$CERTS"/*.ext; do
  case "$f" in
    *.key|*.pub|*.p12) mv -f "$f" "$KEYS/" ;;
    *) rm -f "$f" ;;
  esac
done
shopt -u nullglob

# --- 8) Permessi ristretti (proprietario/amministratori) -------------------------
restrict_dir() {
  local d="$1"
  chmod 700 "$d"
  find "$d" -type f -exec chmod 600 {} +
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)   # Windows: chmod non basta, servono le ACL NTFS
      if command -v icacls >/dev/null 2>&1; then
        local w; w="$(cygpath -w "$d")"
        # SID noti (indipendenti dalla lingua): S-1-5-32-544 = Administrators, S-1-5-18 = SYSTEM
        if icacls "$w" /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "${USERNAME}:(OI)(CI)F" >/dev/null \
           && icacls "${w}\\*" /inheritance:r /grant:r "*S-1-5-32-544:F" "*S-1-5-18:F" "${USERNAME}:F" >/dev/null; then
          echo "ACL Windows ristrette su $d (Administrators, SYSTEM, $USERNAME)"
        else
          echo "ATTENZIONE: non sono riuscito a impostare le ACL su $d: controlla con  icacls $d"
        fi
      fi ;;
  esac
}
restrict_dir "$KEYS"
restrict_dir .secrets

# --- 9) Verifica della catena -----------------------------------------------------
fail=0
bits() { openssl x509 -in "$1" -noout -text | sed -n 's/.*Public-Key: (\([0-9]*\) bit).*/\1/p' | head -1; }
cn()   { openssl x509 -in "$1" -noout -subject -nameopt multiline | sed -n 's/^ *commonName *= //p'; }
iss()  { openssl x509 -in "$1" -noout -issuer  -nameopt multiline | sed -n 's/^ *commonName *= //p'; }
exp()  { openssl x509 -in "$1" -noout -enddate | cut -d= -f2; }
pubhash() { openssl sha256 | awk '{print $NF}'; }

echo
echo "Verifica della catena:"
printf '  %-16s %-5s %-26s %-26s %s\n' "certificato" "bit" "soggetto" "emesso da" "scade"
for n in root-ca intermediate-ca "${ENTITIES[@]}"; do
  printf '  %-16s %-5s %-26s %-26s %s\n' "$n" "$(bits "$CERTS/$n.crt")" "$(cn "$CERTS/$n.crt")" "$(iss "$CERTS/$n.crt")" "$(exp "$CERTS/$n.crt")"
done
openssl verify -CAfile "$CERTS/root-ca.crt" "$CERTS/intermediate-ca.crt" >/dev/null 2>&1 \
  && echo "  OK  intermedia -> root" || { echo "  KO  intermedia -> root"; fail=1; }
for n in "${ENTITIES[@]}"; do
  # come un client che ha solo ca-chain.crt
  openssl verify -CAfile "$CERTS/ca-chain.crt" "$CERTS/$n.crt" >/dev/null 2>&1 \
    && ok1=OK || { ok1=KO; fail=1; }
  # come un client che ha solo la root e riceve la fullchain dal server
  openssl verify -CAfile "$CERTS/root-ca.crt" -untrusted "$CERTS/intermediate-ca.crt" "$CERTS/$n.crt" >/dev/null 2>&1 \
    && ok2=OK || { ok2=KO; fail=1; }
  a="$(openssl x509 -in "$CERTS/$n.crt" -noout -pubkey | pubhash)"
  b="$(openssl pkey -in "$KEYS/$n.key" -pubout | pubhash)"
  [[ "$a" == "$b" ]] && ok3=OK || { ok3=KO; fail=1; }
  printf '  %-9s catena(ca-chain) %s | catena(root+fullchain) %s | chiave<->cert %s\n' "$n" "$ok1" "$ok2" "$ok3"
done
[[ $fail -eq 0 ]] || { echo "ERRORE: verifica fallita"; exit 1; }

echo
echo "certs/ (solo certificati):"; ls -1 "$CERTS" | sed 's/^/  /'
echo "keys/  (chiavi private/pubbliche e .p12 delle sole CA, accesso ristretto):"; ls -1 "$KEYS" | sed 's/^/  /'
echo
echo "Password dei .p12 delle CA: .secrets/p12_password  (oppure quella passata in P12_PASSWORD)"
echo "Fiducia sul PC/browser: importa SOLO certs/root-ca.crt (vedi README)."