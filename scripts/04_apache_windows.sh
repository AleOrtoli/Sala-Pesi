#!/usr/bin/env bash
# Copia in Apache (Windows) SOLO chiavi e certificati. I file di configurazione si modificano a mano.
# Uso (Git Bash, meglio "Esegui come amministratore" se la cartella di Apache e' protetta):
#   ./scripts/04_apache_windows.sh                       # cerca Apache nelle cartelle usuali
#   APACHE_DIR=/c/xampp/apache ./scripts/04_apache_windows.sh
# Ripetibile: sovrascrive i file con la versione corrente di certs/ e keys/.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

APACHE_DIR="${APACHE_DIR:-}"
if [[ -z "$APACHE_DIR" ]]; then
  shopt -s nullglob
  for d in /c/Apache24 /c/Apache2* /c/xampp/apache "/c/Program Files/Apache"* "/c/Program Files/Apache Software Foundation/"*; do
    if [[ -f "$d/conf/httpd.conf" ]]; then APACHE_DIR="$d"; break; fi
  done
  shopt -u nullglob
fi
if [[ -z "$APACHE_DIR" || ! -f "$APACHE_DIR/conf/httpd.conf" ]]; then
  echo "ERRORE: Apache non trovato. Indica la cartella (quella con conf/httpd.conf):"
  echo "        APACHE_DIR=/c/percorso/apache ./scripts/04_apache_windows.sh"
  exit 1
fi
for f in certs/apache-fullchain.crt keys/apache.key certs/ca-chain.crt keys/apache-client-bundle.pem; do
  [[ -f "$f" ]] || { echo "ERRORE: $f mancante: esegui prima scripts/01_gen_certs.sh"; exit 1; }
done
echo "Apache trovato in: $APACHE_DIR"

mkdir -p "$APACHE_DIR/conf/ssl"
# Certificato del server (foglia + intermedia) e chiave: nei file apache.crt / apache.key
cp certs/apache-fullchain.crt "$APACHE_DIR/conf/ssl/apache.crt"
cp keys/apache.key            "$APACHE_DIR/conf/ssl/apache.key"
# mTLS verso Flask: catena della CA (per verificare Flask) e certificato client di Apache
# (apache-client.pem = chiave + certificato, nessun altro certificato)
cp certs/ca-chain.crt                "$APACHE_DIR/conf/ssl/ca-chain.crt"
cp keys/apache-client-bundle.pem     "$APACHE_DIR/conf/ssl/apache-client.pem"

ls -l "$APACHE_DIR/conf/ssl"
cat <<EOT

Fatto: copiati solo chiavi e certificati in $APACHE_DIR/conf/ssl.
La configurazione resta a mano; i percorsi da usare sono:
  SSLCertificateFile             "\${SRVROOT}/conf/ssl/apache.crt"
  SSLCertificateKeyFile          "\${SRVROOT}/conf/ssl/apache.key"
  SSLProxyCACertificateFile      "\${SRVROOT}/conf/ssl/ca-chain.crt"
  SSLProxyMachineCertificateFile "\${SRVROOT}/conf/ssl/apache-client.pem"
Ricorda: apache.key e apache-client.pem contengono chiavi private; non allargare i permessi della cartella.
Poi riavvia Apache e, per il browser, installa la root come amministratore:
  certutil -addstore -f Root certs\\root-ca.crt
EOT