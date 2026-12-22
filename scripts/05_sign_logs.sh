#!/usr/bin/env bash
# Rende i log a prova di manomissione: snapshot + catena di hash firmata (RSA).
#   ./scripts/05_sign_logs.sh sign     raccoglie i log, li impacchetta, concatena l'hash al precedente e firma
#   ./scripts/05_sign_logs.sh verify   controlla file, catena e firme di tutte le registrazioni (anche archiviate)
#   ./scripts/05_sign_logs.sh archive  retention: le registrazioni oltre LOG_RETENTION_DAYS vanno in logaudit/archive/
# Log raccolti: Apache (access/error, piu' access in CEF e controllo a soglie), Keycloak, audit di Vault, decision log di OPA, audit di PostgreSQL (pgaudit), controllo runtime dei container.
# Ogni file dello snapshot (.log, .csv, .cef) e' nel MANIFEST firmato.
# Non cifra i log: garantisce che ogni modifica, cancellazione o riordino venga RILEVATO.
# Per l'inalterabilita' reale copia anche logaudit/ su un altro computer o su un syslog remoto.
#
# Variabili opzionali:
#   APACHE_LOG_DIR   cartella log di Apache (default: cerca in /c/xampp/apache/logs, /c/Apache24/logs)
#   APACHE_LOG_KEEP  quanti file per tipo copiare (default 2: il corrente e il precedente)
#   LOG_SIGN_KEY     chiave privata di firma  (default keys/log-signer.key, creata se manca)
#   LOG_SIGN_PUB     chiave pubblica di verifica (default certs/log-signer.pub)
#   AUDIT_DIR        destinazione (default logaudit)
#   LOG_RETENTION_DAYS  giorni di log tenuti in chiaro e subito consultabili (default 30); le registrazioni
#                    piu' vecchie diventano logaudit/archive/<data>.tar.gz (permessi 600, mai cancellate)
#   EXPORT_DIR       copia esterna al progetto, aggiornata a ogni 'sign'
#                    (default /c/Users/aless/OneDrive/Desktop/Progetto_SS; vuota = nessuna copia)
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

KEY="${LOG_SIGN_KEY:-keys/log-signer.key}"
PUB="${LOG_SIGN_PUB:-certs/log-signer.pub}"
OUT="${AUDIT_DIR:-logaudit}"
EXPORT="${EXPORT_DIR-/c/Users/aless/OneDrive/Desktop/Progetto_SS}"
RETENTION_DAYS="${LOG_RETENTION_DAYS:-30}"
ZERO=$(printf '0%.0s' $(seq 1 64))
MODE="${1:-}"

sha() { sha256sum "$1" | cut -d' ' -f1; }
shs() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }

ensure_keys() {
  [[ -f "$KEY" && -f "$PUB" ]] && return 0
  # Chiave privata presente ma pubblica sparita (es. cartella certs/ rigenerata): si ricava la pubblica, NON si crea una chiave nuova.
  if [[ -f "$KEY" ]]; then
    mkdir -p "$(dirname "$PUB")"
    openssl rsa -in "$KEY" -pubout -out "$PUB" 2>/dev/null
    echo "Chiave pubblica di verifica ricreata da $KEY"
    return 0
  fi
  # Esistono gia' registrazioni firmate ma manca la chiave privata: una chiave nuova invaliderebbe tutta la catena.
  if [[ -s "$OUT/chain.log" && "${FORCE_NEW_KEY:-0}" != "1" ]]; then
    echo "ERRORE: manca $KEY ma $OUT/chain.log contiene registrazioni firmate con la vecchia chiave."
    echo "  Ripristina la chiave (es. cronologia versioni di OneDrive) oppure sposta logaudit/ in un'altra cartella"
    echo "  e rilancia con FORCE_NEW_KEY=1 per iniziare una catena nuova."
    exit 1
  fi
  mkdir -p "$(dirname "$KEY")" "$(dirname "$PUB")"
  chmod 700 "$(dirname "$KEY")" 2>/dev/null || true
  echo "Creo la coppia di chiavi di firma dei log: $KEY / $PUB"
  openssl genrsa -out "$KEY" 3072 2>/dev/null
  chmod 600 "$KEY" 2>/dev/null || true
  openssl rsa -in "$KEY" -pubout -out "$PUB" 2>/dev/null
}

find_apache_logs() {
  if [[ -n "${APACHE_LOG_DIR:-}" ]]; then echo "$APACHE_LOG_DIR"; return; fi
  for d in /c/xampp/apache/logs /c/Apache24/logs /var/log/apache2 /var/log/httpd; do
    [[ -d "$d" ]] && { echo "$d"; return; }
  done
}

# Con rotatelogs i file di Apache si chiamano access.AAAA-MM-GG.log, error.AAAA-MM-GG.log e
# ssl_request.AAAA-MM-GG.log (rotazione settimanale). Si copiano gli ultimi APACHE_LOG_KEEP di ogni
# tipo: il file corrente e il precedente, cosi' la coda del file ruotato tra due snapshot non si perde.
# I nomi con data si ordinano come il tempo. Si copiano anche i vecchi gym_*.log e ssl_request.log, se ci sono.
copy_apache_logs() {
  local d="$1" dest="$2" keep="${APACHE_LOG_KEEP:-2}" kind f start
  local -a files
  shopt -s nullglob
  for kind in access error ssl_request; do
    files=("$d/$kind".*.log)
    start=$(( ${#files[@]} > keep ? ${#files[@]} - keep : 0 ))
    for f in "${files[@]:$start}"; do
      cp "$f" "$dest/apache_$(basename "$f")" && n=$((n+1))
    done
  done
  for f in gym_access.log gym_error.log ssl_request.log; do
    [[ -f "$d/$f" ]] && cp "$d/$f" "$dest/apache_$f" && n=$((n+1))
  done
  shopt -u nullglob
}

collect() {
  local dest="$1" n=0 d f
  d="$(find_apache_logs || true)"
  if [[ -n "$d" ]]; then
    copy_apache_logs "$d" "$dest"
    # CEF: stessi eventi di Apache in formato standard per i sistemi di gestione dei log; entra nello snapshot firmato
    if ls "$dest"/apache_access.*.log >/dev/null 2>&1; then
      bash scripts/09_export_cef.sh "$dest/apache_access.cef" "$dest"/apache_access.*.log || echo "  (CEF: conversione non riuscita)"
      # Monitoraggio: soglie su accessi negati, errori 5xx, picchi di richieste; l'esito entra nello snapshot firmato
      if [[ -s "$dest/apache_access.cef" ]]; then
        bash scripts/10_monitor_apache.sh "$dest/apache_access.cef" > "$dest/apache_monitor.log" 2>&1 \
          && echo "  (Monitoraggio Apache: nessun allarme)" || echo "  (Monitoraggio Apache: ALLARMI o errore, vedi apache_monitor.log)"
      fi
    fi
    [[ $n -gt 0 ]] || echo "  (Apache: nessun file access/error/ssl_request in $d)"
  else
    echo "  (Apache: cartella log non trovata, imposta APACHE_LOG_DIR)"
  fi
  if command -v docker >/dev/null 2>&1; then
    docker compose logs --no-color keycloak > "$dest/keycloak.log" 2>/dev/null && n=$((n+1)) || echo "  (Keycloak: log non disponibili)"
    docker compose exec -T vault cat /vault/logs/audit.log > "$dest/vault_audit.log" 2>/dev/null && n=$((n+1)) || echo "  (Vault: audit.log non disponibile, Vault e' sbloccato?)"
    # OPA: i decision log (una riga JSON per decisione, con decision_id) vanno sulla console del container
    docker compose logs --no-color opa > "$dest/opa_decisions.log" 2>/dev/null && n=$((n+1)) || echo "  (OPA: log non disponibili, il container opa e' avviato?)"
    # PostgreSQL: audit di pgaudit (CSV). Solo gli ultimi 2 file (il corrente e il precedente), come per Apache
    docker compose exec -T postgres sh -c 'cat $(ls -t /var/log/postgres/*.csv | head -2)' > "$dest/postgres_audit.csv" 2>/dev/null && n=$((n+1)) || echo "  (PostgreSQL: log non disponibili)"
    # Runtime: controllo della baseline dei container (06_check_runtime.sh); il risultato entra nello snapshot firmato
    bash scripts/06_check_runtime.sh > "$dest/runtime_check.log" 2>&1 && n=$((n+1)) || { n=$((n+1)); echo "  (Runtime: deviazioni dalla baseline, vedi runtime_check.log)"; }
  else
    echo "  (docker non trovato: salto Keycloak, Vault, OPA e PostgreSQL)"
  fi
  [[ $n -gt 0 ]] || { echo "ERRORE: nessun log raccolto."; rm -rf "$dest"; exit 1; }
}

# Copia l'INTERA cartella logaudit/ (tutte le registrazioni, chain.head, chain.log)
# e la chiave PUBBLICA fuori dal progetto. La chiave privata NON viene mai copiata.
export_copy() {
  [[ -n "$EXPORT" ]] || { echo "Copia esterna disattivata (EXPORT_DIR vuota)."; return 0; }
  if mkdir -p "$EXPORT/logaudit" && cp -a "$OUT/." "$EXPORT/logaudit/" && cp "$PUB" "$EXPORT/"; then
    echo "Copia esterna aggiornata: $EXPORT/logaudit (+ $(basename "$PUB"))"
  else
    echo "ATTENZIONE: copia esterna in $EXPORT NON riuscita; la registrazione locale e' valida." >&2
    return 1
  fi
}

# Retention: le registrazioni degli ultimi RETENTION_DAYS giorni restano consultabili in logaudit/<data>/.
# Le piu' vecchie si comprimono in logaudit/archive/<data>.tar.gz (permessi 600) e non si cancellano mai:
# la catena di hash le richiede, e 'verify' le controlla estraendole in una cartella temporanea.
do_archive() {
  local cutoff dir ts n=0
  cutoff="$(date -u -d "-${RETENTION_DAYS} days" +%Y%m%dT%H%M%SZ)"
  mkdir -p "$OUT/archive"
  for dir in "$OUT"/2*T*Z; do
    [[ -d "$dir" ]] || continue
    ts="$(basename "$dir")"
    if [[ "$ts" < "$cutoff" ]]; then
      tar czf "$OUT/archive/$ts.tar.gz" -C "$OUT" "$ts" && rm -rf "$dir" && chmod 600 "$OUT/archive/$ts.tar.gz" 2>/dev/null || true
      n=$((n+1))
    fi
  done
  echo "Retention ${RETENTION_DAYS} giorni: $n registrazioni archiviate in $OUT/archive/"
}

do_sign() {
  ensure_keys
  mkdir -p "$OUT"
  local ts dir prev manifest_hash entry_hash
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  dir="$OUT/$ts"
  mkdir -p "$dir"
  echo "Raccolgo i log in $dir"
  collect "$dir"
  # MANIFEST: hash di OGNI file dello snapshot (.log, .csv, .cef), cosi' tutti entrano nella firma
  ( cd "$dir" && for f in *.log *.csv *.cef; do if [[ -f "$f" ]]; then echo "$(sha "$f")  $f"; fi; done > MANIFEST )
  prev="$ZERO"
  [[ -f "$OUT/chain.head" ]] && prev="$(cat "$OUT/chain.head")"
  manifest_hash="$(sha "$dir/MANIFEST")"
  entry_hash="$(shs "${prev}${manifest_hash}")"
  printf 'prev=%s\nmanifest=%s\nentry=%s\n' "$prev" "$manifest_hash" "$entry_hash" > "$dir/ENTRY"
  openssl dgst -sha256 -sign "$KEY" -out "$dir/ENTRY.sig" "$dir/ENTRY"
  echo "$entry_hash" > "$OUT/chain.head"
  echo "$ts $entry_hash" >> "$OUT/chain.log"
  echo "Registrazione firmata: $ts"
  echo "  hash catena: $entry_hash"
  do_archive
  export_copy || true
}

do_verify() {
  [[ -f "$PUB" ]] || { echo "ERRORE: chiave pubblica $PUB mancante"; exit 1; }
  [[ -f "$OUT/chain.log" ]] || { echo "ERRORE: $OUT/chain.log mancante"; exit 1; }
  local prev="$ZERO" ts eh dir m calc last="" fail=0 count=0 bad tmp
  while read -r ts eh; do
    [[ -z "$ts" ]] && continue
    dir="$OUT/$ts"; count=$((count+1)); bad=0; tmp=""
    if [[ ! -d "$dir" && -f "$OUT/archive/$ts.tar.gz" ]]; then
      tmp="$(mktemp -d)"; tar xzf "$OUT/archive/$ts.tar.gz" -C "$tmp" 2>/dev/null && dir="$tmp/$ts"
    fi
    if [[ ! -d "$dir" ]]; then echo "[KO] $ts: registrazione cancellata"; fail=1; prev="$eh"; last="$eh"; [[ -z "$tmp" ]] || rm -rf "$tmp"; continue; fi
    if ! ( cd "$dir" && sha256sum -c MANIFEST >/dev/null 2>&1 ); then echo "[KO] $ts: un log e' stato modificato"; fail=1; bad=1; fi
    if ! openssl dgst -sha256 -verify "$PUB" -signature "$dir/ENTRY.sig" "$dir/ENTRY" >/dev/null 2>&1; then echo "[KO] $ts: firma non valida"; fail=1; bad=1; fi
    m="$(sha "$dir/MANIFEST")"
    calc="$(shs "${prev}${m}")"
    if [[ "$calc" != "$eh" || "$(grep '^entry=' "$dir/ENTRY" | cut -d= -f2)" != "$eh" ]]; then echo "[KO] $ts: catena spezzata (registrazione alterata, rimossa o riordinata)"; fail=1; bad=1; fi
    prev="$eh"; last="$eh"
    [[ $bad -eq 0 ]] && echo "[OK] $ts${tmp:+ (archiviata)}"
    [[ -z "$tmp" ]] || rm -rf "$tmp"
  done < "$OUT/chain.log"
  if [[ -n "$last" && "$last" != "$(cat "$OUT/chain.head" 2>/dev/null)" ]]; then
    echo "[KO] chain.head non coincide con l'ultima registrazione (code troncate?)"; fail=1
  fi
  if [[ $fail -eq 0 ]]; then echo "VERIFICA SUPERATA: $count registrazioni integre."; else echo "VERIFICA FALLITA"; exit 1; fi
}

case "$MODE" in
  sign) do_sign ;;
  verify) do_verify ;;
  archive) do_archive ;;
  *) echo "Uso: $0 sign|verify|archive"; exit 2 ;;
esac