#!/usr/bin/env bash
# Controlla la superficie di Apache: moduli caricati, direttive CGI, cartella cgi-bin.
# Uso: ./scripts/08_check_apache.sh        (exit 0 = conforme, 1 = difformita')
# Variabili: APACHE_DIR (default /c/xampp/apache), CGI_DIR (default /c/xampp/cgi-bin)
set -uo pipefail
APACHE_DIR="${APACHE_DIR:-/c/xampp/apache}"
CGI_DIR="${CGI_DIR:-/c/xampp/cgi-bin}"
HTTPD="$APACHE_DIR/bin/httpd.exe"
[[ -x "$HTTPD" ]] || HTTPD="$APACHE_DIR/bin/httpd"
[[ -x "$HTTPD" ]] || { echo "ERRORE: httpd non trovato in $APACHE_DIR/bin (imposta APACHE_DIR)"; exit 2; }

# Moduli ammessi: solo quelli che servono al nostro reverse proxy TLS.
ALLOWED=" core_module win32_module mpm_winnt_module http_module so_module alias_module
 authn_core_module authz_core_module authz_host_module dir_module log_config_module
 proxy_module proxy_http_module reqtimeout_module setenvif_module socache_shmcb_module ssl_module "
ALLOWED=" $(echo $ALLOWED) "   # normalizza gli a-capo in spazi singoli
# Per aggiungerne uno: aggiungilo qui e motiva la scelta nella documentazione.

echo "Controllo Apache $(date -u +%FT%TZ)"
fail=0
ok() { echo "[OK] $1"; }
ko() { echo "[KO] $1"; fail=$((fail+1)); }

mods="$("$HTTPD" -M 2>/dev/null | tr -d '\r' | awk '/_module/{print $1}')"
[[ -n "$mods" ]] || { echo "ERRORE: nessun modulo letto da 'httpd -M' (configurazione non valida?)"; exit 2; }
n=0; extra=0
for m in $mods; do
  n=$((n+1))
  if [[ "$ALLOWED" != *" $m "* ]]; then ko "modulo non previsto: $m"; extra=$((extra+1)); fi
done
[[ $extra -eq 0 ]] && ok "$n moduli caricati, tutti nella lista ammessa"

# Direttive che riattivano CGI o esposizione di informazioni (righe non commentate).
pat='^[[:space:]]*(ScriptAlias|ScriptAliasMatch|AddHandler[[:space:]]+(cgi|cgi-script)|SetHandler[[:space:]]+(cgi-script|server-status|server-info)|Options[^#]*(ExecCGI|Includes)|LoadModule[[:space:]]+(cgi|cgid|include|status|info|userdir|autoindex|dav|dav_fs)_module)'
# Solo i file di configurazione che Apache include davvero (non original/ ne' i file extra non inclusi).
files="$("$HTTPD" -t -D DUMP_INCLUDES 2>/dev/null | tr -d '\r' | grep -oE '[A-Za-z]:[^[:space:]]+|/[^[:space:]]+\.conf' | sed -E 's#^([A-Za-z]):#/\L\1#' | sort -u)"
if [[ -z "$files" ]]; then
  files="$(find "$APACHE_DIR/conf" -name '*.conf' -not -path '*/original/*' 2>/dev/null)"
  echo "(nota: elenco dei file inclusi non disponibile, controllo tutti i .conf tranne original/)"
fi
hits=""
while IFS= read -r f; do
  [[ -f "$f" ]] || continue
  h="$(grep -niE "$pat" "$f" 2>/dev/null | tr -d '\r' | cut -d: -f1 | sed "s#^#$(basename "$f"):#")"
  [[ -n "$h" ]] && hits="$hits"$'\n'"$h"
done <<< "$files"
hits="$(echo "$hits" | sed '/^$/d')"
if [[ -z "$hits" ]]; then ok "nessuna direttiva CGI/status/info nei file di configurazione"
else ko "direttive da rivedere (file:riga): $(echo "$hits" | tr '\n' ' ')"; fi

# Cartella cgi-bin di XAMPP: se contiene script, sono eseguibili solo con ScriptAlias attivo, ma meglio non averli.
if [[ -d "$CGI_DIR" ]]; then
  files="$(find "$CGI_DIR" -maxdepth 1 -type f 2>/dev/null | wc -l | tr -d ' ')"
  [[ "$files" -eq 0 ]] && ok "cgi-bin vuota" || ko "cgi-bin contiene $files file (rimuovili o spostali fuori da xampp)"
else
  ok "nessuna cartella cgi-bin"
fi

# Sintassi della configurazione
if "$HTTPD" -t >/dev/null 2>&1; then ok "configurazione valida (httpd -t)"; else ko "httpd -t segnala errori"; fi

if [[ $fail -eq 0 ]]; then echo "CONFORME: moduli e CGI sotto controllo."; exit 0; fi
echo "NON CONFORME: $fail difformita'."; exit 1