#!/usr/bin/env bash
# Converte i log di accesso di Apache (formato combined/common) in CEF (Common Event Format),
# leggibile dai sistemi di gestione dei log (SIEM). Una riga per richiesta.
# Uso:  ./scripts/09_export_cef.sh <file.cef> <access.log> [altri.log ...]
#       ./scripts/09_export_cef.sh              (usa gli ultimi 2 access.*.log di Apache e scrive logaudit/apache_access.cef)
# Chiamato anche da 05_sign_logs.sh: il CEF entra nello snapshot firmato.
set -euo pipefail
cd "$(dirname "$0")/.."
if command -v python >/dev/null 2>&1; then PY=python; else PY=python3; fi

if [[ $# -ge 2 ]]; then
  OUT="$1"; shift; FILES=("$@")
else
  D="${APACHE_LOG_DIR:-/c/xampp/apache/logs}"
  OUT="${AUDIT_DIR:-logaudit}/apache_access.cef"; mkdir -p "$(dirname "$OUT")"
  shopt -s nullglob; ALL=("$D"/access.*.log); shopt -u nullglob
  [[ ${#ALL[@]} -gt 0 ]] || { echo "ERRORE: nessun access.*.log in $D (imposta APACHE_LOG_DIR)"; exit 1; }
  S=$(( ${#ALL[@]} > 2 ? ${#ALL[@]} - 2 : 0 )); FILES=("${ALL[@]:$S}")
fi

# Python di Windows non capisce i percorsi di Git Bash (/c/...): li converto
if command -v cygpath >/dev/null 2>&1; then
  OUT="$(cygpath -m "$OUT")"
  CONV=(); for f in "${FILES[@]}"; do CONV+=("$(cygpath -m "$f")"); done; FILES=("${CONV[@]}")
fi

"$PY" - "$OUT" "${FILES[@]}" <<'PYEOF'
import re, sys
from datetime import datetime

out, files = sys.argv[1], sys.argv[2:]
LINE = re.compile(r'^(\S+) (\S+) (\S+) \[([^\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\S+)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?\s*$')

def hdr(s):   # campi dell'intestazione: \ e | vanno protetti
    return str(s).replace("\\", "\\\\").replace("|", "\\|")
def ext(s):   # valori dell'estensione: \ e = vanno protetti, niente a capo
    return str(s).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", "\\n")

def severity(code):
    if code >= 500: return 7
    if code in (401, 403): return 6
    if code >= 400: return 4 if code != 404 else 3
    return 1

n = bad = 0
with open(out + ".tmp", "w", encoding="utf-8", newline="\n") as w:
    for path in files:
        with open(path, encoding="utf-8", errors="replace") as f:
            for raw in f:
                raw = raw.rstrip("\r\n")
                if not raw.strip():
                    continue
                m = LINE.match(raw)
                if not m:
                    bad += 1
                    continue
                ip, _, user, ts, req, status, size, ref, ua = m.groups()
                code = int(status)
                try:
                    rt = int(datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z").timestamp() * 1000)
                except ValueError:
                    bad += 1
                    continue
                parts = req.split(" ")
                method, target = (parts[0], parts[1]) if len(parts) >= 2 and req != "-" else ("", "")
                name = "Richiesta HTTP %d" % code if target else "Connessione senza richiesta valida (HTTP %d)" % code
                e = ["rt=%d" % rt, "src=%s" % ext(ip), "dvchost=gym-apache", "app=HTTP"]
                if user != "-": e.append("suser=%s" % ext(user))
                if method: e.append("requestMethod=%s" % ext(method))
                if target: e.append("request=%s" % ext(target))
                e += ["cn1Label=httpStatus", "cn1=%d" % code]
                if size != "-": e += ["out=%s" % size]
                if ref and ref != "-": e.append("requestContext=%s" % ext(ref))
                if ua and ua != "-": e.append("requestClientApplication=%s" % ext(ua))
                w.write("CEF:0|SalaPesi|Apache HTTP Server|2.4|%d|%s|%d|%s\n" % (code, hdr(name), severity(code), " ".join(e)))
                n += 1
import os
os.replace(out + ".tmp", out)
print("CEF: %d eventi in %s%s" % (n, out, (" (%d righe non riconosciute)" % bad) if bad else ""))
sys.exit(0 if n or not bad else 1)
PYEOF