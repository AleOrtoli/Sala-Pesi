#!/usr/bin/env bash
# Analisi dei log di accesso di Apache (CEF) con soglie di allarme. Non e' un allarme in tempo reale:
# va eseguito a intervalli (a mano, da 05_sign_logs.sh a ogni raccolta, o con l'Utilita' di pianificazione).
# Uso:  ./scripts/10_monitor_apache.sh [file.cef]     (default: logaudit/apache_access.cef, rigenerato da 09)
# Exit: 0 = nessun allarme, 1 = almeno un [ALLARME], 2 = errore.
# Soglie (variabili d'ambiente):
#   MON_HOURS      finestra analizzata in ore            (default 24)
#   MON_AUTH_FAIL  401/403 per singolo IP                (default 10)   tentativi di accesso falliti
#   MON_5XX        errori 5xx totali                     (default 5)    errori del server
#   MON_RPM        richieste per IP in un minuto         (default 120)  il rate limit applicativo e' 60/min
#   MON_408        richieste incomplete (408) totali     (default 20)   possibile slowloris
set -uo pipefail
cd "$(dirname "$0")/.."
if command -v python >/dev/null 2>&1; then PY=python; else PY=python3; fi
IN="${1:-logaudit/apache_access.cef}"
if [[ ! -s "$IN" ]]; then bash scripts/09_export_cef.sh >/dev/null 2>&1 || true; fi
[[ -s "$IN" ]] || { echo "ERRORE: $IN non trovato o vuoto (esegui prima 09_export_cef.sh)"; exit 2; }
command -v cygpath >/dev/null 2>&1 && IN="$(cygpath -m "$IN")"

"$PY" - "$IN" <<'PYEOF'
import os, re, sys, time
from collections import Counter, defaultdict

H = float(os.environ.get("MON_HOURS", 24))
AUTH = int(os.environ.get("MON_AUTH_FAIL", 10))
E5 = int(os.environ.get("MON_5XX", 5))
RPM = int(os.environ.get("MON_RPM", 120))
S408 = int(os.environ.get("MON_408", 20))

rx = re.compile(r"rt=(\d+) src=(\S+).*? cn1=(\d{3})")
now = time.time() * 1000
since = now - H * 3600 * 1000
auth, per_min = Counter(), defaultdict(Counter)
n = c5 = c408 = c429 = 0
paths_auth = Counter()
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = rx.search(line)
    if not m:
        continue
    rt, ip, st = int(m.group(1)), m.group(2), int(m.group(3))
    if rt < since:
        continue
    n += 1
    per_min[ip][rt // 60000] += 1
    if st in (401, 403):
        auth[ip] += 1
    elif st == 429:
        c429 += 1
    elif st == 408:
        c408 += 1
    elif st >= 500:
        c5 += 1

print("Monitoraggio Apache %s - ultime %g ore, %d eventi" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), H, n))
alarms = 0
def out(level, msg):
    global alarms
    print("[%s] %s" % (level, msg))
    if level == "ALLARME":
        alarms += 1

if n == 0:
    print("[ATTENZIONE] nessun evento nella finestra: log fermi o finestra troppo stretta")
bad = [(ip, k) for ip, k in auth.items() if k > AUTH]
for ip, k in sorted(bad, key=lambda x: -x[1]):
    out("ALLARME", "%s: %d accessi negati (401/403), soglia %d" % (ip, k, AUTH))
if not bad:
    out("OK", "accessi negati per IP entro la soglia (%d)" % AUTH)
if c5 > E5:
    out("ALLARME", "%d errori 5xx, soglia %d" % (c5, E5))
else:
    out("OK", "errori 5xx: %d (soglia %d)" % (c5, E5))
peak = max(((max(c.values()), ip) for ip, c in per_min.items()), default=(0, "-"))
if peak[0] > RPM:
    out("ALLARME", "%s: %d richieste in un minuto, soglia %d" % (peak[1], peak[0], RPM))
else:
    out("OK", "picco richieste per IP: %d al minuto (soglia %d)" % (peak[0], RPM))
if c408 > S408:
    out("ATTENZIONE", "%d richieste incomplete (408), possibile slowloris" % c408)
else:
    out("OK", "richieste incomplete (408): %d (soglia %d)" % (c408, S408))
if c429:
    out("ATTENZIONE", "il rate limit ha risposto 429 per %d richieste" % c429)
print("ESITO: %s" % ("%d ALLARMI" % alarms if alarms else "nessun allarme"))
sys.exit(1 if alarms else 0)
PYEOF
