#!/usr/bin/env bash
# Monitor dei servizi (Vault, PostgreSQL, Keycloak, OPA): esporta in CEF e applica soglie.
# Complementa 10_monitor_apache.sh (che copre solo Apache). Non e' un allarme in tempo reale:
# va eseguito a intervalli (a mano, con l'Utilita' di pianificazione, o dopo 10_monitor_apache.sh).
# Uso:  ./scripts/13_monitor_servizi.sh
# Uscita: 0 = nessun allarme, 1 = almeno un [ALLARME], 2 = errore.
# Scrive logaudit/vault.cef, postgres.cef, keycloak.cef, opa.cef (senza valori delle query ne' segreti).
# Sorgenti:
#   Vault       /vault/logs/audit.log (audit device su file, JSON)
#   PostgreSQL  /var/log/postgres/*.csv (pgaudit ddl,write + errori di accesso)
#   Keycloak    docker compose logs (eventi se attivi: type="LOGIN_ERROR", ...)
#   OPA         docker compose logs ("Decision Log", JSON)
# Soglie (variabili d'ambiente):
#   MON_HOURS         finestra analizzata in ore                         (default 24)
#   MON_VAULT_DENIED  richieste Vault negate (permission denied)         (default 3)
#   MON_VAULT_LOGIN   login AppRole falliti                              (default 3)
#   MON_PG_AUTHFAIL   accessi PostgreSQL falliti (FATAL)                 (default 5)
#   MON_PG_WPM        scritture al minuto di un ruolo (escluso keycloak) (default 120)
#   MON_PG_DDL_ROLES  ruoli ammessi a eseguire DDL, separati da virgola  (default: postgres,keycloak)
#   MON_KC_LOGIN_ERR  LOGIN_ERROR per IP                                 (default 10)
#   MON_OPA_DENY      decisioni OPA negate in totale                     (default 20)
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
if command -v python >/dev/null 2>&1; then PY=python; else PY=python3; fi
command -v docker >/dev/null 2>&1 || { echo "ERRORE: docker non trovato"; exit 2; }

HOURS="${MON_HOURS:-24}"
OUT="${AUDIT_DIR:-logaudit}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

# --- raccolta (i file grezzi stanno solo in una cartella temporanea, cancellata alla fine) ---
docker compose exec -T vault cat /vault/logs/audit.log > "$TMP/vault.log" 2>/dev/null \
  || echo "[ATTENZIONE] Vault: audit.log non leggibile (Vault sbloccato?)"
docker compose exec -T postgres sh -c 'cat $(ls -t /var/log/postgres/*.csv 2>/dev/null | head -2)' > "$TMP/postgres.csv" 2>/dev/null \
  || echo "[ATTENZIONE] PostgreSQL: log CSV non leggibili"
docker compose logs --no-color --since "${HOURS}h" keycloak > "$TMP/keycloak.log" 2>/dev/null \
  || echo "[ATTENZIONE] Keycloak: log non disponibili"
docker compose logs --no-color --since "${HOURS}h" opa > "$TMP/opa.log" 2>/dev/null \
  || echo "[ATTENZIONE] OPA: log non disponibili"

DIR_IN="$TMP"; DIR_OUT="$OUT"
if command -v cygpath >/dev/null 2>&1; then DIR_IN="$(cygpath -m "$TMP")"; DIR_OUT="$(cygpath -m "$OUT")"; fi

"$PY" - "$DIR_IN" "$DIR_OUT" <<'PYEOF'
import csv, io, json, os, re, sys, time
from calendar import timegm
from collections import Counter, defaultdict
from datetime import datetime

src, out = sys.argv[1], sys.argv[2]
H = float(os.environ.get("MON_HOURS", 24))
V_DENIED = int(os.environ.get("MON_VAULT_DENIED", 3))
V_LOGIN = int(os.environ.get("MON_VAULT_LOGIN", 3))
PG_AUTH = int(os.environ.get("MON_PG_AUTHFAIL", 5))
PG_WPM = int(os.environ.get("MON_PG_WPM", 120))
PG_DDL = {r.strip() for r in os.environ.get("MON_PG_DDL_ROLES", "postgres,keycloak").split(",") if r.strip()}
KC_ERR = int(os.environ.get("MON_KC_LOGIN_ERR", 10))
OPA_DENY = int(os.environ.get("MON_OPA_DENY", 20))

now = time.time() * 1000
since = now - H * 3600 * 1000
alarms = 0

def out_line(level, msg):
    global alarms
    print("[%s] %s" % (level, msg))
    if level == "ALLARME":
        alarms += 1

def read(name):
    p = os.path.join(src, name)
    if not os.path.exists(p):
        return ""
    return open(p, encoding="utf-8", errors="replace", newline="").read()

def esc(v):
    return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|").replace("\n", " ").replace("\r", " ")

def cef(prod, sig, name, sev, ms, ip="", user="", detail="", status=0):
    return "CEF:0|Gym|%s|1.0|%s|%s|%d|rt=%d src=%s suser=%s cs1=%s cn1=%d" % (
        prod, esc(sig), esc(name), sev, ms, esc(ip or "-"), esc(user or "-"), esc(detail), status)

def iso_ms(s):
    s = s.strip().replace("Z", "").replace(" GMT", "").replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return timegm(datetime.strptime(s[:26] if "." in s else s[:19], fmt).timetuple()) * 1000
        except ValueError:
            pass
    return 0

def save(name, lines):
    with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))

print("Monitor servizi %s - ultime %g ore" % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), H))

# ---------------------------------------------------------------- Vault
cef_v, denied, login_fail, root_use, nv = [], Counter(), Counter(), 0, 0
for line in read("vault.log").splitlines():
    try:
        d = json.loads(line)
    except ValueError:
        continue
    if d.get("type") != "response":
        continue
    ms = iso_ms(d.get("time", ""))
    if ms < since:
        continue
    nv += 1
    rq, au = d.get("request", {}), d.get("auth", {}) or {}
    path, op, ip = rq.get("path", ""), rq.get("operation", ""), rq.get("remote_address", "")
    who = au.get("display_name") or ((au.get("metadata") or {}).get("role_name")) or ""
    err = d.get("error", "") or ""
    sev, status = 1, 0
    if err:
        status = 1
        sev = 7 if "permission denied" in err else 5
        if "permission denied" in err:
            denied[ip or "-"] += 1
        if path.endswith("approle/login"):
            login_fail[ip or "-"] += 1
    if au.get("display_name") == "root":
        root_use += 1
        sev = 10
    cef_v.append(cef("Vault", op or "op", "%s %s" % (op, path), sev, ms, ip, who, "errore" if err else "ok", status))
save("vault.cef", cef_v)
if nv == 0:
    out_line("ATTENZIONE", "Vault: nessun evento nella finestra (audit fermo o finestra stretta)")
if root_use:
    out_line("ALLARME", "Vault: %d richieste con il root token (dovrebbe essere revocato)" % root_use)
dv = sum(denied.values())
if dv > V_DENIED:
    out_line("ALLARME", "Vault: %d richieste negate (permission denied), soglia %d" % (dv, V_DENIED))
else:
    out_line("OK", "Vault: richieste negate %d (soglia %d), eventi %d" % (dv, V_DENIED, nv))
lf = sum(login_fail.values())
if lf > V_LOGIN:
    out_line("ALLARME", "Vault: %d login AppRole falliti, soglia %d" % (lf, V_LOGIN))
else:
    out_line("OK", "Vault: login AppRole falliti %d (soglia %d)" % (lf, V_LOGIN))

# ---------------------------------------------------------------- PostgreSQL
# Colonne csvlog: 0 ora, 1 ruolo, 2 db, 3 pid, 4 client, 5 sessione, 6 riga, 7 comando, 8 inizio,
#                 9 vxid, 10 txid, 11 gravita', 12 sqlstate, 13 messaggio
cef_p, authfail, wpm, ddl_bad, npg = [], Counter(), defaultdict(Counter), Counter(), 0
rx_audit = re.compile(r"AUDIT: (?:SESSION|OBJECT),\d+,\d+,(\w+),([A-Z ]+?),")
rx_tab = re.compile(r"(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM|FROM|TABLE|INDEX|ALTER\s+TABLE)\s+\"?([\w.]+)", re.I)
for row in csv.reader(io.StringIO(read("postgres.csv"), newline="")):
    if len(row) < 14:
        continue
    ms = iso_ms(row[0])
    if ms < since:
        continue
    role, ip, sev_l, msg = row[1], row[4].split(":")[0], row[11], row[13]
    if sev_l == "FATAL" and ("authentication failed" in msg or "no pg_hba.conf entry" in msg):
        authfail[ip or "-"] += 1
        cef_p.append(cef("PostgreSQL", "authfail", "accesso fallito", 7, ms, ip, role, "FATAL", 1))
        npg += 1
        continue
    m = rx_audit.search(msg)
    if not m:
        continue
    npg += 1
    cls, cmd = m.group(1), m.group(2).strip()
    t = rx_tab.search(msg[m.end():])
    obj = t.group(1) if t else ""
    if role != "keycloak" or "JGROUPS_PING" not in msg:
        # la tabella JGROUPS_PING di Keycloak scrive di continuo: non va nel CEF
        cef_p.append(cef("PostgreSQL", cls, "%s %s" % (cmd, obj), 6 if cls == "DDL" else 3, ms, ip, role, cls))
    if cls == "WRITE" and role != "keycloak":
        wpm[role][ms // 60000] += 1
    if cls == "DDL" and role not in PG_DDL:
        ddl_bad[role] += 1
save("postgres.cef", cef_p)
if npg == 0:
    out_line("ATTENZIONE", "PostgreSQL: nessun evento nella finestra")
af = sum(authfail.values())
if af > PG_AUTH:
    out_line("ALLARME", "PostgreSQL: %d accessi falliti, soglia %d" % (af, PG_AUTH))
else:
    out_line("OK", "PostgreSQL: accessi falliti %d (soglia %d)" % (af, PG_AUTH))
peak = max(((max(c.values()), r) for r, c in wpm.items()), default=(0, "-"))
if peak[0] > PG_WPM:
    out_line("ALLARME", "PostgreSQL: il ruolo %s ha fatto %d scritture in un minuto, soglia %d" % (peak[1], peak[0], PG_WPM))
else:
    out_line("OK", "PostgreSQL: picco scritture %d al minuto (soglia %d)" % (peak[0], PG_WPM))
if ddl_bad:
    for r, k in ddl_bad.items():
        out_line("ALLARME", "PostgreSQL: %d istruzioni DDL dal ruolo %s (ammessi: %s)" % (k, r, ",".join(sorted(PG_DDL))))
else:
    out_line("OK", "PostgreSQL: nessun DDL da ruoli non ammessi")

# ---------------------------------------------------------------- Keycloak
rx_t = re.compile(r'\btype="?(\w+)"?')
rx_ip = re.compile(r'ipAddress="?([0-9a-fA-F:.]+)')
rx_u = re.compile(r'(?:userId|username)="?([^",\s]+)')
rx_e = re.compile(r'\berror="?(\w+)')
rx_ts = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")
cef_k, kc_err, nk = [], Counter(), 0
for line in read("keycloak.log").splitlines():
    if "org.keycloak.events" not in line:
        continue
    t = rx_t.search(line)
    if not t:
        continue
    ts = rx_ts.search(line)
    ms = iso_ms(ts.group(1)) if ts else int(now)
    if ms < since:
        continue
    nk += 1
    typ = t.group(1)
    ip = (rx_ip.search(line) or [None, ""])[1]
    user = (rx_u.search(line) or [None, ""])[1]
    err = (rx_e.search(line) or [None, ""])[1]
    bad = typ.endswith("_ERROR")
    if typ == "LOGIN_ERROR":
        kc_err[ip or "-"] += 1
    cef_k.append(cef("Keycloak", typ, typ, 7 if bad else 2, ms, ip, user, err, 1 if bad else 0))
save("keycloak.cef", cef_k)
if nk == 0:
    out_line("ATTENZIONE", "Keycloak: nessun evento di login nei log (eventsEnabled e listener jboss-logging attivi nel realm?)")
else:
    bad = [(ip, k) for ip, k in kc_err.items() if k > KC_ERR]
    for ip, k in sorted(bad, key=lambda x: -x[1]):
        out_line("ALLARME", "Keycloak: %s ha %d LOGIN_ERROR, soglia %d" % (ip, k, KC_ERR))
    if not bad:
        out_line("OK", "Keycloak: LOGIN_ERROR per IP entro la soglia (%d), eventi %d" % (KC_ERR, nk))

# ---------------------------------------------------------------- OPA
cef_o, deny, no = [], 0, 0
for line in read("opa.log").splitlines():
    i = line.find("{")
    if i < 0:
        continue
    try:
        d = json.loads(line[i:])
    except ValueError:
        continue
    if d.get("msg") != "Decision Log":
        continue
    ms = iso_ms(d.get("timestamp") or d.get("time", ""))
    if ms < since:
        continue
    no += 1
    res = d.get("result")
    allow = bool(res.get("allow")) if isinstance(res, dict) else bool(res)
    reason = res.get("reason", "") if isinstance(res, dict) else ""
    if not allow:
        deny += 1
    cef_o.append(cef("OPA", "decision", d.get("path", "decision"), 2 if allow else 5, ms, "", "", "allow" if allow else "deny: %s" % reason, 0 if allow else 1))
save("opa.cef", cef_o)
if no == 0:
    out_line("ATTENZIONE", "OPA: nessuna decisione nei log (decision_logs attivo? nessuna richiesta nella finestra?)")
elif deny > OPA_DENY:
    out_line("ALLARME", "OPA: %d decisioni negate su %d, soglia %d" % (deny, no, OPA_DENY))
else:
    out_line("OK", "OPA: decisioni negate %d su %d (soglia %d)" % (deny, no, OPA_DENY))

print("ESITO: %s" % ("%d ALLARMI" % alarms if alarms else "nessun allarme"))
sys.exit(1 if alarms else 0)
PYEOF
exit $?