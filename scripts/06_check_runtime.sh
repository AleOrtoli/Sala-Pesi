#!/usr/bin/env bash
# Controllo periodico della configurazione runtime dei container rispetto alla baseline di sicurezza.
#   ./scripts/06_check_runtime.sh            esce con 0 se tutto e' conforme, con 1 se c'e' una deviazione
# Baseline (CIS Docker 5.x): niente privileged, rootfs in sola lettura, cap_drop ALL, no-new-privileges,
# limiti di memoria/CPU/processi, niente rete/pid/ipc dell'host, niente device, niente docker.sock,
# porte solo su 127.0.0.1 (unica eccezione: Keycloak 8443, filtrata dal firewall di Windows),
# immagini di OPA e Vault bloccate con digest (OPA nel nome dell'immagine; Vault nel FROM del Dockerfile).
# Il risultato entra nello snapshot firmato da 05_sign_logs.sh (file runtime_check.log).
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

CONTAINERS="${CHECK_CONTAINERS:-gym-postgres-1 gym-keycloak-1 gym-vault-1 gym-opa-1}"
PINNED="${CHECK_PINNED:-gym-vault-1 gym-opa-1}"
# Container ammessi su tutte le interfacce, e solo sulla porta 8443 (login OIDC dalla Kali/LAN)
LAN_OK="${CHECK_LAN_OK:-gym-keycloak-1}"
# Immagini costruite da un Dockerfile: il digest sta nel FROM, non nel nome dell'immagine del container
declare -A DOCKERFILE=( [gym-vault-1]=deploy/Dockerfile.vault )
fail=0; total=0

ok()  { echo "[OK] $1: $2"; total=$((total+1)); }
ko()  { echo "[KO] $1: $2"; total=$((total+1)); fail=1; }
chk() { # chk <container> <descrizione> <condizione: 0 = ok>
  if [[ "$3" == "0" ]]; then ok "$1" "$2"; else ko "$1" "$2"; fi
}

echo "Controllo runtime $(date -u +%Y-%m-%dT%H:%M:%SZ)"
for c in $CONTAINERS; do
  fmt='priv={{.HostConfig.Privileged}}|ro={{.HostConfig.ReadonlyRootfs}}|capdrop={{.HostConfig.CapDrop}}|sec={{.HostConfig.SecurityOpt}}|mem={{.HostConfig.Memory}}|cpu={{.HostConfig.NanoCpus}}|pids={{.HostConfig.PidsLimit}}|net={{.HostConfig.NetworkMode}}|pid={{.HostConfig.PidMode}}|ipc={{.HostConfig.IpcMode}}|dev={{range .HostConfig.Devices}}x{{end}}|image={{.Config.Image}}|mounts={{range .Mounts}}{{.Source}};{{end}}|ports={{range $p,$b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}}:{{.HostPort}};{{end}}{{end}}'
  if ! line="$(docker inspect -f "$fmt" "$c" 2>&1)"; then ko "$c" "inspect non riuscito: $(head -c 200 <<<"$line")"; continue; fi
  get() { sed -n "s/.*\(^\||\)$1=\([^|]*\).*/\2/p" <<<"$line" | head -1; }
  [[ "$(get priv)" == "false" ]];                          chk "$c" "non privileged" $?
  [[ "$(get ro)" == "true" ]];                             chk "$c" "filesystem root in sola lettura" $?
  [[ "$(get capdrop)" == *ALL* ]];                         chk "$c" "cap_drop ALL" $?
  [[ "$(get sec)" == *no-new-privileges* ]];               chk "$c" "no-new-privileges" $?
  [[ "$(get sec)" != *seccomp*unconfined* ]];              chk "$c" "seccomp non disattivato" $?
  [[ "$(get mem)" -gt 0 ]] 2>/dev/null;                    chk "$c" "limite di memoria" $?
  [[ "$(get cpu)" -gt 0 ]] 2>/dev/null;                    chk "$c" "limite di CPU" $?
  [[ "$(get pids)" -gt 0 ]] 2>/dev/null;                   chk "$c" "limite di processi" $?
  [[ "$(get net)" != "host" && "$(get pid)" != "host" && "$(get ipc)" != "host" ]]; chk "$c" "rete, pid e ipc non dell'host" $?
  [[ -z "$(get dev)" ]];                                  chk "$c" "nessun device dell'host" $?
  [[ "$(get mounts)" != *docker.sock* ]];                  chk "$c" "nessun docker.sock montato" $?
  # porte: IP:porta; il valore vuoto o 0.0.0.0 significa "tutte le interfacce"
  ports="$(get ports)"; bad=0
  IFS=';' read -ra hp <<<"$ports"
  for h in "${hp[@]}"; do
    [[ -z "$h" ]] && continue
    ip="${h%:*}"; port="${h##*:}"
    if [[ " $LAN_OK " == *" $c "* ]]; then [[ "$port" == "8443" ]] || bad=1
    else [[ "$ip" == "127.0.0.1" ]] || bad=1; fi
  done
  if [[ " $LAN_OK " == *" $c "* ]]; then
    chk "$c" "porte pubblicate: solo 8443 (ammessa su tutte le interfacce, filtrata dal firewall)" $bad
  else
    chk "$c" "porte pubblicate solo su 127.0.0.1" $bad
  fi
  if [[ " $PINNED " == *" $c "* ]]; then
    if [[ -n "${DOCKERFILE[$c]:-}" ]]; then
      grep -Eq '^FROM .+@sha256:[0-9a-f]{64}' "${DOCKERFILE[$c]}" 2>/dev/null; chk "$c" "immagine bloccata con digest (FROM nel Dockerfile)" $?
    else
      [[ "$(get image)" == *@sha256:* ]];                chk "$c" "immagine bloccata con digest" $?
    fi
  fi
done

if [[ $fail -eq 0 ]]; then echo "CONFORME: $total controlli superati."; else echo "NON CONFORME: vedi le righe [KO]."; exit 1; fi