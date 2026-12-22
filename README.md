# Sala Pesi – app di prenotazione (Flask + Keycloak/OIDC + Vault + PostgreSQL + OPA)

Tutto gira in locale. L'app risponde su **https://gym.localtest.me/app/**: `localtest.me` e' un dominio pubblico che risolve a `127.0.0.1`
(serve un nome con dominio pubblico perche' Google rifiuta `.lab`/`.local` come redirect del login). Per funzionare senza Internet o DNS
(es. in universita') c'e' anche la riga nel file `hosts`, aggiunta da `scripts/11_lan_windows.ps1` (vedi sotto). `localhost` resta valido per le prove.
Guida scritta per **Windows + Git Bash + Docker Desktop + Apache gia' installato** (le note per Linux sono in fondo).

## Architettura

```
Browser ──HTTPS 443──> Apache (TLS, reverse proxy /app/) ──mTLS 127.0.0.1:5000──> Flask (app)
   │                                                                                  │  ├─ PostgreSQL :5432 (TLS verify-full)
   └──HTTPS 8443 (solo login/logout OIDC)──> Keycloak  <── discovery/token (TLS) ─────┘  ├─ Vault :8200 (TLS, AppRole)
                                                │                                        └─ OPA :8181 (TLS, token Bearer)
                                                └── (facoltativo) Google come identity provider
```
Keycloak, Vault, PostgreSQL e OPA (policy ABAC, `https://localhost:8181`) sono container Docker con IP fissi nelle reti dedicate
(PostgreSQL 172.28.10.10, Keycloak 172.28.10.11, Vault 172.28.20.10). Apache e Flask girano sul PC. Le porte di PostgreSQL, Vault e OPA sono
pubblicate solo su `127.0.0.1`; Keycloak pubblica la 8443 (il browser deve raggiungerlo per il login).

## Prerequisiti

- **Python 3.12 (o 3.13) a 64 bit da python.org** — *non* il Python di MSYS2/MinGW (non ha le wheel di `cryptography`).
  Verifica: `py -3.12 -c "import sysconfig; print(sysconfig.get_platform())"` deve stampare `win-amd64`.
- Docker Desktop avviato, Git Bash, Apache 2.4 (con mod_ssl), `openssl` (incluso in Git Bash).

## Installazione passo per passo (Git Bash, nella cartella del progetto)

```bash
# 0) Nome dell'applicazione (usato da certificati, realm e compose)
export GYM_HOST=gym.localtest.me
# 1) Ambiente Python
py -3.12 -m venv .venv
source .venv/Scripts/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

# 2) PKI (Root CA + Intermediate CA + certificati server) e segreti iniziali
./scripts/01_gen_certs.sh
./scripts/02_render_realm.sh

# 3) Infrastruttura: PostgreSQL, Keycloak, Vault, OPA
docker compose up -d
docker compose ps                # attendi ~1 minuto: tutti "Up"/"healthy"

# 4) Vault: init, unseal, audit, KV, policy, AppRole, caricamento segreti (incluso il token verso OPA)
./scripts/03_vault_setup.sh      # mostra le 3 chiavi di unseal UNA VOLTA: salvale su supporti separati

# 5) App: variabili, tabelle e dati iniziali
set -a; source .env.app; set +a
flask --app run:app init-db

# 6) Apache (Git Bash, "Esegui come amministratore")
./scripts/04_apache_windows.sh
```

Poi, a mano (lo script 04 gestisce solo chiavi e certificati, **non** modifica i file di configurazione di Apache):

- in `httpd-ssl.conf`: `ServerName gym.localtest.me` e il controllo dell'host, che deve accettare `localhost` e `gym.localtest.me`
  (`<If "%{HTTP_HOST} !~ m#^(localhost|gym[.]localtest[.]me)(:[0-9]+)?$#i">`); poi riavvio completo di Apache;
- **hosts** (PowerShell *come amministratore*): `powershell -ExecutionPolicy Bypass -File scripts\11_lan_windows.ps1`
  scrive `127.0.0.1  gym.localtest.me` nel file hosts e apre 443/8443 **solo** alle reti virtuali (VM Kali, ecc.), non alla LAN reale;
- **fiducia nella CA** (PowerShell *come amministratore*): basta importare la **root** (i server presentano da soli anche l'intermedia):

```powershell
certutil -addstore -f Root certs\root-ca.crt
```

```bash
# 7) Avvia l'app
export MSYS_NO_PATHCONV=1
set -a
source .env.app
set +a
python run.py
```
8. Apri **https://gym.localtest.me/app/** → *Accedi*.

`.env.app` deve avere `KEYCLOAK_ISSUER=https://gym.localtest.me:8443/realms/gym` e `OIDC_REDIRECT_URI=https://gym.localtest.me/app/auth/callback`:
l'app accetta solo l'host di `OIDC_REDIRECT_URI` (e `localhost`). `VAULT_ADDR` per l'app resta `https://127.0.0.1:8200`, `OPA_URL` `https://localhost:8181`.

Dalle volte successive bastano: Docker Desktop attivo (i container ripartono da soli; Vault riparte **sigillato**, vedi sotto),
`./scripts/03_vault_setup.sh` per lo unseal, `set -a; source .env.app; set +a`, `python run.py`, Apache avviato.

### Utenti demo e primo utilizzo

| Utente | Ruolo | Cosa puo' fare |
|---|---|---|
| `Federica` | member | scheda, prenotazioni, storico |
| `Gennaro` | trainer | in piu': soci assegnati, loro schede; nessun blocco per scadenza abbonamento; assegnabile come trainer |
| `AleAdmin` | admin | in piu': fasce orarie, scadenze abbonamento, assegnazione trainer (non e' mai assegnabile come trainer) |

Le password iniziali sono temporanee: al primo accesso Keycloak chiede di cambiarle e di configurare l'OTP.
Console Keycloak: `https://gym.localtest.me:8443` — utente/password in `.env` (`KC_ADMIN_USER`, `KC_ADMIN_PASSWORD`).

### Accesso con Google (facoltativo)

Keycloak fa da intermediario (*identity brokering*): l'app vede solo token firmati da Keycloak, mai quelli di Google.
Configurazione (a mano, il template del realm non la contiene perche' include un segreto):

1. Google Cloud Console → credenziali OAuth di tipo **Applicazione web** (non "Desktop": non ha URI di reindirizzamento), con URI autorizzato
   `https://gym.localtest.me:8443/realms/gym/broker/google/endpoint`; app in stato *Testing* con gli utenti di prova.
2. Keycloak → realm `gym` → Identity providers → Google: Client ID e Client Secret di Google, `Prompt = login`.
3. Realm → Security defenses → Headers → Content-Security-Policy: in `form-action` deve comparire `https://gym.localtest.me`
   (altrimenti il pulsante di logout resta bloccato).

Limiti: Client ID/Secret di Google non vanno mai nel repository; la verifica in due passaggi la decide Google (Keycloak non puo' forzarla);
chi entra da Google ottiene solo il ruolo `member`. Un reset del realm perde questa configurazione.

## Dopo un riavvio del PC: Vault e' sigillato

Vault parte sigillato a ogni riavvio del container. Rilancia `./scripts/03_vault_setup.sh`: se Vault e' gia' inizializzato fa **solo l'unseal**
e chiede **due delle tre chiavi**, che digiti da tastiera (non vengono salvate su disco). Senza unseal l'app non parte (non legge i segreti).
Gli script parlano con Vault su `https://vault:8200` (il listener ascolta solo su `172.28.20.10`); nel compose anche `VAULT_ADDR` del servizio
`vault` (usato dall'healthcheck) deve essere `https://vault:8200`.

## PKI e catena di fiducia

`scripts/01_gen_certs.sh` costruisce una catena a tre livelli (il nome dell'host entra nei SAN dei certificati di Apache e Keycloak, da `GYM_HOST`;
lo script non rigenera cio' che esiste gia': per cambiare nome cancella prima i certificati interessati):

```
Root CA (RSA 4096, 10 anni)
  └─ Intermediate CA (RSA 3072, 5 anni)
       ├─ keycloak  (RSA 2048, 397 giorni)
       ├─ vault     (RSA 2048)   SAN: vault, localhost, 127.0.0.1, 172.28.20.10
       ├─ postgres  (RSA 2048)
       ├─ opa       (RSA 2048)
       └─ apache    (RSA 2048)   SAN: gym.localtest.me, localhost, 127.0.0.1
```

**`certs/`: solo certificati (pubblici).**

| File | Uso |
|---|---|
| `root-ca.crt` | l'unico da importare nel PC/browser (`certutil ... Root`) e nelle VM/altri PC |
| `intermediate-ca.crt` | CA emittente dei server |
| `ca-chain.crt` | intermedia + root: **trust store di tutti i client** (app Flask, Keycloak→PostgreSQL, CLI Vault, `requests`/`hvac`) |
| `<entita>.crt` | certificato della singola entita' |
| `<entita>-fullchain.crt` | foglia + intermedia: e' quello che i **server presentano** (Apache, Vault, PostgreSQL, Keycloak, OPA) |

**`keys/`: tutto il materiale con chiavi, accesso ristretto** (Linux: `700`/`600`; Windows: ACL NTFS solo per Administrators, SYSTEM e il tuo utente).
Per ogni entita': `<nome>.key` (privata), `<nome>.pub` (pubblica) e `<nome>.p12` (chiave privata + certificato + catena, protetto da password).
Le chiavi nascono direttamente in `keys/` e non passano mai da `certs/`.
La password dei `.p12` e' in `.secrets/p12_password` (o quella che passi con `P12_PASSWORD='...' ./scripts/01_gen_certs.sh`).
I `.p12` servono come backup/interscambio (import in Windows, keystore Java); i servizi usano i file PEM.
Alle altre macchine (VM, altri PC) si copiano **solo** i certificati pubblici (`root-ca.crt`, `intermediate-ca.crt`), mai `keys/` o `.secrets/`.

I container ricevono i certificati da `./certs` (sola lettura) e **solo la propria** chiave (`./keys/<nome>.key` → `/keys/<nome>.key`).

**Linux:** con le chiavi `600` il container Vault/Keycloak (utente non root) potrebbe non leggerle da un bind mount. Su Docker Desktop (Windows/macOS)
non succede. Su Linux dai al gruppo la lettura (`chmod 640` + `chgrp` a un gruppo con lo stesso GID dell'utente del container) oppure avvia i servizi con `user:` coerente.

## Dopo il setup: messa in sicurezza di chiavi e segreti

Dettagli, confronto Vault separato / cartelle per servizio e verifica del codice: **`docs/crypto-and-secrets.md`**.
Da fare una volta, a installazione funzionante:

1. **Chiavi di unseal**: `03_vault_setup.sh` le mostra una sola volta (3, soglia 2) e poi le toglie da `.secrets/vault-init.json`. Salvale su supporti
   separati e offline: sono l'unico modo di sbloccare Vault dopo un riavvio.
2. **Root token**: `./scripts/12_revoke_root.sh` lo revoca e lo rimuove da `.secrets/vault-init.json`. Da quel momento ogni operazione usa le identita' AppRole
   (`gym-app` per l'app, `gym-rotate` per la rotazione). Se serve un token amministrativo si genera con `vault operator generate-root` (servono 2 chiavi).
3. `keys/root-ca.key` (e `root-ca.p12`): copia offline e cancella dal PC. L'Intermedia va tenuta fuori da `keys/` se non emetti nuovi certificati.
   Per emettere o rinnovare certificati riporta temporaneamente la chiave in `keys/` (`01_gen_certs.sh` non rigenera cio' che esiste gia').
4. `keycloak/gym-realm.json` contiene il client secret in chiaro: dopo il primo avvio di Keycloak puoi cancellarlo (si rigenera con `02_render_realm.sh`).
5. Linux/macOS: `chmod 600 .secrets/*` (l'app rifiuta `vault_role_id`/`vault_secret_id` leggibili da altri). Windows: ACL con `icacls` come descritto nel documento.
6. Verifica che l'app non tocchi chiavi CA, unseal o chiavi di altri servizi: `python tests/test_secrets_boundaries.py`.
7. Non committare mai `.env`, `.env.app`, `.secrets/`, `keys/`, `keycloak/gym-realm.json`; i backup (dump PostgreSQL, archivi di Vault) contengono dati sensibili e vanno tenuti fuori dal repository e cancellati dopo l'uso.

### Operazioni periodiche

| Operazione | Come |
|---|---|
| Rotazione del `secret_id` di `gym-app` | `./scripts/07_rotate_secret_id.sh` (task Windows `GymRotateSecretId`, domenica alle 03:00): entra come `gym-rotate`, emette il nuovo `secret_id`, revoca i vecchi, revoca il proprio token |
| Firma dei log | `./scripts/05_sign_logs.sh` (task `GymSignLogs`, ogni 6 ore); verifica con `./scripts/05_sign_logs.sh verify`. Non rifirmare vecchie registrazioni con una chiave nuova: tieni `keys/log-signer*` e `logaudit/` anche dopo un reset |
| Controllo di Apache | task `GymMonitorApache`, ogni ora |

Se dopo questo punto cambi le policy in Keycloak su un'installazione gia' avviata: `python scripts/06_update_authz.py --admin-user <admin> --dry-run`
(vedi `docs/crypto-and-secrets.md`, sezione 6). Per leggere e verificare la firma di un token: `python tools/decode_jwt.py --verify TOKEN --issuer https://gym.localtest.me:8443/realms/gym --cacert certs/ca-chain.crt`.

## Rete: raggiungere l'app da VM o da un altro PC

`scripts/11_lan_windows.ps1` (PowerShell *come amministratore*; `-HostName` per cambiare nome, `-Remove` per togliere tutto):

- su **questo PC** `gym.localtest.me` = `127.0.0.1` (riga nel file hosts, vale su qualsiasi rete);
- le **VM** (Kali, ecc.) raggiungono il PC dalla rete virtuale: lo script stampa la riga `hosts` da aggiungere nella VM e apre 443 e 8443 solo alle sottoreti delle schede virtuali;
- **nessuna porta e' aperta verso la rete reale** (casa, universita'). Per un solo PC esterno: `-AllowFrom <ip>/32 -Profile Private`; la regola e' una sola alla volta;
- sulla macchina che si collega servono la riga hosts con l'IP del PC ospitante e `root-ca.crt` importata. Non esporre l'app a Internet: per l'accesso remoto usa una VPN.

## Struttura del progetto

```
certs/               (generata) solo certificati: root, intermedia, ca-chain, certificati e fullchain
keys/                (generata) chiavi private/pubbliche e .p12, accesso ristretto
.secrets/            (generata) client secret, token OPA, credenziali AppRole; mai nel repository
security/            controller di sicurezza HTTP (riusabile, senza logica di business)
gymapp/              applicazione Flask (auth OIDC, policy, viste, modelli, Vault, config)
deploy/              config Apache (Windows, Linux, XAMPP), Vault, init PostgreSQL, token OPA (hash)
keycloak/            template del realm (ruoli, client, utenti demo, risorse/scope/policy di autorizzazione)
scripts/             01 certificati · 02 realm+.env · 03 Vault (init/unseal) · 04 Apache Windows · 05 firma log ·
                     06 aggiorna autorizzazione di un realm esistente · 07 rotazione secret_id · 11 rete/firewall · 12 revoca root token
tools/               decode_jwt.py (legge e, con --verify, verifica la firma di un JWT)
tests/               test_policy, test_templates, test_secrets_boundaries, test_decode_jwt, test_update_authz_mock
policy/              policy ABAC per OPA: gym_abac.rego, gym_abac_test.rego (28 test), system_authz.rego, data.json
docker-compose.yml   PostgreSQL + Keycloak + Vault + OPA
run.py               entry point (Flask e gunicorn)
```