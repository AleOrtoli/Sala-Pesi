# Controllo di accesso alle API di OPA (--authorization=basic) con mTLS (--authentication=tls).
# OPA richiede a ogni client un certificato firmato dalla nostra CA (--tls-ca-cert-file) e
# ne verifica la catena: i dati del certificato arrivano in input.identity (subject) e in
# input.client_certificates.
# Unica chiamata consentita: la richiesta di decisione, solo dal certificato client di Flask
# (CN gym-opa-client, emesso da scripts/15_issue_opa_client.sh).
# Tutto il resto (lettura/modifica di policy e dati, health, metriche) e' negato:
# chi raggiunge la porta, anche con un altro certificato della nostra CA (per esempio quello
# di Apache), non puo' riscrivere le regole.
package system.authz

import rego.v1

default allow := false

# Nome comune del certificato client di Flask
client_cn := "gym-opa-client"

# Identita' dal certificato verificato (campo CommonName del subject)...
flask_client if {
	some cert in input.client_certificates
	cert.Subject.CommonName == client_cn
}

# ...oppure dalla stringa del subject in input.identity (es. "CN=gym-opa-client,O=Gym Lab")
flask_client if regex.match(`^CN=gym-opa-client(,|$)`, input.identity)

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "gym", "abac", "decision"]
	flask_client
}
