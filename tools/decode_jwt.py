#!/usr/bin/env python3
"""Legge un JSON Web Token e, con --verify, ne controlla anche la FIRMA.

Solo lettura (la firma NON viene verificata):
    python tools/decode_jwt.py "eyJhbGciOi..."
    python tools/decode_jwt.py token.txt
    echo "eyJ..." | python tools/decode_jwt.py -

Con verifica della firma RS256 (serve il pacchetto 'cryptography', gia' installato con authlib):
    python tools/decode_jwt.py --verify                 (chiede il token; usa i valori del laboratorio)
    python tools/decode_jwt.py --verify TOKEN --issuer https://localhost:8443/realms/gym \\
        --cacert certs/ca-chain.crt [--audience gym-app]
  Default: --issuer = $KEYCLOAK_ISSUER oppure https://localhost:8443/realms/gym;
           --cacert = certs/ca-chain.crt se il file esiste; --audience = nessun controllo.
    python tools/decode_jwt.py --verify TOKEN --jwks jwks.json          (chiavi gia' scaricate)

Cosa controlla --verify:
  1. alg del token = RS256 (si rifiutano 'none', HS256 e qualunque altro: niente "algorithm confusion");
  2. la chiave si sceglie per 'kid' tra quelle del JWKS del realm, scaricato dall'issuer che TU indichi
     (l'issuer NON viene mai letto dal token per decidere dove scaricare le chiavi);
  3. la firma RSASSA-PKCS1-v1_5 con SHA-256 sul testo "header.payload";
  4. il claim iss coincide con --issuer, exp non e' scaduto, aud (se --audience) contiene il valore.
Codice di uscita 0 solo se tutto e' valido, 1 altrimenti.

Il payload di un JWT non e' cifrato: non incollarne di validi su servizi esterni.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.request
import ssl
from datetime import datetime, timezone

CLAIM_CHIAVE = [
    ("iss", "Emittente (issuer)"),
    ("sub", "Utente (subject)"),
    ("aud", "Destinatario (audience)"),
    ("azp", "Client autorizzato (azp)"),
    ("typ", "Tipo di token"),
    ("preferred_username", "Username"),
    ("email", "Email"),
    ("roles", "Ruoli"),
    ("scope", "Scope"),
    ("nonce", "Nonce"),
    ("sid", "Sessione Keycloak"),
]
CLAIM_TEMPO = [("iat", "Emesso il"), ("auth_time", "Autenticato il"), ("exp", "Scade il")]


def mostra_valore(v):
    return ", ".join(map(str, v)) if isinstance(v, list) else str(v)



def leggi_token(valore):
    if valore == "-":
        valore = sys.stdin.read()
    elif valore is None:
        valore = input("Incolla il token: ")
    elif os.path.isfile(valore):
        with open(valore, encoding="utf-8") as f:
            valore = f.read()
    valore = "".join(valore.split()).strip("\"'")
    if valore.lower().startswith("bearer"):
        valore = valore[6:]
    return valore


def b64u(parte):
    return base64.urlsafe_b64decode(parte + "=" * (-len(parte) % 4))


def decodifica_parte(parte):
    return json.loads(b64u(parte))


def scarica_json(url, cacert):
    ctx = ssl.create_default_context(cafile=cacert) if cacert else ssl.create_default_context()
    with urllib.request.urlopen(url, context=ctx, timeout=10) as r:
        return json.load(r)


def carica_jwks(args):
    if args.jwks:
        with open(args.jwks, encoding="utf-8") as f:
            return json.load(f)
    disc = scarica_json(args.issuer.rstrip("/") + "/.well-known/openid-configuration", args.cacert)
    if disc.get("issuer") != args.issuer:
        raise ValueError(f"il discovery dichiara issuer {disc.get('issuer')!r}, atteso {args.issuer!r}")
    return scarica_json(disc["jwks_uri"], args.cacert)


def verifica_firma(token, header, payload, args, info):
    """Restituisce una lista di errori (vuota = firma e claim validi). In info mette i passaggi da mostrare."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    errori = []
    if header.get("alg") != "RS256":
        return [f"alg={header.get('alg')!r}: accetto solo RS256"]
    try:
        jwks = carica_jwks(args)
    except Exception as e:  # rete, TLS, JSON
        return [f"impossibile ottenere le chiavi del realm: {e}"]
    kid = header.get("kid")
    candidate = [k for k in jwks.get("keys", []) if k.get("kty") == "RSA" and k.get("kid") == kid
                 and k.get("use", "sig") == "sig"]
    if not candidate:
        return [f"nessuna chiave RSA di firma con kid={kid!r} nel JWKS"]
    k = candidate[0]
    info["kid"] = kid
    info["fonte"] = args.jwks or (args.issuer.rstrip("/") + "  ->  jwks_uri del discovery")
    pub = rsa.RSAPublicNumbers(int.from_bytes(b64u(k["e"]), "big"), int.from_bytes(b64u(k["n"]), "big")).public_key()
    firmato = ".".join(token.split(".")[:2]).encode("ascii")
    firma = b64u(token.split(".")[2])
    info["bit_chiave"] = pub.key_size
    info["byte_firma"] = len(firma)
    info["byte_firmati"] = len(firmato)
    info["sha256"] = hashlib.sha256(firmato).hexdigest()
    info["firma_hex"] = firma.hex()
    try:
        pub.verify(firma, firmato, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        errori.append("FIRMA NON VALIDA: il token e' stato modificato o non e' stato emesso da questo realm")
    if payload.get("iss") != args.issuer:
        errori.append(f"iss={payload.get('iss')!r} diverso da {args.issuer!r}")
    if "exp" not in payload:
        errori.append("manca il claim exp")
    elif payload["exp"] <= time.time():
        errori.append("token SCADUTO")
    if args.audience:
        aud = payload.get("aud")
        aud = aud if isinstance(aud, list) else [aud]
        if args.audience not in aud:
            errori.append(f"aud={payload.get('aud')!r} non contiene {args.audience!r}")
    return errori


def main():
    ap = argparse.ArgumentParser(description="Legge e (opzionale) verifica un JWT RS256.")
    ap.add_argument("token", nargs="?", help="token, file che lo contiene, oppure - per stdin")
    ap.add_argument("--verify", action="store_true", help="verifica la firma e i claim iss/exp/aud")
    ap.add_argument("--issuer", default=os.environ.get("KEYCLOAK_ISSUER", "https://gym.localtest.me:8443/realms/gym"),
                    help="issuer atteso (default: $KEYCLOAK_ISSUER o il realm gym locale); non si legge mai dal token")
    ap.add_argument("--jwks", help="file JWKS locale (alternativa al download)")
    ap.add_argument("--cacert", default="certs/ca-chain.crt" if os.path.isfile("certs/ca-chain.crt") else None,
                    help="catena CA per il TLS di Keycloak (default: certs/ca-chain.crt se esiste)")
    ap.add_argument("--audience", help="valore atteso nel claim aud")
    args = ap.parse_args()

    token = leggi_token(args.token)
    parti = token.split(".")
    if len(parti) != 3:
        sys.exit(f"ERRORE: un JWT ha 3 parti separate da punti, questo ne ha {len(parti)}.")
    try:
        header = decodifica_parte(parti[0])
        payload = decodifica_parte(parti[1])
    except (ValueError, json.JSONDecodeError):
        sys.exit("ERRORE: header o payload non sono JSON base64url validi (token troncato?).")

    print("=" * 60)
    print("HEADER")
    print(json.dumps(header, indent=2, ensure_ascii=False))
    print("\nCLAIM PRINCIPALI")
    for chiave, descrizione in CLAIM_CHIAVE:
        if chiave in payload:
            print(f"  {descrizione:<26} {mostra_valore(payload[chiave])}")
    ruoli_realm = payload.get("realm_access", {}).get("roles")
    if ruoli_realm:
        print(f"  {'Ruoli del realm':<26} {mostra_valore(ruoli_realm)}")

    print("\nDATE")
    ora = datetime.now(timezone.utc)
    for chiave, descrizione in CLAIM_TEMPO:
        if chiave in payload:
            quando = datetime.fromtimestamp(payload[chiave], timezone.utc)
            print(f"  {descrizione:<26} {quando.astimezone().strftime('%d/%m/%Y %H:%M:%S')} (ora locale)")
    if "exp" in payload:
        residuo = int(payload["exp"] - ora.timestamp())
        print(f"  {'Stato':<26} " + (f"valido ancora per {residuo} s" if residuo > 0 else f"SCADUTO da {-residuo} s"))

    print("\nPAYLOAD COMPLETO")
    print(json.dumps(payload, indent=2, ensure_ascii=False))

    esito = 0
    if args.verify:
        info = {}
        errori = verifica_firma(token, header, payload, args, info)
        print("\nVERIFICA DELLA FIRMA")
        print("  Keycloak ha prodotto la firma cosi':")
        print("      RSA-SHA256(")
        print("        base64url(header) + \".\" +")
        print("        base64url(payload),")
        print("        chiave PRIVATA Keycloak)")
        print("Controllo firma:")
        print(f"      1. alg nel token ........ {header.get('alg')!r} (accettato solo RS256)")
        print(f"      2. chiave pubblica ...... kid {header.get('kid')!r}")
        if "fonte" in info:
            print(f"         presa da ............. {info['fonte']}")
            print(f"         tipo ................. RSA {info['bit_chiave']} bit")
            print(f"      3. testo firmato ........ {info['byte_firmati']} byte (\"header.payload\")")
            print(f"         SHA-256 .............. {info['sha256']}")
            print(f"      4. firma nel token ...... {info['byte_firma']} byte, inizia con {info['firma_hex'][:32]}...")
            print("      5. verifica con la chiave PUBBLICA (RSASSA-PKCS1-v1_5, SHA-256)")
        print(f"      6. iss atteso ........... {args.issuer}")
        print()
        if errori:
            esito = 1
            for e in errori:
                print("  [KO] " + e)
        else:
            print("  [OK] firma RS256 valida, iss ed exp corretti" + (", aud presente" if args.audience else ""))
            print("       Il token e' stato emesso da chi possiede la chiave privata del realm e non e' stato modificato.")
    else:
        print("\nFirma: presente ma NON verificata (usa --verify --issuer ...).")
    print("=" * 60)
    sys.exit(esito)


if __name__ == "__main__":
    main()