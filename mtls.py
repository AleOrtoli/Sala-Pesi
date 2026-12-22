"""Contesto TLS di Flask con autenticazione reciproca (mTLS).

Flask accetta solo chi presenta un certificato firmato dalla nostra CA con uso 'clientAuth' (quello di Apache).

Perche' c'e' codice con ctypes: Apache sceglie il certificato client da presentare in base all'elenco di CA che
il server annuncia nella richiesta di certificato. Il modulo ssl di Python non lo annuncia e non offre un modo
per farlo: senza elenco Apache non invia nulla e Flask chiude la connessione (502). Qui chiamiamo direttamente
SSL_CTX_set_client_CA_list di OpenSSL. Il puntatore al contesto si legge dall'oggetto Python e si controlla
prima dell'uso: se qualcosa non torna il server NON parte (fail closed).
"""
import ctypes
import ctypes.util
import os
import ssl
import sys

import _ssl

BASE = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(BASE, "certs", "flask-fullchain.crt")
KEY = os.path.join(BASE, "keys", "flask.key")
CA = os.path.join(BASE, "certs", "ca-chain.crt")


def _libssl():
    """Trova la libssl usata da _ssl. Su Windows prima nelle cartelle di Python (percorso completo), poi per nome:
    cercare per nome puo' trovare la copia di OpenSSL di Git (nel PATH), diversa da quella di Python."""
    if os.name == "nt":
        names = ["libssl-3-x64.dll", "libssl-3.dll", "libssl-1_1-x64.dll", "libssl-1_1.dll"]
        dirs = []
        for root in (sys.base_prefix, os.path.dirname(sys.executable), sys.prefix):
            for sub in ("DLLs", ""):
                d = os.path.join(root, sub) if sub else root
                if d not in dirs and os.path.isdir(d):
                    dirs.append(d)
        for d in dirs:
            for n in names:
                full = os.path.join(d, n)
                if os.path.isfile(full):
                    try:
                        return ctypes.CDLL(full), full
                    except OSError:
                        continue
        for n in names:
            try:
                return ctypes.CDLL(n), n + " (dal PATH)"
            except OSError:
                continue
    else:
        for n in (ctypes.util.find_library("ssl"), "libssl.so.3", "libssl.so.1.1"):
            if n:
                try:
                    return ctypes.CDLL(n), n
                except OSError:
                    continue
    raise RuntimeError("mTLS: libreria OpenSSL (libssl) non trovata")


def _announce_client_cas(ctx: ssl.SSLContext, cafile: str) -> None:
    lib, where = _libssl()
    ptr_size = ctypes.sizeof(ctypes.c_void_p)
    # PySSLContext: PyObject_HEAD (rifcount + tipo) seguito da SSL_CTX *ctx
    ctx_ptr = ctypes.c_void_p.from_address(id(ctx) + 2 * ptr_size).value
    if not ctx_ptr:
        raise RuntimeError("mTLS: puntatore SSL_CTX non valido")
    lib.SSL_CTX_get_verify_mode.restype = ctypes.c_int
    lib.SSL_CTX_get_verify_mode.argtypes = [ctypes.c_void_p]
    # Controllo di coerenza: CERT_REQUIRED = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT = 3
    mode = lib.SSL_CTX_get_verify_mode(ctx_ptr)
    if mode != 3:
        raise RuntimeError(
            "mTLS: il puntatore al contesto non e' quello atteso (modo di verifica %s invece di 3). "
            "libssl usata: %s; _ssl: %s; %s" % (mode, where, getattr(_ssl, "__file__", "incorporato"), sys.version.split()[0])
        )
    lib.SSL_load_client_CA_file.restype = ctypes.c_void_p
    lib.SSL_load_client_CA_file.argtypes = [ctypes.c_char_p]
    stack = lib.SSL_load_client_CA_file(cafile.encode())
    if not stack:
        raise RuntimeError("mTLS: impossibile leggere le CA da " + cafile)
    lib.SSL_CTX_set_client_CA_list.restype = None
    lib.SSL_CTX_set_client_CA_list.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.SSL_CTX_set_client_CA_list(ctx_ptr, stack)  # OpenSSL prende possesso dell'elenco


def server_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERT, KEY)
    ctx.load_verify_locations(CA)
    ctx.verify_mode = ssl.CERT_REQUIRED
    _announce_client_cas(ctx, CA)
    return ctx