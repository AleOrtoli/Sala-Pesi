"""Accesso a HashiCorp Vault (AppRole + KV v2). L'app non ha segreti su disco
tranne role_id/secret_id di AppRole (permessi minimi, TTL del token breve)."""
import os

import hvac


class VaultError(RuntimeError):
    pass


def _read_secret_file(path: str) -> str:
    """Legge role_id/secret_id da file. Su Linux/macOS rifiuta file leggibili da altri utenti
    (fail-closed). Su Windows i permessi sono ACL NTFS: il controllo POSIX non si applica.
    Per file montati da un orchestratore (es. /run/secrets, 0444): GYM_ALLOW_LOOSE_SECRET_FILES=1.
    """
    if os.name != "nt" and os.environ.get("GYM_ALLOW_LOOSE_SECRET_FILES") != "1":
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            raise VaultError(
                f"{path}: permessi {oct(mode)} troppo ampi (il file e' leggibile da altri utenti). "
                f"Esegui: chmod 600 {path}"
            )
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def _secret_id() -> str:
    path = os.environ.get("VAULT_SECRET_ID_FILE")
    if path:
        return _read_secret_file(path)
    value = os.environ.get("VAULT_SECRET_ID")
    if not value:
        raise VaultError("VAULT_SECRET_ID_FILE / VAULT_SECRET_ID non impostato")
    return value


def _role_id() -> str:
    path = os.environ.get("VAULT_ROLE_ID_FILE")
    if path:
        return _read_secret_file(path)
    value = os.environ.get("VAULT_ROLE_ID")
    if not value:
        raise VaultError("VAULT_ROLE_ID_FILE / VAULT_ROLE_ID non impostato")
    return value


def get_client() -> hvac.Client:
    client = hvac.Client(
        url=os.environ["VAULT_ADDR"],
        # CA interna: TLS sempre verificato (mai verify=False)
        verify=os.path.abspath(os.environ["VAULT_CACERT"]) if os.environ.get("VAULT_CACERT") else True,
        timeout=5,
    )
    client.auth.approle.login(role_id=_role_id(), secret_id=_secret_id())
    if not client.is_authenticated():
        raise VaultError("Autenticazione AppRole su Vault fallita")
    return client


def read_kv(client: hvac.Client, mount: str, path: str) -> dict:
    try:
        resp = client.secrets.kv.v2.read_secret_version(
            path=path, mount_point=mount, raise_on_deleted_version=True
        )
    except hvac.exceptions.VaultError as exc:  # pragma: no cover
        raise VaultError(f"Lettura {mount}/{path} fallita: {exc}") from exc
    return resp["data"]["data"]
