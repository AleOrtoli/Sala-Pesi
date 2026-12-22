ui            = false
disable_mlock = true

storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address       = "172.28.20.10:8200"
  tls_cert_file = "/certs/vault-fullchain.crt"
  tls_key_file  = "/keys/vault.key"
  tls_min_version = "tls12"
}

api_addr = "https://127.0.0.1:8200"
