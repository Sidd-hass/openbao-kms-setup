# OpenBao server (POC). Production differences are listed in RUNBOOK.md:
# TLS on the listener, 3-node raft, auto-unseal via KMS/HSM.
ui            = false
disable_mlock = true

storage "raft" {
  path    = "/openbao/file"
  node_id = "bao-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true   # POC only. Production: tls_cert_file / tls_key_file
}

# Audit log: every request/response, with secret values HMAC'd (not plain text).
# OpenBao only allows audit devices declared here, so no token can switch auditing off.
audit "file" "file" {
  description = "all secret access"
  options = {
    file_path = "/openbao/logs/audit.log"
  }
}

api_addr    = "http://10.213.77.10:8200"
cluster_addr = "http://10.213.77.10:8201"
