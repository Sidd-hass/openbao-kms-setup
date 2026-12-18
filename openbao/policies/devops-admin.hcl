# DevOps: manage ERPNext SSO secrets. Can write, read, roll back and list versions.
# Deliberately CANNOT permanently destroy versions or delete metadata,
# so history (and rollback) is always available.

path "secret/data/erpnext/*" {
  capabilities = ["create", "read", "update", "patch", "list"]
}

path "secret/metadata/erpnext/*" {
  capabilities = ["read", "list"]
}

path "secret/metadata/" {
  capabilities = ["list"]
}

path "secret/undelete/erpnext/*" {
  capabilities = ["update"]
}

# Issue / inspect credentials for the ERPNext servers' AppRoles
path "auth/approle/role/+/role-id" {
  capabilities = ["read"]
}

path "auth/approle/role/+/secret-id" {
  capabilities = ["update"]
}

path "auth/approle/role/+/secret-id-accessor/destroy" {
  capabilities = ["update"]
}

# Read-only view of policies and audit devices
path "sys/policies/acl/*" {
  capabilities = ["read", "list"]
}

path "sys/audit" {
  capabilities = ["read", "sudo"]
}
