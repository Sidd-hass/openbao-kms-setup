#!/usr/bin/env bash
# One-time: configure OpenBao with the root token, then REVOKE the root token.
#
#   * checks the audit log (declared in server.hcl) is active
#   * KV v2 at secret/ (20 versions kept) history for rollback
#   * policies  devops-admin, erpnext-uat-read, erpnext-prod-read
#   * userpass  "devops" user -> devops-admin   (production: OIDC/LDAP + MFA)
#   * AppRole   erpnext-uat / erpnext-prod, login bound to that server's IP
#   * base site secrets (db_name/db_password demo values) per environment
source "$(dirname "$0")/lib.sh"
wait_for_server

[[ -f $STATE/configured ]] && die "already configured (scripts/teardown.sh to start over)"
[[ $(curl -s "$BAO_ADDR/v1/sys/seal-status" | jq -r .sealed) == false ]] || die "OpenBao is sealed; run scripts/unseal.sh"

AUTH_HDR="$STATE/root.hdr"
jq -r .root_token "$STATE/init.json" | write_token_hdr "$AUTH_HDR"
trap 'rm -f "$STATE/root.hdr"' EXIT

info "audit log: declared in openbao/config/server.hcl (cannot be disabled via API)"
api GET sys/audit | jq -r '.data | to_entries[] | "    \(.key) type=\(.value.type) path=\(.value.options.file_path)"'

info "KV v2 engine at secret/ (keeps 20 versions per secret)"
mount=$(api GET sys/mounts/secret 2>/dev/null || true)   # OpenBao ships a kv-v2 mount at secret/
if [[ -z $mount ]]; then
  echo '{"type":"kv","options":{"version":"2"}}' | api POST sys/mounts/secret -d @- >/dev/null
else
  jq -e '.data.type == "kv" and .data.options.version == "2"' <<<"$mount" >/dev/null \
    || die "secret/ is mounted but is not kv version 2"
fi
echo '{"max_versions":20,"cas_required":true}' | api POST secret/config -d @- >/dev/null

info "policies"
jq -Rs '{policy: .}' "$POC_DIR/openbao/policies/devops-admin.hcl" | api PUT sys/policies/acl/devops-admin -d @- >/dev/null
for env in uat prod; do
  sed "s/__ENV__/$env/g" "$POC_DIR/openbao/policies/erpnext-read.hcl.tmpl" \
    | jq -Rs '{policy: .}' | api PUT "sys/policies/acl/erpnext-$env-read" -d @- >/dev/null
done

info "DevOps login (userpass user 'devops', policy devops-admin, 1h tokens)"
echo '{"type":"userpass"}' | api POST sys/auth/userpass -d @- >/dev/null
openssl rand -base64 24 | tr -d '\n' > "$STATE/devops-password"
jq -Rn 'input as $p | {password: $p, token_policies: "devops-admin", token_ttl: "1h", token_max_ttl: "8h"}' \
  < "$STATE/devops-password" | api POST auth/userpass/users/devops -d @- >/dev/null

info "AppRoles for the ERPNext servers"
echo '{"type":"approle"}' | api POST sys/auth/approle -d @- >/dev/null
declare -A SERVER_IP=([uat]=10.213.77.21 [prod]=10.213.77.22)
for env in uat prod; do
  ip=${SERVER_IP[$env]}
  jq -n --arg env "$env" --arg cidr "$ip/32" '{
      token_policies: "erpnext-\($env)-read",
      token_ttl: "1h", token_max_ttl: "4h",
      secret_id_ttl: "2160h",
      secret_id_bound_cidrs: [$cidr],
      token_bound_cidrs: [$cidr]
    }' | api POST "auth/approle/role/erpnext-$env" -d @- >/dev/null
  creds="$POC_DIR/agent/creds/$env"
  api GET "auth/approle/role/erpnext-$env/role-id" | jq -r .data.role_id > "$creds/role_id"
  resp=$(api POST "auth/approle/role/erpnext-$env/secret-id")
  jq -r .data.secret_id <<<"$resp" > "$creds/secret_id"
  jq -r .data.secret_id_accessor <<<"$resp" > "$STATE/$env-secret-id-accessor"
  echo "    erpnext-$env: login only from $ip, read-only on secret/erpnext/$env/*"
done

info "base site secrets (demo db values) per environment"
for env in uat prod; do
  openssl rand -base64 24 | tr -d '\n' \
    | jq -Rn --arg db "_${env}_erpnext" 'input as $pw | {db_name: $db, db_password: $pw}' \
    | kv_put "$env" site 0
done

info "revoking the root token (regenerate only in an emergency: bao operator generate-root)"
api POST auth/token/revoke-self >/dev/null
date -u +%FT%TZ > "$STATE/configured"
info "done. Next: scripts/demo-make-iris-key.sh, then scripts/03-load-secrets.sh"
