#!/usr/bin/env bash
# What is stored for an environment: key ids, fingerprints, version history.
# Never prints secret values.
source "$(dirname "$0")/lib.sh"
env=${1:-}; need_env "$env"
devops_login

cur=$(kv_get "$env" iris-sso)
echo "== secret/erpnext/$env/iris-sso  (current version $(jq .data.metadata.version <<<"$cur"))"
jq -r '.data.data as $d |
  "HS256 secrets (values hidden):",
  ($d.hs256_secrets | keys[] | "  \(.)\(if . == $d.hs256_active_kid then "   <- active (signs new tokens)" else "   verify-only, retire after grace period" end)"),
  "IRIS public keys:",
  ($d.iris_key_info | to_entries[] | "  \(.key)   RSA-\(.value.bits)   added \(.value.added)\n      sha256 \(.value.fingerprint_sha256)")' <<<"$cur"

echo "== version history"
api GET "secret/metadata/erpnext/$env/iris-sso" \
  | jq -r '.data.versions | to_entries | sort_by(.key | tonumber)[] |
      "  v\(.key)  \(.value.created_time)\(if .value.destroyed then "  DESTROYED" elif .value.deletion_time != "" then "  deleted" else "" end)"'

f=$(rendered_file "$env")
echo "== rendered on the ERPNext $env server"
if [[ -f $f ]]; then
  echo "  $f  mode $(stat -c %a "$f")  modified $(date -u -r "$f" +%FT%TZ)"
  jq -r '.iris_sso | "  active HS256 kid: \(.hs256_active_kid)   HS256 kids: \(.hs256_secrets | keys | join(", "))   IRIS kids: \(.iris_public_keys | keys | join(", "))"' "$f"
else
  echo "  (not rendered yet)"
fi
