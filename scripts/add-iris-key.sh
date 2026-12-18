#!/usr/bin/env bash
# IRIS key rotation, step 1: trust IRIS's NEW public key alongside the old one.
# Both keys validate until IRIS confirms they switched; then remove-iris-key.sh.
source "$(dirname "$0")/lib.sh"
env=${1:-}; kid=${2:-}; pem=${3:-}
need_env "$env"
[[ -n $kid && -n $pem ]] || die "usage: add-iris-key.sh <uat|prod> <new-key-id> <new-public-key.pem>"
[[ $kid =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "key id: 1-64 chars of A-Z a-z 0-9 . _ -"

bits=$(validate_pub_pem "$pem")
fp=$(fingerprint "$pem")
devops_login
cur=$(kv_get "$env" iris-sso)
ver=$(jq .data.metadata.version <<<"$cur")
jq -e --arg kid "$kid" '.data.data.iris_public_keys | has($kid)' <<<"$cur" >/dev/null \
  && die "key id $kid already exists in $env"
dup=$(jq -r --arg fp "$fp" '.data.data.iris_key_info | to_entries[] | select(.value.fingerprint_sha256 == $fp) | .key' <<<"$cur")
[[ -z $dup ]] || die "this exact key is already stored as $dup"

info "$env: adding IRIS key $kid (RSA-$bits)"
jq --arg kid "$kid" --rawfile pem "$pem" --arg fp "$fp" --argjson bits "$bits" --arg now "$(date -u +%FT%TZ)" \
    '.iris_public_keys[$kid] = $pem | .iris_key_info[$kid] = {fingerprint_sha256: $fp, bits: $bits, added: $now}' \
    <(jq .data.data <<<"$cur") \
  | kv_put "$env" iris-sso "$ver"
echo "    fingerprint: $fp   (confirm with IRIS by phone)"
echo "    trusted IRIS keys now: $(jq -r --arg k "$kid" '[.data.data.iris_public_keys | keys[]] + [$k] | join(", ")' <<<"$cur")"
