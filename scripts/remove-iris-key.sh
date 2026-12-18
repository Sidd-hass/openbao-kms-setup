#!/usr/bin/env bash
# IRIS key rotation, step 2 (or emergency revocation): stop trusting an IRIS key.
source "$(dirname "$0")/lib.sh"
env=${1:-}; kid=${2:-}
need_env "$env"
[[ -n $kid ]] || die "usage: remove-iris-key.sh <uat|prod> <key-id> [--force]"
force=${3:-}
devops_login
cur=$(kv_get "$env" iris-sso)
ver=$(jq .data.metadata.version <<<"$cur")
jq -e --arg kid "$kid" '.data.data.iris_public_keys | has($kid)' <<<"$cur" >/dev/null || die "no IRIS key $kid in $env"
if (( $(jq '.data.data.iris_public_keys | length' <<<"$cur") == 1 )) && [[ $force != --force ]]; then
  die "$kid is the only IRIS key: removing it stops every SSO login (add --force for an emergency revoke)"
fi

info "$env: removing IRIS key $kid"
jq --arg kid "$kid" 'del(.iris_public_keys[$kid], .iris_key_info[$kid])' <(jq .data.data <<<"$cur") \
  | kv_put "$env" iris-sso "$ver"
