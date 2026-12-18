#!/usr/bin/env bash
# Step 1 of HS256 rotation: add a NEW secret and make it active.
# The old secret stays (verify-only) so tokens issued a few seconds ago still
# validate. After token TTL + clock leeway, run retire-hs256.sh.
source "$(dirname "$0")/lib.sh"
env=${1:-}; need_env "$env"
devops_login

cur=$(kv_get "$env" iris-sso)
ver=$(jq .data.metadata.version <<<"$cur")
(( $(jq '.data.data.hs256_secrets | length' <<<"$cur") == 1 )) \
  || die "an older HS256 secret is still present; run retire-hs256.sh $env first"
old=$(jq -r .data.data.hs256_active_kid <<<"$cur")
new=$(new_hs256_kid)
[[ $new != "$old" ]] || die "kid collision, retry in a second"

info "$env: rotating HS256 secret  $old -> $new"
new_hs256_secret | jq --arg kid "$new" --rawfile hs /dev/stdin \
    '.hs256_secrets[$kid] = $hs | .hs256_active_kid = $kid' <(jq .data.data <<<"$cur") \
  | kv_put "$env" iris-sso "$ver"
echo "    agent re-renders site_config.json within ~15s; new tokens are signed with $new"
echo "    $old still verifies. After token TTL + leeway: scripts/retire-hs256.sh $env"
