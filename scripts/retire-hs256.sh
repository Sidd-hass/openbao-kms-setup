#!/usr/bin/env bash
# Step 2 of HS256 rotation: delete every HS256 secret except the active one.
source "$(dirname "$0")/lib.sh"
env=${1:-}; need_env "$env"
devops_login

cur=$(kv_get "$env" iris-sso)
ver=$(jq .data.metadata.version <<<"$cur")
old=$(jq -r '.data.data as $d | $d.hs256_secrets | keys - [$d.hs256_active_kid] | join(", ")' <<<"$cur")
[[ -n $old ]] || { info "$env: nothing to retire"; exit 0; }

info "$env: retiring HS256 secret(s): $old"
jq '.hs256_active_kid as $a | .hs256_secrets |= with_entries(select(.key == $a))' <(jq .data.data <<<"$cur") \
  | kv_put "$env" iris-sso "$ver"
