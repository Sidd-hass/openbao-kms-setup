#!/usr/bin/env bash
# Unseal after every OpenBao restart. Needs 3 of the 5 key shares.
# Production: 3 custodians each submit their own share (bao operator unseal),
# or auto-unseal makes this script unnecessary.
source "$(dirname "$0")/lib.sh"
wait_for_server

if [[ $(curl -s "$BAO_ADDR/v1/sys/seal-status" | jq -r .sealed) == false ]]; then
  info "already unsealed"; exit 0
fi
[[ -f $STATE/init.json ]] || die "no $STATE/init.json; unseal manually with the custodians' key shares"

for i in 0 1 2; do
  jq -c --argjson i "$i" '{key: .keys_base64[$i]}' "$STATE/init.json" \
    | api PUT sys/unseal -d @- \
    | jq -r --argjson n $((i + 1)) '"    share \($n)/\(.t) accepted, sealed=\(.sealed)"'
done
[[ $(curl -s "$BAO_ADDR/v1/sys/seal-status" | jq -r .sealed) == false ]] || die "still sealed"
info "unsealed"
