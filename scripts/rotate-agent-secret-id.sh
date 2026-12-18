#!/usr/bin/env bash
# Rotate the AppRole secret_id the ERPNext server uses to log in to OpenBao
# (they expire after 90 days). Issue new -> restart agent -> confirm -> destroy old.
source "$(dirname "$0")/lib.sh"
env=${1:-}; need_env "$env"
devops_login
creds="$POC_DIR/agent/creds/$env"
old_acc_file="$STATE/$env-secret-id-accessor"

info "$env: issuing a new secret_id"
resp=$(api POST "auth/approle/role/erpnext-$env/secret-id")
jq -r .data.secret_id <<<"$resp" > "$creds/secret_id.new"
mv "$creds/secret_id.new" "$creds/secret_id"
new_acc=$(jq -r .data.secret_id_accessor <<<"$resp")

info "$env: restarting agent-$env with the new secret_id"
dc restart "agent-$env" >/dev/null
sleep 5
dc logs --since 10s "agent-$env" 2>&1 | grep -q "authentication successful" \
  || { dc logs --tail 20 "agent-$env"; die "agent-$env did not log in with the new secret_id; old one left in place"; }

if [[ -f $old_acc_file ]]; then
  info "$env: destroying the old secret_id"
  jq -n --rawfile a "$old_acc_file" '{secret_id_accessor: ($a | rtrimstr("\n"))}' \
    | api POST "auth/approle/role/erpnext-$env/secret-id-accessor/destroy" -d @- >/dev/null
fi
echo "$new_acc" > "$old_acc_file"
info "$env: done"
