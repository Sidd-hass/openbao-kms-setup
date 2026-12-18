#!/usr/bin/env bash
# Start the agents (= the ERPNext servers) and wait for site_config.json to appear.
source "$(dirname "$0")/lib.sh"
info "starting agent-uat and agent-prod"
dc up -d agent-uat agent-prod
for env in uat prod; do
  f=$(rendered_file "$env")
  wait_until 60 "$f" test -s "$f" || { dc logs --tail 30 "agent-$env"; die "agent-$env did not render"; }
  echo "    $env: $f  (mode $(stat -c %a "$f"))"
done
