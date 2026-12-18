#!/usr/bin/env bash
# One-time: initialise OpenBao (5 unseal key shares, any 3 unseal it), then unseal.
#
# POC: the shares and the initial root token are kept in .state/init.json (0600).
# Production: give each share to a different custodian (PGP-encrypted), or use
# auto-unseal with a KMS/HSM so no human holds unseal keys. See RUNBOOK.md.
source "$(dirname "$0")/lib.sh"
wait_for_server

if [[ $(curl -s "$BAO_ADDR/v1/sys/init" | jq -r .initialized) == true ]]; then
  info "already initialised"
else
  info "initialising (5 shares, threshold 3)"
  echo '{"secret_shares": 5, "secret_threshold": 3}' \
    | api PUT sys/init -d @- > "$STATE/init.json"
  info "unseal keys + initial root token saved to $STATE/init.json (mode 0600)"
fi

exec "$POC_DIR/scripts/unseal.sh"
