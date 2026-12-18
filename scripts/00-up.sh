#!/usr/bin/env bash
# Start the OpenBao server (agents are started later, by 04-start-agents.sh).
source "$(dirname "$0")/lib.sh"
info "starting OpenBao"
docker compose -f "$POC_DIR/docker-compose.yml" up -d openbao
wait_for_server
info "OpenBao reachable at $BAO_ADDR"
curl -s "$BAO_ADDR/v1/sys/seal-status" | jq '{initialized, sealed, version}'
