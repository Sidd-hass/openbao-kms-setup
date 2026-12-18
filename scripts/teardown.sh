#!/usr/bin/env bash
# Destroy the whole POC: containers, OpenBao data + audit volumes, all local state.
source "$(dirname "$0")/lib.sh"
if [[ ${1:-} != -y ]]; then
  read -r -p "Delete ALL POC data (OpenBao storage, unseal keys, rendered configs)? [y/N] " a
  [[ $a == [yY] ]] || exit 1
fi
dc down -v --remove-orphans
rm -rf "$STATE" "$POC_DIR/iris_side_demo"
rm -f "$POC_DIR"/agent/creds/*/role_id "$POC_DIR"/agent/creds/*/secret_id
rm -f "$POC_DIR"/erpnext_side/sites/*/site_config.json "$POC_DIR"/erpnext_side/sites/*/reload.log
info "torn down"
