#!/usr/bin/env bash
# First load of the SSO secrets for one environment:
#   * validates the IRIS public key (RSA, >= 2048 bit, not a private key)
#   * generates a fresh 512-bit HS256 secret (never printed)
#   * writes both to secret/erpnext/<env>/iris-sso (create-only: fails if it exists)
source "$(dirname "$0")/lib.sh"
env=${1:-}; kid=${2:-}; pem=${3:-}
need_env "$env"
[[ -n $kid && -n $pem ]] || die "usage: 03-load-secrets.sh <uat|prod> <iris-key-id> <iris-public-key.pem>"

bits=$(validate_pub_pem "$pem")
fp=$(fingerprint "$pem")
hskid=$(new_hs256_kid)
devops_login

info "loading SSO secrets for $env"
new_hs256_secret | jq -n \
    --arg kid "$kid" --rawfile pem "$pem" --arg fp "$fp" --argjson bits "$bits" \
    --arg hskid "$hskid" --arg now "$(date -u +%FT%TZ)" --rawfile hs /dev/stdin '{
      hs256_active_kid: $hskid,
      hs256_secrets:    {($hskid): $hs},
      iris_public_keys: {($kid): $pem},
      iris_key_info:    {($kid): {fingerprint_sha256: $fp, bits: $bits, added: $now}}
    }' \
  | kv_put "$env" iris-sso 0
echo "    IRIS key   : $kid (RSA-$bits)"
echo "    fingerprint: $fp"
echo "    HS256 kid  : $hskid (value not shown)"
echo
echo "Before go-live: read the fingerprint to IRIS over the phone and get them to confirm it."
