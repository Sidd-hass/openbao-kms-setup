# shellcheck shell=bash
# Shared helpers. Sourced by every script; not run directly.
#
# Secret handling rules followed by all scripts:
#   * umask 077: every file we create is 0600 / dirs 0700
#   * tokens live in header files (.state/*.hdr) passed to curl with -H @file,
#     secrets travel through pipes/stdin: nothing secret ever appears in argv (ps)

set -euo pipefail
umask 077

POC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="$POC_DIR/.state"
BAO_ADDR="${BAO_ADDR:-http://127.0.0.1:8200}"
export HOST_UID="$(id -u)" HOST_GID="$(id -g)"
mkdir -p "$STATE"

die()  { echo "error: $*" >&2; exit 1; }
info() { echo "==> $*"; }

dc() { docker compose -f "$POC_DIR/docker-compose.yml" --profile agents "$@"; }

need_env() {
  [[ ${1:-} == uat || ${1:-} == prod ]] || die "environment must be 'uat' or 'prod'"
}

# ---------------------------------------------------------------- HTTP API
# api METHOD PATH [curl args...]   uses $AUTH_HDR (a header file) if set
api() {
  local method=$1 path=$2; shift 2
  local auth=()
  [[ -n ${AUTH_HDR:-} ]] && auth=(-H "@$AUTH_HDR")
  curl -sS --fail-with-body -X "$method" "${auth[@]}" \
       -H 'Content-Type: application/json' "$BAO_ADDR/v1/$path" "$@"
}

# api_code METHOD PATH [curl args...]  -> prints only the HTTP status code
api_code() {
  local method=$1 path=$2; shift 2
  local auth=()
  [[ -n ${AUTH_HDR:-} ]] && auth=(-H "@$AUTH_HDR")
  curl -s -o /dev/null -w '%{http_code}' -X "$method" "${auth[@]}" \
       -H 'Content-Type: application/json' "$BAO_ADDR/v1/$path" "$@"
}

write_token_hdr() { # write_token_hdr FILE  (token on stdin)
  local tok; read -r tok
  printf 'X-Vault-Token: %s\n' "$tok" > "$1"
}

wait_for_server() {
  local i code
  for i in $(seq 1 60); do
    code=$(curl -s -o /dev/null -w '%{http_code}' "$BAO_ADDR/v1/sys/health" || true)
    [[ $code =~ ^(200|429|472|473|501|503)$ ]] && return 0
    sleep 1
  done
  die "OpenBao did not come up at $BAO_ADDR"
}

# Log in as the DevOps user (userpass) and cache a short-lived token.
devops_login() {
  AUTH_HDR="$STATE/devops.hdr"
  if [[ -f $AUTH_HDR ]] && [[ $(api_code GET auth/token/lookup-self) == 200 ]]; then
    return 0
  fi
  [[ -f $STATE/devops-password ]] || die "no DevOps credentials; run scripts/02-configure.sh first"
  jq -Rn 'input as $p | {password: $p}' < "$STATE/devops-password" \
    | AUTH_HDR='' api POST auth/userpass/login/devops -d @- \
    | jq -r .auth.client_token | write_token_hdr "$AUTH_HDR"
}

# ---------------------------------------------------------------- KV v2
kv_path() { echo "secret/data/erpnext/$1/$2"; }

# kv_get ENV NAME [VERSION]  -> full API response (data + metadata)
kv_get() {
  local q=""; [[ -n ${3:-} ]] && q="?version=$3"
  api GET "$(kv_path "$1" "$2")$q"
}

# kv_put ENV NAME CAS   (new data object as JSON on stdin)
# CAS = current version (0 = create only). Rejects the write if someone else
# changed the secret in the meantime.
kv_put() {
  jq -c --argjson cas "$3" '{options: {cas: $cas}, data: .}' \
    | api POST "$(kv_path "$1" "$2")" -d @- \
    | jq -r '"    written: version \(.data.version)  at \(.data.created_time)"'
}

# ---------------------------------------------------------------- keys
new_hs256_secret() { openssl rand -base64 64 | tr -d '\n=' | tr '+/' '-_'; }  # 512-bit
new_hs256_kid()    { echo "hs-$(date -u +%Y%m%d%H%M%S)"; }

# validate_pub_pem FILE  -> prints key size; dies if unsafe/invalid
validate_pub_pem() {
  local f=$1 bits
  [[ -r $f ]] || die "cannot read $f"
  if grep -q 'PRIVATE KEY' "$f"; then
    die "$f is a PRIVATE key. Do NOT store it. Tell IRIS it is compromised: they must generate a new key pair and send only the public key."
  fi
  openssl rsa -pubin -in "$f" -noout 2>/dev/null || die "$f is not an RSA public key in PEM format"
  bits=$(openssl rsa -pubin -in "$f" -text -noout 2>/dev/null | sed -n 's/.*(\([0-9]*\) bit).*/\1/p' | head -1)
  (( bits >= 2048 )) || die "RSA key is ${bits} bits; minimum is 2048"
  echo "$bits"
}

# SHA-256 of the DER public key. IRIS can reproduce it with the same command.
fingerprint() { openssl pkey -pubin -in "$1" -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1; }

# wait_until TIMEOUT_SECONDS DESCRIPTION CMD...  (retries CMD every 2s)
wait_until() {
  local t=$1 what=$2; shift 2
  local end=$((SECONDS + t))
  while (( SECONDS < end )); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 2
  done
  echo "timed out after ${t}s waiting for: $what" >&2
  return 1
}

rendered_file() { echo "$POC_DIR/erpnext_side/sites/$1.local/site_config.json"; }
