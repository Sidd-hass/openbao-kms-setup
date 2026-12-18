#!/usr/bin/env bash
# Automated checks that every secrets-management requirement is met.
# NOTE: section 8 performs a real HS256 rotation + rollback on UAT.
source "$(dirname "$0")/lib.sh"
set +e
PASS=0 FAIL=0
ok()  { echo "  PASS  $*"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL  $*"; FAIL=$((FAIL + 1)); }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }

agent_bao() { # agent_bao ENV 'bao args'   runs bao inside the agent container with ITS token
  dc exec -T "agent-$1" sh -c "BAO_TOKEN=\$(cat /tmp/agent-token) bao $2"
}

echo "1. Secrets manager running"
check "OpenBao initialised and unsealed" \
  test "$(curl -s "$BAO_ADDR/v1/sys/seal-status" | jq -r '.initialized and (.sealed | not)')" = true
jq -r .root_token "$STATE/init.json" | write_token_hdr "$STATE/oldroot.hdr"
check "initial root token revoked" test "$(AUTH_HDR="$STATE/oldroot.hdr" api_code GET auth/token/lookup-self)" = 403
rm -f "$STATE/oldroot.hdr"

devops_login
echo "2. IRIS public key + HS256 secret stored, separate per environment"
for env in uat prod; do
  check "$env: iris-sso secret exists with an IRIS key and an active HS256 secret" \
    jq -e '.data.data | (.iris_public_keys | length > 0) and (.hs256_secrets[.hs256_active_kid] | length >= 80)' \
    <(kv_get "$env" iris-sso)
done
check "UAT and prod HS256 secrets are different" test \
  "$(kv_get uat iris-sso | jq -r '.data.data.hs256_secrets[]' | sha256sum)" != \
  "$(kv_get prod iris-sso | jq -r '.data.data.hs256_secrets[]' | sha256sum)"

echo "3. Access policies"
for env in uat prod; do
  other=$([[ $env == uat ]] && echo prod || echo uat)
  check "$env server can read its own secrets" agent_bao "$env" "read -format=json secret/data/erpnext/$env/iris-sso"
  out=$(agent_bao "$env" "read secret/data/erpnext/$other/iris-sso" 2>&1)
  if grep -q 'permission denied' <<<"$out"; then ok "$env server CANNOT read $other secrets"; else bad "$env server CANNOT read $other secrets ($out)"; fi
  out=$(echo '{"data":{"x":"y"},"options":{"cas":0}}' | dc exec -T "agent-$env" sh -c 'BAO_TOKEN=$(cat /tmp/agent-token) bao write secret/data/erpnext/'"$env"'/iris-sso -' 2>&1)
  if grep -q 'permission denied' <<<"$out"; then ok "$env server CANNOT write secrets"; else bad "$env server CANNOT write secrets ($out)"; fi
done
code=$(jq -n --rawfile r "$POC_DIR/agent/creds/uat/role_id" --rawfile s "$POC_DIR/agent/creds/uat/secret_id" \
        '{role_id: ($r|rtrimstr("\n")), secret_id: ($s|rtrimstr("\n"))}' \
      | AUTH_HDR='' api_code POST auth/approle/login -d @-)
if [[ $code != 200 ]]; then ok "UAT credentials rejected from any IP other than the UAT server (HTTP $code)"; else bad "UAT credentials worked from the wrong IP"; fi
check "DevOps CANNOT permanently destroy secret versions" \
  test "$(echo '{"versions":[1]}' | api_code POST secret/destroy/erpnext/uat/iris-sso -d @-)" = 403
check "DevOps CANNOT change policies" \
  test "$(echo '{"policy":"path \"*\" {capabilities=[\"sudo\"]}"}' | api_code PUT sys/policies/acl/devops-admin -d @-)" = 403
check "writes without check-and-set are rejected (no blind overwrites)" \
  test "$(echo '{"data":{"x":"y"}}' | api_code POST secret/data/erpnext/uat/iris-sso -d @-)" = 400

echo "4. Delivery into site_config.json"
for env in uat prod; do
  f=$(rendered_file "$env")
  check "$env: $f exists and is valid JSON" jq -e . "$f"
  check "$env: mode is 0600" test "$(stat -c %a "$f")" = 600
  check "$env: rendered active kid matches OpenBao" test \
    "$(jq -r .iris_sso.hs256_active_kid "$f")" = "$(kv_get "$env" iris-sso | jq -r .data.data.hs256_active_kid)"
done

echo "5. Audit log"
audit=$(dc exec -T openbao cat /openbao/logs/audit.log)
check "audit log records the UAT server reading its secrets" \
  jq -se 'map(select(.type == "response" and .request.path == "secret/data/erpnext/uat/iris-sso" and .error == null and (.auth.policies | index("erpnext-uat-read")))) | length > 0' <<<"$audit"
check "audit log records the prod server's DENIED attempt to read UAT secrets" \
  jq -se 'map(select(.type == "response" and .request.path == "secret/data/erpnext/uat/iris-sso" and (.error // "" | test("permission denied")) and (.auth.policies // [] | index("erpnext-prod-read")))) | length > 0' <<<"$audit"
check "audit log records DevOps writes" \
  jq -se 'map(select(.type == "response" and .request.operation == "create" and (.auth.display_name // "" | startswith("userpass-devops")))) | length > 0' <<<"$audit"
leak=$(kv_get uat iris-sso | jq -r '.data.data.hs256_secrets[]' | head -1 | { read -r s; grep -cF -- "$s" <<<"$audit"; })
if [[ $leak == 0 ]]; then ok "secret values do NOT appear in plain text in the audit log (HMAC'd)"; else bad "secret value found in audit log"; fi
echo "      last read by the UAT server:"
jq -sr 'map(select(.type == "response" and .request.path == "secret/data/erpnext/uat/iris-sso" and .error == null and (.auth.policies | index("erpnext-uat-read")))) | last
        | "      \(.time)  who=\(.auth.display_name)  from=\(.request.remote_address)  policy=\(.auth.policies | join(","))"' <<<"$audit"

echo "6. Bad input is refused"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out "$tmp/weak.key" 2>/dev/null
openssl pkey -in "$tmp/weak.key" -pubout -out "$tmp/weak.pub" 2>/dev/null
check "1024-bit IRIS key rejected"   sh -c "! '$POC_DIR/scripts/add-iris-key.sh' uat weak '$tmp/weak.pub'"
check "IRIS PRIVATE key rejected"    sh -c "! '$POC_DIR/scripts/add-iris-key.sh' uat priv '$tmp/weak.key'"
check "removing the last IRIS key refused without --force" \
  sh -c "! '$POC_DIR/scripts/remove-iris-key.sh' prod \$(jq -r '.iris_sso.iris_public_keys|keys[0]' '$(rendered_file prod)')"

echo "7. HS256 rotation reaches the server with no restart"
f=$(rendered_file uat)
old=$(jq -r .iris_sso.hs256_active_kid "$f")
reloads_before=$(wc -l < "$(dirname "$f")/reload.log" 2>/dev/null || echo 0)
sleep 1
"$POC_DIR/scripts/rotate-hs256.sh" uat >/dev/null
v_rotated=$(kv_get uat iris-sso | jq .data.metadata.version)
new=$(kv_get uat iris-sso | jq -r .data.data.hs256_active_kid)
check "new kid $new is active in site_config.json, old $old still present for grace period" \
  wait_until 45 "rotation rendered" jq -e --arg n "$new" --arg o "$old" \
    '.iris_sso.hs256_active_kid == $n and (.iris_sso.hs256_secrets | has($o))' "$f"
check "reload hook fired" test "$(wc -l < "$(dirname "$f")/reload.log")" -gt "$reloads_before"
"$POC_DIR/scripts/retire-hs256.sh" uat >/dev/null
check "after retire, only $new remains" \
  wait_until 45 "retire rendered" jq -e --arg n "$new" '.iris_sso.hs256_secrets | keys == [$n]' "$f"

echo "8. Rollback"
"$POC_DIR/scripts/rollback.sh" uat $((v_rotated - 1)) >/dev/null
check "rolled back: $old is active again on the server" \
  wait_until 45 "rollback rendered" jq -e --arg o "$old" '.iris_sso.hs256_active_kid == $o and (.iris_sso.hs256_secrets | keys == [$o])' "$f"
v_now=$(kv_get uat iris-sso | jq .data.metadata.version)
"$POC_DIR/scripts/rollback.sh" uat $((v_rotated + 1)) >/dev/null
check "rolled forward again: $new is active" \
  wait_until 45 "roll-forward rendered" jq -e --arg n "$new" '.iris_sso.hs256_active_kid == $n' "$f"
check "history kept: every change is a new version (now v$((v_now + 1)))" \
  test "$(kv_get uat iris-sso | jq .data.metadata.version)" -eq $((v_now + 1))

echo
echo "RESULT: $PASS passed, $FAIL failed"
(( FAIL == 0 ))
