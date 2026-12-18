# IRIS → ERPNext SSO: secrets management POC & runbook (DT / DevOps)

What this covers: storing the **IRIS RS256 public key** and our **HS256 internal
secret** in a secrets manager (OpenBao), giving the ERPNext servers read-only
access, delivering the secrets into `site_config.json`, audit logging,
rotation and rollback. Application code (JWT logic) is the developers' part.

## 1. What is in the POC

| Component | Role |
|---|---|
| `openbao` | Secrets manager (OpenBao 2.7.4, open-source Vault fork). Raft storage, real init/unseal, audit log declared in config |
| `agent-uat` / `agent-prod` | Stand in for the ERPNext UAT and production servers. Log in with AppRole, render `site_config.json` (0600), run a reload hook on change |
| `secret/erpnext/<env>/iris-sso` | IRIS public key(s) + fingerprints, HS256 secret(s), active kid |
| `secret/erpnext/<env>/site` | Other site secrets (db_name/db_password, demo values) |

Access model:

| Who | Can | Cannot |
|---|---|---|
| DevOps (`devops` user → `devops-admin`) | write/read/rollback ERPNext secrets, issue server credentials, read audit config | destroy versions, change policies, disable audit |
| ERPNext UAT server (AppRole `erpnext-uat`) | read `secret/erpnext/uat/*` | read prod, write anything, log in from any IP but its own |
| ERPNext prod server (AppRole `erpnext-prod`) | read `secret/erpnext/prod/*` | read UAT, write anything, log in from any IP but its own |
| Root token | — | revoked right after setup (regenerate only in an emergency with the unseal key holders) |

Every write uses check-and-set (`cas_required=true`), so two people can't overwrite each other blindly. 20 versions are kept for rollback.

## 2. Setup from zero

Docker is required. If `docker ps` says permission denied, log out and back in (you're
in the `docker` group already) or prefix commands with `sg docker -c "..."`.

```bash
cd ~/iris-erpnext-sso-poc
./scripts/00-up.sh                      # start OpenBao
./scripts/01-init-unseal.sh             # init (5 shares / threshold 3) + unseal
./scripts/02-configure.sh               # policies, AppRoles, DevOps user, revoke root

# TEST ONLY: play IRIS and make key pairs (IRIS normally sends just the .pub.pem)
./scripts/demo-make-iris-key.sh iris-uat-2026-12
./scripts/demo-make-iris-key.sh iris-prod-2026-12

./scripts/03-load-secrets.sh uat  iris-uat-2026-12  iris_side_demo/iris-uat-2026-12.pub.pem
./scripts/03-load-secrets.sh prod iris-prod-2026-12 iris_side_demo/iris-prod-2026-12.pub.pem
./scripts/04-start-agents.sh            # renders erpnext_side/sites/<env>.local/site_config.json

./scripts/verify.sh                     # 34 automated checks (does a real rotate+rollback on UAT)
./scripts/status.sh uat                 # what is stored (never prints secret values)
```

Start over: `./scripts/teardown.sh` (deletes everything, including unseal keys).

After any OpenBao restart it comes back **sealed**: run `./scripts/unseal.sh`.
Agents retry and recover on their own.

## 3. Procedures

### 3.1 Receiving the IRIS public key (first time or new environment)
1. IRIS sends the **public** key (`.pem`) and its key id, e.g. `iris-prod-2026-12`.
2. `./scripts/03-load-secrets.sh prod iris-prod-2026-12 /path/to/key.pub.pem`.
   The script refuses private keys, non-RSA keys and anything under 2048 bits.
3. **Phone IRIS** and read the printed SHA-256 fingerprint. They check it with
   `openssl pkey -pubin -in key.pub.pem -outform DER | sha256sum`.
   Go live only if it matches (protects against a swapped key in email).
4. If IRIS ever sends a private key: do not store it, tell them it is compromised, ask for a new pair.

### 3.2 Rotating the IRIS key (planned, e.g. yearly), with no downtime
1. IRIS sends the new public key with a **new** key id.
2. `./scripts/add-iris-key.sh prod iris-prod-2027-12 new.pub.pem`, then confirm the fingerprint by phone.
   Both keys are trusted now; the server gets the new key within ~15s.
3. IRIS switches signing to the new key (they put the new `kid` in the JWT header).
4. Once IRIS confirms, `./scripts/remove-iris-key.sh prod iris-prod-2026-12`.

### 3.3 Emergency: IRIS private key leaked
`./scripts/add-iris-key.sh` the replacement (if ready), then
`./scripts/remove-iris-key.sh prod <leaked-kid> --force`. Logins signed with the leaked
key fail within ~15s. Without a replacement, SSO stays down until IRIS sends one: expected.

### 3.4 Rotating our HS256 secret (planned, e.g. every 90 days, or if exposed)
1. `./scripts/rotate-hs256.sh prod`: new secret becomes active; old one kept verify-only.
2. Wait at least **inner-token TTL + clock leeway** (agree with the developers, e.g. 60s + 30s).
3. `./scripts/retire-hs256.sh prod`.

If exposed: do steps 1 and 3 back to back (tokens in flight fail; users just click again).

### 3.5 Rollback (a bad change went out)
1. `./scripts/status.sh prod` → see the version history.
2. `./scripts/rollback.sh prod <good-version>`: the old content is written as a **new** version
   (history is never rewritten, so the rollback can itself be undone).
3. The server re-renders within ~15s. Check with `status.sh`.

### 3.6 Rotating the ERPNext server's own login (AppRole secret_id, expires after 90 days)
`./scripts/rotate-agent-secret-id.sh prod`: issues a new one, restarts the agent,
confirms it logs in, and only then destroys the old one.

### 3.7 Reading the audit log
```bash
docker compose exec -T openbao cat /openbao/logs/audit.log \
 | jq -c 'select(.type=="response") | {time, who: .auth.display_name, from: .request.remote_address, op: .request.operation, path: .request.path, error}'
```
Secret values appear only as `hmac-sha256:...`, never in plain text.

## 4. Contract with the developers

The agent writes this into `sites/<site>/site_config.json`; the app reads
`frappe.conf.get("iris_sso")`. **They must not hardcode keys anywhere.**

```json
"iris_sso": {
  "hs256_active_kid": "hs-20261218044934",
  "hs256_secrets":    { "<kid>": "<secret>" },
  "iris_public_keys": { "<kid>": "-----BEGIN PUBLIC KEY-----..." }
}
```
What the developers need to do so rotation works:
- sign inner tokens with `hs256_secrets[hs256_active_kid]` and put `kid` in the header;
- verify inner tokens with `hs256_secrets[kid from header]` (any key in the map);
- verify the IRIS token with `iris_public_keys[kid from header]`, `algorithms=["RS256"]` only;
- re-read the config when it changes (the reload hook runs `bench restart` or similar).

Ask IRIS to put a `kid` in their JWT header.

## 5. POC vs production

| POC | Production |
|---|---|
| Unseal keys + root token in `.state/init.json` | 5 shares to 5 custodians (PGP-encrypted, `-pgp-keys`), 3 needed. Or **auto-unseal with a KMS/HSM** (cloud KMS, or an HSM via PKCS#11): this is where a KMS fits |
| One OpenBao node, HTTP | 3-node raft cluster, TLS on the listener, firewall: only ERPNext servers + DevOps reach 8200 |
| `devops` userpass password in `.state/` | OIDC/LDAP login per person, MFA, one policy per team |
| secret_id in a file, kept after reading | Response-wrapped secret_id delivered once, `remove_secret_id_file_after_reading = true` |
| Reload hook writes `reload.log` | `bench restart` / `supervisorctl restart all` |
| Agents are containers with fixed IPs | Agent runs as a systemd service on each ERPNext server, file owned by the frappe user, AppRole bound to the server's real IP |
| Audit log in a Docker volume | Shipped to central logging, alerts on denied reads and on any write to `prod/` |
| Storage in a Docker volume | Scheduled raft snapshots (`bao operator raft snapshot save`), encrypted, stored off-box, restore tested |

## 6. Files

```
docker-compose.yml               OpenBao + 2 agents, fixed network 10.213.77.0/24
openbao/config/server.hcl        server config (raft, listener, audit device)
openbao/policies/*.hcl           devops-admin, erpnext-<env>-read
agent/agent.hcl                  AppRole auto-auth, template, reload hook
agent/templates/site_config.json.ctmpl
scripts/                         00-04 setup, rotate/retire/add/remove/rollback/status, verify, teardown
.state/                          LOCAL SECRETS (unseal keys, DevOps creds), git-ignored
```
