#!/usr/bin/env bash
# Roll the SSO secrets of one environment back to an earlier version.
# Writes the old content as a NEW version (history is never rewritten),
# so a rollback can itself be rolled back.
source "$(dirname "$0")/lib.sh"
env=${1:-}; target=${2:-}
need_env "$env"
[[ $target =~ ^[0-9]+$ ]] || die "usage: rollback.sh <uat|prod> <version>   (see status.sh for versions)"
devops_login
ver=$(kv_get "$env" iris-sso | jq .data.metadata.version)
(( target < ver )) || die "version $target is not older than the current version $ver"
old=$(kv_get "$env" iris-sso "$target") || die "version $target not found"
jq -e '.data.metadata.destroyed or (.data.metadata.deletion_time != "")' <<<"$old" >/dev/null \
  && die "version $target was deleted/destroyed"

info "$env: rolling back to the content of version $target (current is $ver)"
jq .data.data <<<"$old" | kv_put "$env" iris-sso "$ver"
