#!/usr/bin/env bash
# TEST ONLY: plays the IRIS team and makes an RSA key pair.
# In real life IRIS generates this on their side and sends us only the .pub.pem.
# The private key stays in iris_side_demo/ just so the POC can be tested end to end.
source "$(dirname "$0")/lib.sh"
kid=${1:?usage: demo-make-iris-key.sh KID [BITS]   e.g. iris-2026-12}
bits=${2:-2048}
dir="$POC_DIR/iris_side_demo"; mkdir -p "$dir"
[[ -e $dir/$kid.key.pem ]] && die "$dir/$kid.key.pem already exists"
openssl genpkey -algorithm RSA -pkeyopt "rsa_keygen_bits:$bits" -out "$dir/$kid.key.pem" 2>/dev/null
openssl pkey -in "$dir/$kid.key.pem" -pubout -out "$dir/$kid.pub.pem"
chmod 644 "$dir/$kid.pub.pem"
info "IRIS (demo) key pair $kid, RSA-$bits"
echo "    public key (what IRIS sends us): $dir/$kid.pub.pem"
echo "    sha256 fingerprint:              $(fingerprint "$dir/$kid.pub.pem")"
