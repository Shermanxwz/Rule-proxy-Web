#!/usr/bin/env bash
set -euo pipefail
umask 077
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
printf %s "$SIGNING_IDENTITY" | base64 -d > "$d/pair"
unset SIGNING_IDENTITY
openssl pkcs8 -topk8 -inform PEM -outform DER -in "$d/pair" -nocrypt -out "$d/key"
openssl x509 -in "$d/pair" -out "$d/cert"
tools="$ANDROID_HOME/build-tools/37.0.0"
version="$(python3 -c 'import sys; sys.path.insert(0, ".."); from ruleproxy import __version__; print(__version__)')"
apk="RuleProxy-${version}-android.apk"
"$tools/apksigner" sign --key "$d/key" --cert "$d/cert" --out "$apk" app/build/outputs/apk/release/app-release-unsigned.apk
"$tools/apksigner" verify -v --print-certs "$apk" | tee "$d/signature"
grep -F '758f738da6517c2fb29906802c9fd86c4a0634bce8a46fee2e42767d5d5ef9de' "$d/signature"
bash ci/verify.sh "$apk"
sha256sum "$apk" > "$apk.sha256"
