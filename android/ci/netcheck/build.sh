#!/usr/bin/env bash
# Build an independent UID for Android's resolver, without adding a release/debug dependency.
set -euo pipefail
cd "$(dirname "$0")"
out="$RUNNER_TEMP/netcheck"
tools="$ANDROID_HOME/build-tools/37.0.0"
api="$(find "$ANDROID_HOME/platforms" -maxdepth 2 -name android.jar | sort -V | tail -1)"
mkdir -p "$out"/{classes,dex}
javac --release 8 -classpath "$api" -d "$out/classes" Check.java
"$tools/d8" --lib "$api" --min-api 29 --output "$out/dex" "$out"/classes/org/ruleproxy/netcheck/*.class
"$tools/aapt2" link -I "$api" --manifest AndroidManifest.xml -o "$out/base.apk"
cd "$out"
(cd dex && zip -q -0 ../base.apk classes.dex)
"$tools/zipalign" -f 4 base.apk aligned.apk
# One disposable, non-product key per job. Never read release credentials here.
keytool -genkeypair -keystore test.p12 -storepass ephemeral -keypass ephemeral \
  -alias fixture -keyalg RSA -keysize 2048 -validity 7 -dname "CN=NetCheck test only" -noprompt
"$tools/apksigner" sign --ks test.p12 --ks-pass pass:ephemeral --out netcheck.apk aligned.apk
"$tools/apksigner" verify --print-certs netcheck.apk
sha256sum netcheck.apk | tee netcheck.apk.sha256
