#!/usr/bin/env bash
# Build an independent UID for Android's resolver, without adding a release/debug dependency.
set -euo pipefail
cd "$(dirname "$0")"
out="$RUNNER_TEMP/netcheck"
tools="$ANDROID_HOME/build-tools/37.0.0"
api="$(find "$ANDROID_HOME/platforms" -maxdepth 2 -name android.jar | sort -V | tail -1)"
src="$PWD"
mkdir -p "$out"/{classes,dex,res/raw,res/xml}
# Private key stays on the ephemeral runner. Only the separate browser probe
# trusts this certificate for the two fixture names.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=webapp.example.net \
    -addext 'subjectAltName=DNS:webapp.example.net,DNS:browser.example.net' \
    -keyout "$out/web.key" -out "$out/res/raw/web.crt" 2>/dev/null
cat > "$out/res/xml/web.xml" <<'EOF'
<network-security-config>
    <domain-config cleartextTrafficPermitted="false">
        <domain>webapp.example.net</domain>
        <domain>browser.example.net</domain>
        <trust-anchors><certificates src="@raw/web" /></trust-anchors>
    </domain-config>
</network-security-config>
EOF
"$tools/aapt2" compile --dir "$out/res" -o "$out/web.zip"
javac --release 8 -classpath "$api" -d "$out/classes" Check.java WebHost.java WebShell.java
"$tools/d8" --lib "$api" --min-api 29 --output "$out/dex" "$out"/classes/org/ruleproxy/netcheck/*.class
"$tools/aapt2" link -I "$api" --manifest AndroidManifest.xml -o "$out/base.apk" "$out/web.zip"
cd "$out"
(cd dex && zip -q -0 ../base.apk classes.dex)
"$tools/zipalign" -f 4 base.apk aligned.apk
# One disposable, non-product key per job. Never read release credentials here.
keytool -genkeypair -keystore test.p12 -storepass ephemeral -keypass ephemeral \
  -alias fixture -keyalg RSA -keysize 2048 -validity 7 -dname "CN=NetCheck test only" -noprompt
"$tools/apksigner" sign --ks test.p12 --ks-pass pass:ephemeral --out netcheck.apk aligned.apk
"$tools/apksigner" verify --print-certs netcheck.apk
sha256sum netcheck.apk | tee netcheck.apk.sha256

# Run the same probe from a second, separately installed Android identity.
# A synthetic UID without a PackageManager grant can be denied by netd.
sed -e 's/org.ruleproxy.netcheck/org.ruleproxy.second/g' \
    -e 's/android:name=".Check"/android:name="org.ruleproxy.netcheck.Check"/' \
    -e 's/RuleProxy NetCheck/RuleProxy Route Check/' \
    -e 's/org.ruleproxy.second.WebHost/org.ruleproxy.netcheck.WebHost/' \
    "$src/AndroidManifest.xml" > second.xml
"$tools/aapt2" link -I "$api" --manifest second.xml -o second-base.apk web.zip
(cd dex && zip -q -0 ../second-base.apk classes.dex)
"$tools/zipalign" -f 4 second-base.apk second-aligned.apk
"$tools/apksigner" sign --ks test.p12 --ks-pass pass:ephemeral --out second.apk second-aligned.apk
"$tools/apksigner" verify second.apk

"$tools/aapt2" link -I "$api" --manifest "$src/shell.xml" -o web-base.apk
(cd dex && zip -q -0 ../web-base.apk classes.dex)
"$tools/zipalign" -f 4 web-base.apk web-aligned.apk
"$tools/apksigner" sign --ks test.p12 --ks-pass pass:ephemeral --out web.apk web-aligned.apk
"$tools/apksigner" verify web.apk

# Reuse the tested classes for manual QA on an isolated device. No test
# certificates, keys or debug network policies leave the runner.
mkdir device
sed -e 's|webapp.example.net/pinned|www.example.com/|g' -e 's|webapp.example.net|www.example.com|g' \
  "$src/shell.xml" > device-web.xml
sed 's/ android:networkSecurityConfig="@xml\/web"//' "$src/AndroidManifest.xml" > device-host.xml
sed -e 's/org.chromium.webapk.ruleproxytest/org.chromium.webapk.ruleproxychrome/' \
    -e 's/label="Web Notes"/label="Web Chrome Check"/' \
    -e 's/value="org.ruleproxy.netcheck"/value="com.android.chrome"/' \
    device-web.xml > device-chrome.xml
sed 's/ android:networkSecurityConfig="@xml\/web"//' second.xml > device-second.xml
for part in web host chrome second; do
  "$tools/aapt2" link -I "$api" --manifest "device-$part.xml" -o device-$part-base.apk
  (cd dex && zip -q -0 ../device-$part-base.apk classes.dex)
  "$tools/zipalign" -f 4 device-$part-base.apk device-$part-aligned.apk
  "$tools/apksigner" sign --ks test.p12 --ks-pass pass:ephemeral --out "device/$part.apk" device-$part-aligned.apk
  "$tools/apksigner" verify "device/$part.apk"
done
(cd device && sha256sum host.apk web.apk chrome.apk second.apk > SHA256SUMS)
