#!/usr/bin/env bash
set -euo pipefail
# One ephemeral CA on this runner. Only the debug build trusts its leaf.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=loopback  -addext 'subjectAltName=IP:10.0.2.2,IP:127.0.0.1'  -keyout "$RUNNER_TEMP/dav.key" -out "$RUNNER_TEMP/dav.crt" 2>/dev/null
mkdir -p app/src/debug/res/{raw,xml}
cp "$RUNNER_TEMP/dav.crt" app/src/debug/res/raw/ci_dav.crt
cat > app/src/debug/res/xml/network.xml <<'XML'
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="false">127.0.0.1</domain>
        <domain includeSubdomains="false">10.0.2.2</domain>
        <trust-anchors><certificates src="@raw/ci_dav" /></trust-anchors>
    </domain-config>
</network-security-config>
XML
