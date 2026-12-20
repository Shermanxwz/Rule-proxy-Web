# RuleProxy Android

Copyright 2026, AsteriskMETA contributors. Changes copyright 2026 RuleProxy contributors. SPDX-License-Identifier: GPL-3.0.

Derived from [AsteriskMETA v1.3.5](https://github.com/Asterisk4Magisk/AsteriskMETA/tree/158b2e22ea4fb60cd4f0f6b0ccc4ce21e4ba597b). Native Gradle tasks, JNI bridge and patches, VPN defaults, private network policy, fake-IP network normalization, routing configuration and opt-in VPN boot and update behavior were retained or adapted. The UI, WebDAV client, lifecycle and measurement code were rewritten. The native submodule revisions are pinned in Git. The Root supervisor follows the [AsteriskMETA update to asteriskd 2.5.3](https://github.com/Asterisk4Magisk/AsteriskMETA/commit/2dd277bb98190e249c83401ed36023172654ed34). During the Android build RuleProxy applies the [per-app DNS patch](asteriskd/scoped-dns.patch) to a temporary copy of asteriskd. It reuses its existing UID classification chain for both DNS transports in TPROXY selected-app mode. Git must be available on the build host. The application packages [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/tree/v1.19.35), [asteriskd v2.5.3](https://github.com/Asterisk4Magisk/asteriskd/tree/83194dd066559702f1b7ac63b8502bf70a5de019), [HEV](https://github.com/heiher/hev-socks5-tunnel/tree/74a76b9eca60f34b72f333f8664d353a0c9adf20), [SnakeYAML Engine](https://bitbucket.org/snakeyaml/snakeyaml-engine), AndroidX, Kotlin and [Meta rules data](https://github.com/MetaCubeX/meta-rules-dat). The following credits are reproduced from upstream and include historical dependencies.



- [@MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)
- [@meow-rs/meow-rs](https://github.com/meow-rs/meow-rs)
- [@MetaCubeX/ClashMetaForAndroid](https://github.com/MetaCubeX/ClashMetaForAndroid)
- [@Asterisk4Magisk/AndroidLibClashLite](https://github.com/Asterisk4Magisk/AndroidLibClashLite)
- [@heiher/hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel) with RuleProxy changes in [hevtun/src/main/patches](hevtun/src/main/patches) for lifecycle handling and per-flow selection of a local SOCKS listener in Android VPN mode.
- [@topjohnwu/libsu](https://github.com/topjohnwu/libsu)
- [@android/material3](https://developer.android.com/develop/ui/compose/designsystems/material3)
- [@MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)
- [@mayaxcn/china-ip-list](https://github.com/mayaxcn/china-ip-list)
- [@xchacha20-poly1305/husi](https://github.com/xchacha20-poly1305/husi)

## Included components

Mihomo and asteriskd are licensed under GPL-3.0. AndroidX, Compose, Kotlin, OkHttp and SnakeYAML Engine ship under the Apache License 2.0. The build bundles the upstream HEV license and native dependency notices alongside this document.

## GEO data

This product includes GeoLite2 data created by MaxMind, available from [MaxMind](https://www.maxmind.com/). [MetaCubeX's data assembly](https://github.com/MetaCubeX/meta-rules-dat/blob/master/.github/workflows/run.yml) incorporates [Loyalsoldier/geoip](https://github.com/Loyalsoldier/geoip) and [xishang0128/geoip](https://github.com/xishang0128/geoip). See their source repositories for changes to the country and ASN data.
