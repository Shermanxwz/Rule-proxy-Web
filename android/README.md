# RuleProxy Android

A standalone GPL-3.0 client derived from [AsteriskMETA v1.3.5](https://github.com/Asterisk4Magisk/AsteriskMETA/tree/v1.3.5). See [NOTICE](NOTICE.md), [license](LICENSE), [source sync contract](../sync/README.md) and [the hosted build](../.github/workflows/android.yml). The desktop client is an independent MIT program. No desktop module or code is built into this APK.

## Build inputs

* JDK 26, Gradle wrapper 9.9.3, Android SDK 37.2, build tools 37.0.0 and NDK 30.0.16248370
* Android 8 or later, arm64-v8a and x86_64. The universal APK includes the two pinned native submodules and SHA-256 verified Mihomo 1.19.35 Android executables.
* The resource step checks the digests of the official MetaCubeX data files. These data change over time. The app rechecks their digests on a manual update.
* The GitHub-hosted job runs from this directory after recursive submodule checkout.

```sh
git submodule update --init --recursive
bash ci/prepare.sh
./gradlew --no-daemon --no-configuration-cache test :app:assembleRelease
```

Release signing takes place only on the main branch. The emulator verifies launch of the signed package before publication. Download the signed APK from Releases. A normal Debug build uses the production endpoints. Only the emulator fixture variant uses the CI gateways, private certificate and synthetic profiles.

## Runtime

* The Root path starts asteriskd with a closed version 7 configuration. TPROXY uses the daemon's per-UID policy and private address bypass. TUN delegates routes, app filtering and interface selection to Mihomo. Connect tethering before starting TUN so the shared interface exists.
* VPN Service uses the system consent dialog. A selected-app list must include at least one installed app. The client excludes its own UID in all-app mode to avoid recapture. HEV bridges the VPN descriptor to the authenticated loopback proxy.
* Both paths use a separate authenticated HTTP listener for throughput measurements. Only the user-facing selection action mutates RuleProxySelected.
* HTTPS WebDAV credentials and profiles remain in app-private storage with Android backup disabled. Use a dedicated WebDAV directory and an app password. No automatic background sync runs.


## Background operation

The dashboard observes the foreground service over a same-UID Binder only while visible. VPN Service runs in `:vpn`, TPROXY and TUN in `:root`. A private provider returns the selected profile ID and app scope to the engine on startup. The engine opens the profile in credential-encrypted storage. No second copy is placed in direct-boot storage.

Swiping away the dashboard leaves the service running. For an active session Android can recreate the sticky service. An interrupted native VPN core is retried with backoff on the existing VPN descriptor. Root recovery requires a confirmed cleanup of the previous session and a valid root grant. Force stop, permission revocation and intentional stops do not trigger a recovery loop. Startup after unlocking is a separate opt-in. Android-managed always-on VPN can be configured from Settings → Background operation.
