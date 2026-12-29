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
* Both paths use a separate authenticated HTTP listener for throughput and stability measurements. Only the user-facing selection action mutates RuleProxySelected.
* Speed tests combine rootless packet loss (%) and jitter (ms) probing with 2-stream download/upload peak sampling: TCP-ingress nodes probe the ingress handshake directly (with VPN Service delegating probes via a same-UID Binder to `VpnHost` and `VpnService.protect()` to avoid loopback routing), while UDP-only protocols probe through the isolated test tunnel. Downloads credit valid HTTP 2xx traffic with HTTPS fallback mirrors, uploads use adaptive fixed-length server-acknowledged chunks over reused keep-alive tunnels excluding cold handshake latency, and Proxies supports Loss / Stability sorting alongside custom drag reordering.
* HTTPS WebDAV credentials and profiles remain in app-private storage with Android backup disabled. Use a dedicated WebDAV directory and an app password. No automatic background sync runs.


## Background operation

VPN Service runs in `:vpn`. In the default controlled mode TPROXY and TUN run in `:root`. A private provider returns the profile ID and app scope at startup. Only the main process reads preferences. Closing the dashboard or removing its task releases the observation binding. Neither action stops the engine.

Android may recreate the foreground owner of an interrupted session. A VPN core failure keeps the existing descriptor during recovery. A controlled Root session requires a confirmed exit and a valid grant. A force stop, permission loss or explicit stop cannot rearm an interrupted Android service.

### Per-app nodes

The app list stores package names. Each engine resolves their current UIDs within the active Android user. If Android is still restoring apps, available selections start first. The controlled services watch for unlock, package and network changes, recheck after registration and retry missing identities briefly. A running or automatically resumed service that loses every selected owner waits for an app to return. An empty selection never becomes an all-apps VPN. A changed identity or browser route can require reconnecting. Replacing an APK with the same bindings leaves the live connection alone.

In **Choose apps → Check app scope**, review pending packages and possible delegates. A pinned WebAPK and its selected host browser can both be pending while the browser is being restored. Other ready apps keep their routes. The list uses locally granted permissions declared by other installed apps and web app host information. It does not inspect requests and cannot prove which app opened a socket. Tap a suggestion to locate the app and select it manually if needed.

Stop the proxy, choose a profile and open **Settings → App scope**. In **Selected apps**, open **Choose apps** and select an app. In **All apps**, open **App nodes**. Tap **Default** in its row and pick a node, then start the proxy. Choose **Follow default** to undo. If a profile has a single node, the extra control is unnecessary and stays hidden.

* Switching the default changes new connections for apps that follow it. Pins apply only where the profile would normally select the current proxy. Direct, reject, DNS and local-network policies still apply. Both scopes share pins. Setting a pin in All apps leaves the selected list alone. Switching back bypasses all unselected apps and leaves their pins dormant. The speed test uses its own selector.
* Assignments are saved per profile on this device. The source YAML and WebDAV documents remain unchanged. Use Follow default to remove an assignment. When a pinned node disappears, select another node or restore the default before starting.
* Apps sharing an Android UID share a route. A request made by a separate browser or system service belongs to that process. TPROXY ROOT and TUN ROOT use Mihomo UID rules. The system resolver can be shared, and encrypted DNS via the profile's default selector continues to follow the default.
* On Android 10 and later, the active VPN uses [Android connection ownership](https://developer.android.com/reference/android/net/ConnectivityManager#getConnectionOwnerUid(int,%20java.net.InetSocketAddress,%20java.net.InetSocketAddress)) when establishing TCP or UDP sessions. Dedicated loopback SOCKS listeners require session credentials. On Android 8 and 9 VPN Service still supports selecting apps with the default node.
* Some ReDroid hosts lack the kernel socket diagnostics Android uses. Only there, if Android cannot identify a connection, RuleProxy checks the current VPN flow against socket tables already readable by the app. It requires one matching UID within the active scope and never requests root, records a table, or changes system permissions. With pins active, an unidentified connection is dropped to avoid sending it through the wrong node.
* With no per-app assignments, the app-routing lookup and its dedicated SOCKS listeners stay off.

#### Browser-hosted web apps

A [Chromium WebAPK](https://web.dev/articles/webapks) can open its site through a separate browser UID. In Selected apps, select the browser as well as the web app. RuleProxy asks before adding a browser to the selection. All apps resolves the host automatically, including when only the WebAPK has a pin. Removing the site pin in All apps returns it to the browser route. App scope shows the host browser and site when the WebAPK manifest identifies them. The route uses only the hostname and destination port. URL paths, query strings and page contents are not needed.

With a web app assigned to a node, RuleProxy checks the browser UID, exact hostname and destination port before the ordinary browser rule. The same host and port in a regular browser tab shares that assignment. Separate hosts used for sign-in or content, and connections where the hostname is unavailable, follow the browser's route. When multiple sites share an IP, TLS, HTTP and QUIC hostname detection can distinguish them. An obscured hostname or a reused connection can still prevent that distinction. Paths on a single host and tabs sharing a connection cannot be distinguished. Plain bookmarks have no separate package and use the browser route.

### TUN ROOT and local DNS

Android can receive a DNS server in a private subnet via DHCP. The LAN bypass would then take those queries outside the TUN's DNS handler. With profile DNS enabled, both Root launchers send TCP and UDP port 53 queries outside `rp0` through a loopback DNS-only listener, using the same UID scope as TUN. Localhost and the core’s own requests stay exempt. Other ports retain the existing LAN routes. The IPv6 supplement requires IPv6 enabled in RuleProxy and kernel IPv6 NAT support. The app removes its own temporary rules on shutdown.

### Per-app DNS and network changes

RuleProxy compiles DNS settings for the current session without writing back to the source profile or WebDAV. A fallback-filter domain may use only its fallback group. A healthy primary resolver alone cannot cover a blocked fallback.

* The pinned [asteriskd v2.5.3](https://github.com/Asterisk4Magisk/asteriskd/tree/83194dd066559702f1b7ac63b8502bf70a5de019) processes TPROXY marks at priority 12999. During Android network validation the supervisor can follow a unique default table for unmarked local UID 0 traffic. This includes other unmarked Root processes. A missing or ambiguous default withdraws the extra rule. With IPv6 enabled on a supported IPv4-only uplink, TPROXY can provide a temporary IPv6 source and scoped routes. The address is visible on the device. Ordinary routes have priority and native IPv6 withdraws the temporary route. RuleProxy leaves simulated ICMP disabled.
* In all three Android engines, for a single standard Google Public DNS or Cloudflare DoT endpoint explicitly routed via the selected node, the runtime adds a parallel HTTPS query to the same resolver on port 443. Both transports stay in the same `nameserver`, `fallback` or individual `nameserver-policy` group. No direct resolver is added to that group. This can issue two encrypted queries for an uncached name.
* Existing multi-server lists, direct or private resolvers, custom ports and resolver parameters are preserved. Disabling DNS disables this behavior. An outage of both paths, the selected node or the DNS needed to find the node can still interrupt connectivity.
* The controlled service coalesces changes to the default link, including DNS server or address changes that keep the same Android network ID. All three engines clear the core's DNS cache and retire tagged resolver connections after a node change while keeping ordinary app sockets open. Only Root sessions also request an Android resolver cache flush. A full network handover can reset all old connections. The independent supervisor reports ready after its DNS setup. The observer can refresh a running independent session when attached.
* Each startup resolves installed applications to UIDs within the current Android user. Android's system resolver and cache may be shared across applications. An app's own DNS client, cached answers and existing connections may outlive a routing change. This feature never adds unselected packages to the list.

### VPN without root

1. Select VPN Service, a profile and the intended capture scope. Approve Android's initial consent request. **Connect on startup** is off by default. With it on, the locked boot receiver records only a pending flag. The VPN reads its profile after the first unlock. No profile, token or WebDAV account is copied to device-protected storage.
2. **Background operation** links to Android's always-on settings and offers the system battery exemption dialog. The user controls both. Vendor restrictions may require enabling automatic startup and unrestricted battery use in system settings. Android's lockdown option can block traffic for unselected apps.
3. Add **RuleProxy** via the system Quick Settings editor. With a valid profile and consent the tile starts or stops the engine. It opens the app for incomplete setup and Android settings for a managed VPN.

Offline startup waits for the default physical network. Link changes update the underlying network of the established VPN and clear stale connections and DNS entries. Transient failures back off from 1 to 60 seconds. A visible dashboard or live notification requests 1-second samples. With both off the interval is 15 seconds while interactive and 60 seconds asleep. Process exit wakes the owner independently.

### Independent Root

This optional mode is off by default. It is available for the device owner in TPROXY and TUN. Select a profile and apps first, then enable **Independent root** and grant root when prompted. **Start on boot** installs the package-specific script under `/data/adb/service.d/`. The late-start hook is documented by [Magisk](https://topjohnwu.github.io/Magisk/guides.html), [KernelSU](https://kernelsu.org/guide/module.html) and [APatch](https://apatch.dev/apm-guide.html). Without that switch only a manual start is possible. The Android boot receiver does not initiate a second session.

The dashboard acts as a console. **Force-stopping the application may leave the root-owned session running.** Use Home → Stop or the tile. A manual stop disarms future automatic recovery and boot. Tap Start or explicitly re-enable startup to rearm it. Before uninstalling, stop the session and turn off Independent root to remove the entry and private directory. The engine selector stays locked while this option is on.

Runtime configuration, including node credentials, is copied to a private root-only generation under `/data/adb/org.ruleproxy.android.resident/` and can be read by root before unlock. The WebDAV account is excluded. A generation ID and a revocable enable flag in device-protected app storage authorize the generation. Missing flags, a changed UID mapping, failed file checks and conflicts prevent automatic launch. Withdrawal of the enable flag requests shutdown via a file event. Changing configuration while connected stages the next start without replacing files used by the live process. An interrupted publication may need a manual sync from Settings.

Independent Root verifies the saved owners before boot. It briefly waits for Android’s package registry and refuses to launch a stale numeric UID. Once running it watches registry replacements when supported and asks its own app to recheck the selected names after unlock. Opening the dashboard also reconciles a missed event. A stopped session is never rearmed by a package change. After an upgrade, stop and start once to install the new supervisor.

The supervisor must have reached running before automatic recovery is allowed. Only the matching binary and supervisor PID can receive a shutdown command. A route collision stops retries. Active TCP sessions can be interrupted, and Root recovery may leave a direct-routing interval. Root managers and device kernels vary in command availability, SELinux policy, interface support and boot timing.

If the root manager denies access, status is unknown. Further automatic launches are disarmed. The dashboard can still request a stop through its private flag. Reauthorize the app to verify shutdown and remove the root files. To keep using the independent session instead, check status and sync the profile again.
