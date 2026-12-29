[简体中文](README.md) | **English**

# RuleProxy Web

Local Mihomo proxy for **Windows, Linux desktop, and Android**. Import your own YAML configuration to get started; releases include no nodes or subscriptions.

- **Per-app routing & pinned nodes**　Route selected apps or system/all-app traffic on Windows and Linux (no TUN required) and on Android (TPROXY ROOT, TUN ROOT, or non-root VPN Service). Pin a specific node to any individual app or web app—pinned apps keep their node when you switch the main selector.
- **Isolated speed, loss & jitter tests**　All three platforms measure latency, rootless packet loss (%), jitter (ms), and peak download/upload speeds over a dedicated local test path without switching your active node.
- **Private WebDAV sync & dual desktop autostart**　Sync profiles, node order, and source DNS across desktop and Android via your own HTTPS WebDAV folder. Windows and Linux desktops offer separate toggles for background login autostart and safe background core startup.

**[v0.5.13 release notes](https://github.com/Shermanxwz/Rule-proxy-Web/releases/tag/v0.5.13)** · [Latest release](https://github.com/Shermanxwz/Rule-proxy-Web/releases/latest)

| Platform | Download | First run |
| --- | --- | --- |
| Windows x64 | [Online installer](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.13/RuleProxy-Web-0.5.13-windows-x64-online-setup.zip) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.13/SHA256SUMS.txt) | Verify and extract the ZIP. Run `Setup-Windows.cmd`, then `Start-Windows.cmd`. Setup downloads dependencies on first use. |
| Linux x86-64 desktop | [Source ZIP for this release](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.13/RuleProxy-Web-0.5.13-linux-x64.zip) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.13/RuleProxy-Web-0.5.13-linux-x64.zip.sha256) | Extract the archive. From the project directory, run `sh setup-linux.sh` and then `sh start-linux.sh` as your desktop user. |
| Android 8+ · arm64-v8a / x86_64 | [Signed APK](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.13/RuleProxy-0.5.13-android.apk) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.13/RuleProxy-0.5.13-android.apk.sha256) | Install, import YAML or an HTTPS subscription, then select apps. Choose VPN Service on non-root devices. |

## Node speed, packet loss & jitter telemetry

All clients run Mihomo `1.19.35` and use an isolated authenticated loopback listener with the `RuleProxySpeedtest` selector—separate from `RuleProxySelected`—so testing and sorting never switch your active node (tests still consume bandwidth and data).

- **Latency checks**　Unified delay to Google 204 (8 concurrent, 5-second timeout) keeps batch delay checks lightweight, with an automatic single retry before a full speed test.
- **Rootless packet loss & jitter**　Speed tests also measure packet loss (%) and jitter (ms). TCP-ingress nodes probe the ingress handshake directly (with SYN retransmission spike detection and dual-stack fallback); UDP-only protocols (Hysteria2, TUIC, WireGuard, etc.) probe through the isolated test tunnel and label the metric as tunnel-based. In Android VPN Service mode, TCP ingress probes are delegated over a same-UID Binder to `VpnHost` using `VpnService.protect()` to prevent loopback routing.
- **Peak download & upload reliability**　Both clients run 2 streams per direction with a 4-second sample window and a 500 ms sliding peak window (up to ~50 MiB download and ~32 MiB upload per node, plus protocol overhead). Downloads credit confirmed HTTP 2xx traffic (≥ 64 KiB or clean EOF) with truncated-EOF protection and automatic HTTPS fallback mirrors (skipping primary retries on `403`/`429`). Uploads use adaptive fixed-length server-acknowledged chunks (`128 KiB → 2 MiB`) over reused `keep-alive` tunnels while excluding cold handshake latency. All clients clearly separate unreachable nodes from speedtest endpoint failures.
- **Sorting & custom order**　Sort by latency, **loss / stability**, download, or upload, or drag node cards into a custom order (on Android, open Proxies → Reorder, drag handles, and tap Save order). Manual WebDAV sync carries custom node order across devices.

## Desktop dashboard (Windows & Linux)

1. **Import a configuration**　Open the [local dashboard](http://127.0.0.1:8879) and drop in a Mihomo YAML file. The import section collapses once configured.
2. **Compare nodes**　Test latency, packet loss, jitter, download, and upload peaks for one node or run a sequential batch, stopping at any time.
3. **Choose a scope**　In per-app mode, scan installed programs or add an app manually, then launch it from the dashboard. Choose global mode to switch apps that honor the system proxy together.
4. **Choose an app node**　Click the node row on a card to pin an exit. Changing the main selector leaves pinned cards alone. Select Follow main to clear a pin. The dashboard requests confirmation before restarting an active app. If a subscription drops a pinned node, choose another node or follow the main selector.
5. **Open web apps separately**　Launch from the dashboard or a RuleProxy shortcut. Each pinned Chromium card uses its own profile, which may need a sign-in. Additional windows reuse that card’s profile and node. Removing the pin restores the previous profile choice.

Both capture modes keep the same card choices. Pins are local to this desktop, keyed by node name, and stay out of the original subscription and WebDAV.

- **Dual login autostart switches**　Under Background & System, **Run in background at login** starts the resident dashboard quietly without opening a window, and the **Also auto-start core** sub-toggle directly below it (available while panel autostart is enabled) appends `--auto-start-core` to the Windows (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`) or Linux (`~/.config/autostart/*.desktop`) entry. At login, the dashboard starts immediately and—when a configuration is already imported—launches the core in a background worker with bounded backoff retries for cold-boot service readiness. Manual start, stop, mode switches, or quitting the panel cancel retries immediately, and startup errors never terminate the dashboard. Both switches stay local and are excluded from WebDAV sync.
- **Interface & recovery**　The active node, start/stop controls, local proxy address, and routing scope sit at the top of the page, with light, dark, and system themes. Windows also improves wake recovery, reduces background polling, and lets the resident dashboard take over from a temporary instance started by a shortcut.

## How routing works

| Mode | Mechanism | Limitations |
| --- | --- | --- |
| Windows per-app | ProxiFyre and WinpkFilter match executables, directories and process trees. | Reconnect existing sessions. DNS defaults to direct. IPv6 fragments or traffic after engine failure can bypass the proxy. |
| Linux per-app | `bubblewrap` creates network and PID namespaces. `xdg-dbus-proxy` limits access to desktop services. | User namespaces must be available. Some Ubuntu versions also need an AppArmor profile. |
| Global | Temporarily changes the current user’s WinINet or GNOME `gsettings` proxy. A separate process handles recovery. | Linux still isolates pinned cards. Windows adds image rules for pinned native programs and manually scoped cards. Other apps must honor the system proxy. On Windows, use `Recover-Windows-Network.cmd` for manual recovery after an unexpected exit. |

### Windows application routing

Choose **Selected apps** or **Global system proxy** at the top. All scope options appear on the card. Cards sharing an executable share its capture scope. Each web app can choose a separate node.

| Scope | What it covers |
| --- | --- |
| Smart | Uses the application type and installation layout. |
| Main executable | The complete EXE path covers all instances of that executable. Other filenames sharing its prefix do not match. |
| Main executable and installed helpers | A recursive `**` under the app’s dedicated installation directory, including versioned `app-*` folders. |
| Main executable and descendants | ETW tracks child processes across directories. Relaunch the app if a parent exited before the service restarted. |

Smart recommendations for Gemini, Antigravity, ChatGPT, Claude and similar apps combine process-tree inheritance with directory coverage under an eligible installation root. A manual descendants selection follows the process tree alone. Existing explicitly related programs keep their own entries. The controller restricts broad roots, system processes, shells and reparse points.

- **IPv6** requires both a local route and a successful per-node probe in automatic mode. The fallback is IPv4 only. Manual dual-stack and IPv4-only options are available. Fragments may still bypass the filter.
- **Browser connections** use explicit Chromium proxy arguments when started from the dashboard. For IP-only web traffic, Mihomo tries to recover the hostname from the request. Reconnect existing sessions. If system DNS fails before the first connection, launch the browser from its card.
- **Migration** removes verified legacy application filters and handles outstanding Gemini preference receipts. Machine-wide DNS proxying, manual exclusions and deep sampling have been retired. Built-in loop prevention remains. Direct DNS covers TCP and UDP port 53. Applications may go direct when the Windows engine stops.

### Upgrade and removal

Stop the core, exit the dashboard and run the new `Setup-Windows.cmd` under the original installation account. This updates both the control service and ProxiFyre. Restart Windows and repeat setup after exit code 3010. Run setup again if the panel reports an old service protocol. Keep your existing app records, Android setup and WebDAV data. To uninstall, run `scripts/windows-uninstall.ps1` in the installed folder. See [routing and diagnostics](docs/windows-application-routing.md) for the evidence criteria.

## Android client

- **Engines & app scope**　Defaults to TPROXY ROOT and Selected apps. Switching to All apps under Settings → App scope applies profile rules to every app while preserving direct/reject actions and remembering your selection when you switch back. TUN ROOT and non-root VPN Service support both scopes; tethering requires root. See [Android documentation](android/README.md) and the [comparison with AsteriskMETA](android/COMPARISON.md).
- **Per-app & WebAPK nodes**　Stop the proxy, open Settings → App scope, and use Choose apps (Selected apps) or App nodes (All apps). Tap Default beside an app to pick a node or Follow default to clear it. Both scopes share pins without altering the selected list, supported on TPROXY ROOT, TUN ROOT, and Android 10+ VPN Service, stored locally per profile. For Chromium WebAPKs, select the host browser as well in Selected apps; All apps detects the host automatically, and matching host/port connections in that browser share the pinned node. See [How it works](android/README.md#per-app-nodes).
- **App scope recovery**　Root per-app mode follows UIDs with real DNS answers, though Android can still share its system resolver and cache; RuleProxy never silently expands your list. Available apps connect first after boot, unlock, or reinstallation, and pending apps join once restored. Choose apps → Check app scope lists pending packages and hints about stores or browsers that may connect on their behalf.
- **Root network & DNS behavior**　`asteriskd 2.5.3` follows the default uplink while Android validates a network, and TPROXY can add temporary IPv6 routes for included UIDs on supported IPv4-only links when IPv6 is enabled. TUN ROOT handles plain DNS within the app scope when the router supplies a private resolver while keeping other LAN traffic local. A single standard Google or Cloudflare DoT endpoint routed via the selected node gains a parallel encrypted HTTPS lookup to the same resolver without altering the source profile or WebDAV copy. See [Android network & DNS behavior](android/README.md#per-app-dns-and-network-changes).
- **Non-root VPN background & startup**　Under Settings, pick VPN Service, enable Connect on startup, and grant VPN consent to connect in the background after reboot and unlock (app updates restore interrupted VPNs; tap Start if consent expires; some devices require auto-start permission). The VPN runs in a separate process after swiping the app away, waits for connectivity when offline, refreshes the underlying link and clears stale sockets/DNS on network changes, and provides Quick Settings tile, Always-on VPN shortcut, and battery exemption controls.
- **Independent root supervision**　TPROXY and TUN use an Android service by default; optional independent supervision copies the runtime profile and credentials to a root-only directory with optional `service.d` boot startup. If Home reports an older supervisor running after an upgrade, tap Stop and then Start when ready for a brief interruption. Stop via Home or the tile to pause future boot starts, and disable independent mode before uninstalling. If Home shows Unknown, tap Request stop, restore root access, and tap Check status before disabling.
- **Local profiles**　Import YAML through the system picker or HTTPS subscriptions; Android waits for service status before saving. With the proxy stopped and independent mode off, individual profiles can be removed under Profiles without touching source files, WebDAV copies, or switching nodes.

## Private WebDAV sync & licensing

- **Cross-device sync**　Open Profiles → WebDAV on Android and WebDAV Sync on desktop, using the same private HTTPS folder, username, and app password. Push once from the source device, pull on the other, then merge independent changes. Explicit push or pull replaces the destination; stop the core before pulling or merging. Offline start/stop requires no server.
- **Security & sync scope**　The [v1 format](sync/README.md) stores node credentials **in plaintext** on your WebDAV server. New setups sync the current node and profile DNS by default, while upgrades keep saved choices. Switches save locally and apply on the next manual sync. Desktop keeps its protected DoH runtime policy, while Android honors profile DNS with encrypted DNS fallbacks when absent. Android app selection has a separate backup; modes, local ports, autostart settings, pinned app nodes, measurements, and logs stay local.
- **Licenses**　Desktop source is [MIT](LICENSE). [Android](android/NOTICE.md) derives from AsteriskMETA v1.3.5 under [GPL-3.0](android/LICENSE). Desktop and Android exchange data through WebDAV files only.

## Implementation and verification

- **Dependencies**　Mihomo `1.19.35`, with ProxiFyre `2.11.0` and embedded Python `3.14.8` on Windows; Linux uses system Python 3.10 or later. See the [Windows pins](ruleproxy/windows_proxy_pins.py) and [Linux setup script](setup-linux.sh).
- **Dashboard**　The [Python backend](ruleproxy/server.py) provides local HTTP endpoints and the [frontend](web/index.html) uses local HTML, CSS and JavaScript. Configurations may contain credentials; remove node addresses, passwords and browser profile details before sharing diagnostics.
- **Speed tests**　[ruleproxy/speedtest.py](ruleproxy/speedtest.py) runs `RuleProxySpeedtest` separately from `RuleProxySelected` via `POST /api/node-speedtest`, computing peaks over a 0.5-second sliding window alongside rootless packet loss and jitter probes.
- **Project records**　[Changelog](CHANGELOG.md) · [Historical Windows acceptance reports](verification/windows-2026-10-16/proxifyre-product) · [Verification archive](verification/) · [License](LICENSE) · [Third-party components](THIRD-PARTY.md)
