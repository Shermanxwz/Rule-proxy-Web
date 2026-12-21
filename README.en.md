[简体中文](README.md) | **English**

# RuleProxy Web

Manage Mihomo from a local dashboard on Windows or Linux. Import your own YAML configuration and choose which apps use the proxy, or switch the current user’s system proxy. Both modes work without TUN. Bring your own nodes or subscription.

**Per-app nodes** work on Windows, Linux and Android. Pinned apps keep their own node when you change the main one.

**[v0.5.10 release notes](https://github.com/Shermanxwz/Rule-proxy-Web/releases/tag/v0.5.10)** · [Latest release](https://github.com/Shermanxwz/Rule-proxy-Web/releases/latest)

| Platform | Download | First run |
| --- | --- | --- |
| Windows x64 | [Online installer](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-Web-0.5.10-windows-x64-online-setup.zip) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/SHA256SUMS.txt) | Verify and extract the ZIP. Run `Setup-Windows.cmd`, then `Start-Windows.cmd`. Setup downloads dependencies on first use. |
| Linux x86-64 desktop | [Source ZIP for this release](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-Web-0.5.10-linux-x64.zip) | Extract the archive. From the project directory, run `sh setup-linux.sh` and then `sh start-linux.sh` as your desktop user. |
| Android 8+ · arm64-v8a / x86_64 | [Signed APK](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-0.5.10-android.apk) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-0.5.10-android.apk.sha256) | Install, import YAML or an HTTPS subscription, then select apps. Choose VPN Service on non-root devices. |

## Android and private sync

- **Android** defaults to TPROXY ROOT and Selected apps. Under Settings → App scope, All apps applies profile rules to all apps and keeps direct and reject actions. Switch back to reuse your selection. TUN ROOT and VPN Service support both scopes. Tethering requires root.
- **Per-app nodes**. Stop the proxy and open Settings → App scope. Use Choose apps in Selected apps or App nodes in All apps. Tap Default beside the app to pick a node or choose Follow default to reset it. Both scopes share pins. All apps leaves the selection intact. Switching back bypasses apps outside that list. Both Root engines support pins, as does VPN Service on Android 10+. Pins are stored locally per profile. Other selected apps follow the default. Direct, reject and DNS rules keep their original effect. [How it works](android/README.md#per-app-nodes).
- **Installed web apps**. For a Chromium WebAPK in Selected apps, select its host browser too. All apps detects the browser automatically. Connections matching the site’s hostname and port in that browser share the web app’s node, including ordinary tabs. Other hosts and ports follow the browser’s settings.
- **App scope** follows UIDs in root mode. Selected apps use real DNS answers. Android can still share a system resolver and cache. If sign-in or sync is handled by another app, check which app actually makes the request. RuleProxy does not silently add companion apps.
- **App scope after boot**. Available apps connect first. RuleProxy checks app identities again after unlock or reinstallation and adds pending selections as they become available. Choose apps → Check app scope shows pending apps and hints about stores and browsers that may connect on their behalf. You decide which helpers to select. Stop and start once after upgrading independent Root.
- **Root connectivity** uses `asteriskd 2.5.3` to follow the default uplink while Android validates a network. With IPv6 enabled on a supported IPv4-only link, TPROXY can add temporary IPv6 routes for the included UIDs. See [Root network behavior](android/README.md#tproxy-root-and-per-app-dns).
- **TUN ROOT on local networks** handles plain DNS queries within the app scope when the router supplies a private resolver address. Other LAN traffic stays local.
- **Android DNS** supports parallel encrypted lookups. A single standard Google or Cloudflare DNS-over-TLS endpoint routed through the selected node gains a parallel HTTPS query to the same resolver. Both paths use the default node. Custom servers, direct DNS, multi-server lists and nonstandard ports retain their existing policy. The original profile and WebDAV document stay intact.
- **Connect on startup without root**. In Settings select VPN Service, turn on Connect on startup and grant VPN permission. With a profile and app scope ready, RuleProxy connects in the background after reboot and unlock. Android retains the VPN indicator and service notification. An app update restores an interrupted VPN. Tap Start to renew expired consent. Some devices also require permission to auto-start. The root and VPN switches are independent and off by default. See the [comparison with AsteriskMETA](android/COMPARISON.md).
- **Background VPN**. The VPN runs in a separate process after swiping the app away. RuleProxy keeps the interface while it retries a failed core. Android decides when to restart a reclaimed VPN service. Open Settings → Background operation → Always-on VPN and tap the gear beside RuleProxy for Android-managed connections. Force stop and revoked consent require manual recovery.
- **Network recovery and quick controls**. Offline VPN startup waits for the default network. Tapping Stop cancels this request even when the network returns. Switching connections updates the underlying network and clears stale connections and DNS caches. Add RuleProxy in Quick Settings or request a battery exemption under Background operation.
- **Independent root**. TPROXY and TUN use an Android service by default. Optional independent supervision copies the runtime profile and credentials to a root-only directory. Enabling startup installs a `service.d` entry. Force-stopping the app may leave the proxy active. If Home reports a previous version still running after an upgrade, tap Stop and then Start when ready for a brief interruption to apply the new rules. Stop it via Home or the tile to pause future boot starts. Disable independent mode before uninstalling to remove the entry and the files.
  - If Home shows Unknown, tap Request stop. Restore root access and tap Check status to verify shutdown before disabling independent mode.
- **Local profiles** Import YAML through the system picker. Android waits for service status before saving. With the proxy stopped and independent mode off, remove an individual profile under Profiles. This keeps the original file and the WebDAV copy and never switches to a different node.
- **Measurements** use Mihomo 1.19.35, unified delay to Google 204 (8 concurrent, 5 seconds) and a separate authenticated loopback listener for speed tests. Drag cards on either client. On Android, open Proxies → Reorder, move the handles and tap Save order. Your active node stays selected. A manual WebDAV sync carries the order across devices. Both clients use two streams per direction, a four-second sample and a 500 ms peak window. Uploads require a server response. One node can use up to 50 MiB down and 32 MiB up, plus protocol overhead.
- **Sync** uses an existing private HTTPS WebDAV folder. On Android, open Profiles → WebDAV. Set the folder, username and app password on each device. Push once, pull on the other device, then merge independent changes. An explicit push or pull replaces the destination. Stop the core before pull or merge. No server is required to start or stop.
- The [v1 format](sync/README.md) stores node credentials **in plaintext** on your WebDAV server. New setups sync the current node and profile DNS by default. Upgrades keep saved choices. Both switches save locally and take effect on the next manual sync. The desktop runtime keeps its protected DoH policy. Android honors profile DNS and uses encrypted DNS defaults when absent. Android app selection has a separate backup. Modes, local ports, measurements and logs stay local.
- Desktop source is [MIT](LICENSE). [Android](android/NOTICE.md) derives from AsteriskMETA v1.3.5 and uses [GPL-3.0](android/LICENSE). Clients share data through WebDAV only.

## Choose a node, test speeds and launch apps

1. **Import a configuration**　Open the [local dashboard](http://127.0.0.1:8879) and drop in a Mihomo YAML file. The import section collapses once configured.
2. **Compare nodes**　Check latency, download speed and upload speed for one node or run a batch in sequence. You can stop at any time. Tests use a separate local listener and selector, keeping the current node in use. They still consume bandwidth and data.
3. **Choose a scope**　In per-app mode, scan installed programs or add an app manually, then launch it from the dashboard. Choose global mode to switch apps that honor the system proxy together.
4. **Choose an app node**　Click the node row on a card to pin an exit. Changing the main selector leaves pinned cards alone. Select Follow main to clear a pin. The dashboard requests confirmation before restarting an active app. If a subscription drops a pinned node, choose another node or follow the main selector.
5. **Open web apps separately**　Launch from the dashboard or a RuleProxy shortcut. Each pinned Chromium card has its own profile, which may need a sign-in. Additional windows reuse that card’s profile and node. Removing the pin restores the previous profile choice.

Both capture modes keep the same card choices. Pins are local to this desktop, keyed by node name. They stay out of the original subscription and WebDAV.

The dashboard groups the active node, start and stop controls, local proxy address and routing scope at the top of the page. Choose a light, dark or system theme. Windows also improves wake recovery, reduces background polling and lets the resident dashboard take over from a temporary instance started by a shortcut.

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

## Implementation and verification

- **Dependencies**　Mihomo `1.19.35`, with ProxiFyre `2.11.0` and embedded Python `3.14.8` on Windows. Linux uses system Python 3.10 or later. See the [Windows pins](ruleproxy/windows_proxy_pins.py) and [Linux setup script](setup-linux.sh).
- **Dashboard**　The [Python backend](ruleproxy/server.py) provides local HTTP endpoints. The [frontend](web/index.html) uses local HTML, CSS and JavaScript. Configurations may contain credentials. Remove node addresses, passwords and browser profile details before sharing diagnostics.
- **Speed tests**　The [speed test implementation](ruleproxy/speedtest.py) uses `RuleProxySpeedtest` separately from the main `RuleProxySelected` selector. `POST /api/node-speedtest` starts a test. A 0.5-second sliding window measures peaks.
- **Project records**　[Changelog](CHANGELOG.md) · [Historical Windows acceptance reports](verification/windows-2026-10-16/proxifyre-product) · [Verification archive](verification/) · [License](LICENSE) · [Third-party components](THIRD-PARTY.md)
