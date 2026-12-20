[简体中文](README.md) | **English**

# RuleProxy Web

Manage Mihomo from a local dashboard on Windows or Linux. Import your own YAML configuration and choose which apps use the proxy, or switch the current user’s system proxy. Both modes work without TUN. Bring your own nodes or subscription.

**[v0.5.6 release notes](https://github.com/Shermanxwz/Rule-proxy-Web/releases/tag/v0.5.6)** · [Latest release](https://github.com/Shermanxwz/Rule-proxy-Web/releases/latest)

| Platform | Download | First run |
| --- | --- | --- |
| Windows x64 | [Online installer](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.6/RuleProxy-Web-0.5.6-windows-x64-online-setup.zip) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.6/SHA256SUMS.txt) | Verify and extract the ZIP. Run `Setup-Windows.cmd`, then `Start-Windows.cmd`. Setup downloads dependencies on first use. |
| Linux x86-64 desktop | [Source ZIP for this release](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.6/RuleProxy-Web-0.5.6-linux-x64.zip) | Extract the archive. From the project directory, run `sh setup-linux.sh` and then `sh start-linux.sh` as your desktop user. |
| Android 8+ · arm64-v8a / x86_64 | [Signed APK](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.6/RuleProxy-0.5.6-android.apk) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.6/RuleProxy-0.5.6-android.apk.sha256) | Install, import YAML or an HTTPS subscription, then select apps. Choose VPN Service on non-root devices. |

## Android and private sync

- **Android** defaults to TPROXY ROOT and Selected apps. Under Settings → App scope, All apps applies profile rules to all apps and keeps direct and reject actions. Switch back to reuse your selection. TUN ROOT and VPN Service support both scopes. Tethering requires root.
- **App scope** follows UIDs in root mode. Selected apps use real DNS answers. Android can still share a system resolver and cache. If sign-in or sync is handled by another app, check which app actually makes the request. RuleProxy does not silently add companion apps.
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
4. **Open another window**　On both platforms, supported Chromium web apps can open additional windows from the dashboard or desktop shortcuts. Reusing a browser profile also reuses its signed-in sessions.

The dashboard groups the active node, start and stop controls, local proxy address and routing scope at the top of the page. Choose a light, dark or system theme. Windows also improves wake recovery, reduces background polling and lets the resident dashboard take over from a temporary instance started by a shortcut.

## How routing works

| Mode | Mechanism | Limitations |
| --- | --- | --- |
| Windows per-app | ProxiFyre forwards traffic by executable path using the WinpkFilter driver. | Child processes, DNS, IPv6 and failure behavior depend on the app and OS. This mode has different isolation properties from Linux network namespaces. |
| Linux per-app | `bubblewrap` creates network and PID namespaces. `xdg-dbus-proxy` limits access to desktop services. | User namespaces must be available. Some Ubuntu versions also need an AppArmor profile. |
| Global | Temporarily changes the current user’s WinINet or GNOME `gsettings` proxy. A separate process handles recovery. | Only apps that honor the system proxy are affected. On Windows, use `Recover-Windows-Network.cmd` for manual recovery after an unexpected exit. |

The experimental Windows WFP outbound guard is off by default. It conflicts with ProxiFyre transparent forwarding. Use it only with apps that explicitly connect to a local HTTP or SOCKS proxy. Other apps may lose connectivity.

## Implementation and verification

- **Dependencies**　Mihomo `1.19.35`, with ProxiFyre `2.6.4` and embedded Python `3.14.8` on Windows. Linux uses system Python 3.10 or later. See the [Windows pins](ruleproxy/windows_proxy_pins.py) and [Linux setup script](setup-linux.sh).
- **Dashboard**　The [Python backend](ruleproxy/server.py) provides local HTTP endpoints. The [frontend](web/index.html) uses local HTML, CSS and JavaScript. Configurations may contain credentials. Remove node addresses, passwords and browser profile details before sharing diagnostics.
- **Speed tests**　The [speed test implementation](ruleproxy/speedtest.py) uses `RuleProxySpeedtest` separately from the main `RuleProxySelected` selector. `POST /api/node-speedtest` starts a test. A 0.5-second sliding window measures peaks.
- **Project records**　[Changelog](CHANGELOG.md) · [Windows acceptance reports](verification/windows-2026-10-16/proxifyre-product) · [Verification archive](verification/) · [License](LICENSE) · [Third-party components](THIRD-PARTY.md)
