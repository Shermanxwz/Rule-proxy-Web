## RuleProxy 0.5.9

### 中文

- **Android**　停止代理，进入「设置 → 接管范围 → 全部应用 · 全局 → 应用节点」，点应用选择节点。TPROXY ROOT、TUN ROOT 和 Android 10 及以上的 VPN Service 均支持。两种接管范围共用指定节点，切回「选中应用」后，名单外的应用仍然直连。
- **网页应用**　全局模式自动识别 Chromium WebAPK 的宿主浏览器，可以给浏览器和网站分别选节点。同一浏览器内，普通标签页访问相同域名和端口时也会使用该网站的节点。「选中应用」仍需同时勾选宿主浏览器。
- **Windows 和 Linux**　在启动台的应用卡片上选择节点。按应用和全局系统代理两种模式均可使用。固定节点的 Chromium 卡片使用独立资料，首次打开可能需要登录。请从启动台或 RuleProxy 快捷方式打开。
- **Windows**　卡片可直接设置主程序、安装目录或子进程范围。移除实验性出站守卫、手动排除、全机 DNS 代理和深度采样。DNS 默认直连，转发停止后程序可能直连。全局系统代理只覆盖遵循系统代理的普通程序。
- **更新**　Android 可覆盖安装。若独立守护仍在运行旧版，停止再启动一次。Windows 先停止核心并退出，解压后运行 `Setup-Windows.cmd` 更新控制服务。应用节点保存在本机，WebDAV 格式不变。

### English

- **Android**　Stop the proxy and open Settings → App scope → All apps → App nodes. Tap an app to choose its node. Both Root engines and VPN Service on Android 10 or later support this. Both scopes share pins. Switching back to Selected apps bypasses apps outside the saved list.
- **Web apps**　All apps detects a Chromium WebAPK’s browser automatically. The website and browser can use different nodes. Regular tabs visiting that hostname and port in the same browser share the site pin. In Selected apps, select the host browser too.
- **Windows and Linux**　Pick a node on each launcher card in either mode. Pinned Chromium cards use separate profiles and may require signing in again. Open them from the launcher or a RuleProxy shortcut.
- **Windows**　Choose process, installation directory or child-process scope on the card. The experimental outbound guard, manual exclusions, machine-wide DNS proxy and deep sampling have been removed. DNS is direct. Programs may connect directly when forwarding stops. System proxy settings only affect ordinary apps that respect them.
- **Update**　Install the APK over the previous release. Stop and restart an older independent Root session once. On Windows stop the core, exit, extract and run `Setup-Windows.cmd` to update the controller. Pins are local. The WebDAV format is unchanged.

[Windows application routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.9/docs/windows-application-routing.md) · [Android app nodes](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.9/android/README.md#per-app-nodes)
