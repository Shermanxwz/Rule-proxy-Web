## RuleProxy 0.5.2

### Android

- 在「设置」选择 VPN Service，打开「开机自动连接」，首次允许系统 VPN 请求。重启解锁后在后台连接，无需 Root 或打开应用。系统 VPN 标识与服务通知会保留。手动停止后覆盖升级会保持停止。
- 将「选中应用 / 全部应用 · 全局」移到设置首页，首页显示当前范围。全部应用仍按 YAML 规则分流，切回选中应用后保留原名单。
- 修复部分 Root 环境下启动与清理提示不准确、TUN 停止时残留路由和 fake-IP 网段含主机位时的兼容问题。减少通知刷新和空闲写入。

### 桌面与同步

- 控制台按运行状态显示主操作，直接说明 Windows 系统代理和程序路径接管的范围。优化窄窗口、浅色和深色界面。
- 双端新增只读连接测试和分步错误提示。新配置默认同步当前节点与源 DNS，保留已有选择。开关立即保存到本机，手动同步才传输配置。桌面继续使用受保护的 DoH。
- 请使用同名 SHA-256 文件或 SHA256SUMS.txt 校验下载。桌面源码采用 MIT，Android 基于 AsteriskMETA 1.3.5，独立采用 GPL-3.0。详见 [功能差异](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.2/android/COMPARISON.md)。

## English

- **Android**. Choose VPN Service, enable Connect on startup and grant VPN access once. After reboot and unlock, the VPN connects in the background without root. Android keeps its VPN indicator and service notification. In-place upgrades resume interrupted VPN sessions only.
- **Routing**. Select the app scope directly in Settings. All apps keeps profile rules and remembers the previous app list. Fix root session startup and cleanup reporting, TUN route cleanup and fake-IP ranges that contain host bits. Reduce notification updates and idle writes.
- **Desktop**. The dashboard shows the relevant start or stop action and explains Windows path and system proxy coverage. Refine compact, light and dark layouts.
- **WebDAV**. Test a connection without writing to the server. Both clients default to syncing the current node and profile DNS on new setups. Existing settings persist. Changes apply on manual sync. Desktop runtime DNS remains protected DoH.
- Verify downloads against the matching SHA-256 files or SHA256SUMS.txt. Desktop source is MIT. Android is based on AsteriskMETA 1.3.5 under GPL-3.0.
