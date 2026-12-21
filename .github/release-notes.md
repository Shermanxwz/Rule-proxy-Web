## RuleProxy 0.5.10

### 中文

- **Android 分应用代理**　在开机、解锁、安装或重装应用后重新核对系统分配的 UID。先接管已就绪的应用，其余应用就绪后自动加入。应用身份和节点映射不变时，正常更新无需重启代理。覆盖 TPROXY ROOT、TUN ROOT 和 VPN Service。
- **检查接管范围**　在选择应用的页面查看待就绪项，以及可能代为联网的浏览器、商店等应用。提示基于本机授权和网页宿主信息，不会自动勾选其他应用。多个应用共用同一 UID 时共用线路。
- **升级**　直接覆盖安装，保留名单、节点和配置。使用独立 Root 守护的用户请在更新后停止并启动一次，以替换旧版守护。实际 UID 变化时，重建规则可能短暂中断现有连接。无需切到全局或修改 YAML。Windows 与 Linux 功能未变，无需为此更新。

### English

- **Android app routing**　RuleProxy checks Android's current app identities after startup, unlock, installation and reinstallation. Ready apps can connect first. The rest join when available. Updates that keep the same identities and routing do not restart the proxy. Applies to TPROXY ROOT, TUN ROOT and VPN Service.
- **Check app scope**　Open the app picker to see pending apps and possible helpers such as a browser or store. Hints use local permissions and web app metadata. Only you can add helpers. Apps sharing a UID share a route.
- **Upgrade**　Install over the existing APK to keep selections, node pins and profiles. For independent Root, stop and start once to replace the old supervisor. Rebuilding routes after a UID change can briefly interrupt connections. No global warm-up or YAML changes are required. Windows and Linux users can skip this release.

[Android routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.10/android/README.md#per-app-nodes)
