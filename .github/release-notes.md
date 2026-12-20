## RuleProxy 0.5.8

### Android · TPROXY ROOT 分应用联网修复

- Root 守护升级到 `asteriskd 2.5.3`，改善 Android 切换网络和重新验证期间的连接。TPROXY 提前处理代理标记。开启 IPv6 时，兼容的纯 IPv4 网络可为接管范围内的 UID 提供临时 IPv6 路由。
- 修复了部分域名只依赖一条加密 DNS 通道时，选中应用可能无法联网的问题。若一组解析器只有一个经节点转发的标准 Google 或 Cloudflare DoT 地址，现在会同时尝试同一解析服务的 HTTPS 通道。两条通道都走所选节点。原有分组和分流规则保留，原配置和 WebDAV 文件不变。
- 切换节点，或当前网络的 DNS、地址和默认网关变化时，刷新解析缓存与旧的解析连接。节点切换保留普通应用连接。独立 Root 守护完成 DNS 初始化后才报告就绪。启动时对选中应用使用同一份 UID 映射。
- **直接覆盖安装即可**。如果首页提示独立守护仍在运行旧版，请在方便时点「停止」，再点「启动」。无需重选应用、切到全局或重新导入配置。
- 本次保留自定义解析器、非标准端口和多服务器列表。两条加密通道都中断时仍可能解析失败。Windows 和 Linux 仅同步文档与版本号。

### Android · TPROXY ROOT per-app connectivity

- Updated the Root supervisor to `asteriskd 2.5.3` for network handovers and Android validation. TPROXY handles marked traffic earlier and can provide UID-scoped routes on supported IPv4-only networks when IPv6 is enabled.
- Some domains depend exclusively on a single encrypted DNS path. When a group has one standard proxied Google or Cloudflare DoT resolver, RuleProxy now tries DNS over HTTPS to the same resolver in parallel. Both use the selected node. DNS grouping, source profiles and WebDAV files stay intact.
- Refresh cached answers and stale resolver sockets on node or default-link changes. Switching nodes preserves ordinary app connections. Independent Root reports ready after DNS setup. The selected package list uses one consistent UID mapping at startup.
- **Install over your current APK**. Stop and start once if the dashboard says an older independent Root session is still active. Keep the same app selection and profile.
- Custom resolvers, nonstandard ports and multi-server lists keep their existing behavior. Resolution can still fail when both encrypted paths are unavailable. Desktop changes are limited to versioning and documentation.

[Windows application routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.8/docs/windows-application-routing.md) · [Android and AsteriskMETA](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.8/android/COMPARISON.md) · Desktop MIT · Android GPL-3.0
