## RuleProxy 0.5.8

### Android · 指定应用节点与分应用联网修复

- 停止代理，进入「设置 → 接管范围 → 选择应用」，点已选应用旁的「默认」即可指定节点。点「跟随默认」撤销。TPROXY ROOT、TUN ROOT 和 Android 10 及以上的 VPN Service 均支持。
- 代理页调整顺序时，快速拖动后松手也能按落点排序。取消仍会丢弃更改。
- 网页应用支持识别 Chromium WebAPK 的宿主浏览器。请同时选中两者。同一浏览器中，匹配该域名和端口的连接共用指定节点，包括普通标签页。
- 切换默认节点时，指定了节点的应用保持原选择。「全部应用」会暂停这些指定，切回后恢复。设置只保存在当前设备和配置中，直连、拒绝和 DNS 规则保持原样。
- 部分 ReDroid 容器无法通过系统接口获取应用归属。VPN 模式会在容器允许的范围内核对当前连接，不需要 Root。开启指定节点后，归属无法确认的连接会被拦截，以免走错节点。

- Root 守护升级到 `asteriskd 2.5.3`，改善 Android 切换网络和重新验证期间的连接。TPROXY 提前处理代理标记。开启 IPv6 时，兼容的纯 IPv4 网络可为接管范围内的 UID 提供临时 IPv6 路由。
- 修复 TUN ROOT 下路由器提供内网 DNS 时网页可能打不开的问题。只补充接管范围内的普通 DNS 查询，其他局域网访问保持直连。
- 修复了部分域名只依赖一条加密 DNS 通道时，选中应用可能无法联网的问题。若一组解析器只有一个经节点转发的标准 Google 或 Cloudflare DoT 地址，现在会同时尝试同一解析服务的 HTTPS 通道。两条通道都走默认节点。原有分组和分流规则保留，原配置和 WebDAV 文件不变。
- 切换节点，或当前网络的 DNS、地址和默认网关变化时，三种模式都会清理内核的 DNS 缓存和旧解析连接。Root 模式还会请求刷新系统 DNS 缓存。切换节点保留普通应用连接。独立 Root 守护完成 DNS 初始化后才报告就绪。启动时对选中应用使用同一份 UID 映射。
- **直接覆盖安装即可**。如果首页提示独立守护仍在运行旧版，请在方便时点「停止」，再点「启动」。无需重选应用、切到全局或重新导入配置。
- 本次保留自定义解析器、非标准端口和多服务器列表。两条加密通道都中断时仍可能解析失败。Windows 和 Linux 仅同步文档与版本号。

### Android · Per-app nodes and connectivity fixes

- Stop the proxy, open Settings → App scope → Choose apps and tap Default next to a selected app. Pick a node or choose Follow default to reset it. Available in TPROXY ROOT, TUN ROOT and VPN Service on Android 10+.
- Reordering now checks the final drop position even after a quick drag. Cancel still discards the draft.
- Select the host browser alongside a Chromium WebAPK to route its recognized site. Regular tabs in that browser visiting the same hostname and port share this route.
- Pinned apps keep their node when the default changes. All apps suspends pins until you switch back. Assignments stay on this device per profile. Direct, reject and DNS rules still apply.
- On ReDroid hosts with missing socket diagnostics, VPN mode can identify a flow from readable socket tables without requesting root. When pins are active, unresolved connections are blocked to avoid sending traffic through the wrong node.

- Updated the Root supervisor to `asteriskd 2.5.3` for network handovers and Android validation. TPROXY handles marked traffic earlier and can provide UID-scoped routes on supported IPv4-only networks when IPv6 is enabled.
- TUN ROOT now handles plain DNS for the selected scope when Android receives a local resolver address from a router. Other LAN connections retain their usual route.
- Some domains depend exclusively on a single encrypted DNS path. When a group has one standard proxied Google or Cloudflare DoT resolver, RuleProxy now tries DNS over HTTPS to the same resolver in parallel. Both use the default node. DNS grouping, source profiles and WebDAV files stay intact.
- All three modes clear the core DNS cache and retire old resolver sockets on node and default-link changes. Root modes also request an Android DNS cache flush. Switching nodes preserves ordinary app connections. Independent Root reports ready after DNS setup. The selected package list uses one consistent UID mapping at startup.
- **Install over your current APK**. Stop and start once if the dashboard says an older independent Root session is still active. Keep the same app selection and profile.
- Custom resolvers, nonstandard ports and multi-server lists keep their existing behavior. Resolution can still fail when both encrypted paths are unavailable. Desktop changes are limited to versioning and documentation.

[Windows application routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.8/docs/windows-application-routing.md) · [Android and AsteriskMETA](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.8/android/COMPARISON.md) · Desktop MIT · Android GPL-3.0
