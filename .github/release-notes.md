## RuleProxy 0.5.5

### Android 分应用代理与 DNS 修复

- 修复 Android 13+ 在 Root 模式下「选中应用」分应用代理偶发无网、切到全局后才恢复的问题：分应用 Root 会话自动切至 `redir-host` 并经代理发起加密 DNS 查询，避免 `fake-ip` 网段与系统 DNS 缓存交叉污染。
- Root 模式下接管系统 DNS 解析进程（`AID_DNS` / `AID_DNS_TETHER`），在会话运行期间自动临时关闭系统自动私人 DNS（保留用户显式配置的严格模式域名），停止或退出后自动还原原设置并刷新系统 DNS 缓存。
- 重写源配置中的 DNS `detour` 至当前选中节点，补齐 `default-nameserver` / `proxy-server-nameserver` 与 `respect-rules`，并在切换网络或启停时同步清理 Root/VPN 上行连接与解析缓存。
- 可直接覆盖升级。桌面端仅同步版本号和文档。

### Android per-app proxy and DNS fixes

- Fixed intermittent loss of connectivity in Android 13+ Root Selected-apps mode that previously required toggling All-apps mode: per-app Root sessions now use `redir-host` with proxied encrypted DNS so `fake-ip` entries cannot poison shared system DNS caches.
- Included system DNS resolver UIDs (`AID_DNS` / `AID_DNS_TETHER`) in Root interception, temporarily disabled opportunistic Private DNS during active Root sessions while preserving explicit Strict hostnames, and restored the original setting plus flushed system DNS caches on stop or exit.
- Rewrote upstream DNS `detour` rules to the active node, ensured `default-nameserver`, `proxy-server-nameserver`, and `respect-rules` are configured, and cleared stale connections and DNS caches across Root/VPN uplink transitions.
- Install over the previous release. Desktop changes are limited to versioning and documentation.

[Android and AsteriskMETA](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.5/android/COMPARISON.md) · Desktop MIT · Android GPL-3.0
