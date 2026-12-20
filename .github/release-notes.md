## RuleProxy 0.5.7

### Windows 按应用代理升级与分级诊断

- **升级至 ProxiFyre 2.11.0**：完整固定官方安装资产、Burn 清单与 MSI 内文件校验，首页保持「选中应用」与「全局系统代理（WinINet）」两种模式，不引入虚拟网卡 TUN。请停止旧版面板后运行新版 `Setup-Windows.cmd` 原地升级引擎与控制服务。
- **三档应用接管范围与显式直连排除**：支持「仅主程序（整路径精确匹配）」「主程序及安装目录内辅助程序（受控 `**` 通配符）」「主程序及全部子进程（ETW 启动链继承）」三档独立配置与智能推荐；子进程继承规则自动优先于目录规则。默认模式解除 Gemini 固定 `app.asar` 哈希锁和 Antigravity 固定双 EXE 限制，软件更新换目录后无需重新配置，同时保留旧版偏好恢复机制。高级设置支持按行填写 `RdpSync.exe` 等直连排除项。
- **全机 DNS 代理（默认关闭）与 IPv6 策略**：默认保持 `Direct`（TCP/UDP 53 均直连），未选应用零干扰；高级设置提供可选全机 DNS 代理及目标 IP 覆盖。IPv6 支持自动检测、允许双栈或仅 IPv4（阻断匹配应用 IPv6 泄漏迫使回退 IPv4），切换节点自动重检。
- **完整策略重载与分级实时联网诊断**：修复仅修改接管范围、排除项、DNS、地址族或日志级别时跳过引擎重载的问题。常规诊断无需重启服务，结合连接表、Mihomo `/connections`、ETW 丢失计数与引擎告警区分「已走代理 / 存在直连外联 / 被阻断 / 无法确认」；需二次确认后才启用限时 20 秒的私有 DACL Debug 采样，结束、取消或异常后自动恢复 `Info` 并清理临时抓包文件。实验性 WFP 出站守卫保留在高级设置且默认关闭。
- Android 端与 WebDAV 同步格式保持不变，同步升级版本号便于统一管理。

### Windows per-app routing upgrade and tiered diagnostics

- **Upgraded to ProxiFyre 2.11.0**: Official installer assets, Burn manifest and MSI file hashes are pinned. The dashboard stays focused on Selected apps and Global system proxy (WinINet) with no TUN virtual adapter. Stop the previous dashboard and run the new `Setup-Windows.cmd` to upgrade both services in place.
- **Three per-app scopes and explicit direct exclusions**: Choose exact executable whole-path matching, recursive installation directory (`**`), or ETW child-process inheritance (`includeChildren`), with smart recommendations that keep inheritance rules ahead of directory wildcards. Normal per-app mode removes the fixed Gemini `app.asar` hash gate and Antigravity fixed binary pair so versioned updates keep working while preserving legacy profile recovery. Add direct exclusions such as `RdpSync.exe` in advanced settings.
- **Optional system-wide DNS proxy (off by default) and IPv6 controls**: `Direct` remains the default for both TCP and UDP port 53 so unselected apps stay untouched. Optional `Proxy` mode supports IP/port overrides and fails closed while active. IPv6 supports automatic detection (re-evaluated on node switches), dual-stack, or IPv4-only blocking to trigger IPv4 fallback.
- **Full policy diffing and evidence-based diagnostics**: Changing scope, exclusions, DNS, address families or log level now reloads the engine reliably. Normal diagnostics never restart the service, correlating local sockets, Mihomo `/connections`, ETW counters and engine alerts into Proxied, Direct, Blocked or Uncertain states. Confirmed 20-second deep Debug sampling uses SYSTEM/Admin-only DACL files and automatically restores `Info` while removing temporary captures on completion, cancel or recovery. The experimental WFP egress guard remains off by default.
- Android behavior and the WebDAV sync format are unchanged; version numbers are bumped in sync.

[Windows application routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.7/docs/windows-application-routing.md) · [Android and AsteriskMETA](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.7/android/COMPARISON.md) · Desktop MIT · Android GPL-3.0
