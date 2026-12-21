# RuleProxy Android 0.5.10 与 AsteriskMETA 1.3.5

本文对照 [AsteriskMETA v1.3.5 的源代码](https://github.com/Asterisk4Magisk/AsteriskMETA/tree/158b2e22ea4fb60cd4f0f6b0ccc4ce21e4ba597b)。如果使用内联 YAML、单一当前节点和应用白名单，三种接管方式都可用。如果配置依赖外部 provider、多策略组分别选路或定时订阅更新，迁移后会失去相应能力。

## 三个容易混淆的设置

| 设置 | AsteriskMETA 1.3.5 | RuleProxy 0.5.10 |
| --- | --- | --- |
| 代理引擎 | [默认 VPN Service](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/app/AppState.kt)，另有多种 Root 模式 | [默认 TPROXY ROOT](app/src/main/kotlin/org/ruleproxy/Store.kt)，也可选 TUN ROOT 或 VPN Service。无 Root 时选择 VPN Service 即可 |
| 接管范围 | 默认全局，也有白名单、黑名单 | [设置 → 接管范围](app/src/main/kotlin/org/ruleproxy/Screens.kt)默认选中应用。切到「全部应用 · 全局」会保留原名单。空名单会提示选择应用，避免意外接管所有应用 |
| 开机连接 | [VPN 自启](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/features/boot/AutoConnectBootReceiver.kt)与 [Root 引导脚本](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/app/effects/RootBootScriptSynchronizer.kt)各自关闭 | [VPN 和 Root 各有开关](app/src/main/kotlin/org/ruleproxy/Boot.kt)，默认关闭。VPN 和受控 Root 通过系统广播在解锁后连接。可为 Root 单独开启 [独立守护](app/src/main/assets/resident.sh)，由 service.d 引导 |

选择 VPN Service，打开「开机自动连接」，首次允许系统 VPN 请求。准备好活动配置和接管范围后，系统重启并解锁时自动在后台连接，无需进入应用。Android 保留 VPN 状态标识和前台服务通知。固件对自启动、后台运行的限制和用户强行停止应用均可能影响开机广播。授权失效时，应用提示重新授权，禁止通知时可打开首页点「启动」。

开启此选项后，覆盖升级只恢复因升级而中断的 VPN。手动停止后再升级会保持停止。下次重启仍会按开关的状态连接。上游参考 [BootAutoConnect](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/features/boot/BootAutoConnect.kt) 和 [VpnSession](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/engine/vpn/VpnSession.kt)。

## 后台运行与恢复

| 场景 | AsteriskMETA 1.3.5 | RuleProxy 0.5.10 |
| --- | --- | --- |
| 划掉最近任务 | [独立 :service 进程](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/AndroidManifest.xml)，连接后依靠系统 VPN 绑定 | VPN 使用 `:vpn` 进程、前台服务与系统 VPN 绑定。两种 Root 引擎默认使用 `:root` 进程。独立守护模式由 Root 管理器运行，应用仅作控制台。界面只在可见时接收状态，关闭界面不会发出停止命令 |
| 系统回收进程 | [服务返回 START_NOT_STICKY](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/engine/vpn/AsteriskVpnService.kt)，响应系统始终开启请求 | [三种引擎请求 START_STICKY](app/src/main/kotlin/org/ruleproxy/Services.kt)，只恢复尚未停止且仍获授权的会话。系统决定重建时机。受控 Root 仅在第一次接管成功后允许系统重建，仍需 su 授权 |
| 核心退出 | VPN 的 Mihomo 运行在服务进程内 | VPN 的 Mihomo 是独立子进程。核心或 HEV 退出、控制器连续失联时保留 VPN 描述符，重新加载已保存的节点，退避重试。重连期间流量可能暂停，已有连接可能需要重建 |
| 开机连接 | 同时支持应用自启和系统始终开启 | 在应用内开启自动连接，解锁后使用现有配置。只开应用自启时，手动停止持续到下次启动或重启。需要彻底关闭时，关闭自启并停止 VPN。系统「始终开启 VPN」另由 Android 设置控制 |

[RuleProxy 下拉磁贴](app/src/main/kotlin/org/ruleproxy/ProxyTile.kt)与[上游磁贴](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/features/quicksettings/ProxyQuickSettingsTileService.kt)均可控制代理。未授权或配置不全时会引导回应用。VPN 断网冷启动会等待默认网络，切网后更新底层网络并清理旧连接和 DNS 缓存。界面可见或显示实时通知时每秒采样。两者都关闭时，亮屏每 15 秒、息屏每 60 秒检查一次。核心退出会单独唤醒受控服务。

RuleProxy 使用 [asteriskd v2.5.3](https://github.com/Asterisk4Magisk/asteriskd/tree/83194dd066559702f1b7ac63b8502bf70a5de019)，沿用分应用 DNS 补丁。Root 核心在 Android 验证新网络期间跟随明确的默认出口。开启 IPv6 后，在兼容的纯 IPv4 网络上，TPROXY 可为接管范围内的 UID 补充 IPv6 路由，原生 IPv6 恢复后撤销。必需子进程退出后，守护进程会先撤销自己的规则。RuleProxy 在收到退出确认后再尝试恢复，授权失败、路由冲突或退出未确认会中止。Root 恢复期间可能出现直连窗口。普通 VPN 在核心单独崩溃时可保留接口。两者都无法保证旧的 TCP 连接不中断。

「独立 Root 守护」和「开机自启 · ROOT」各自可选。启用独立守护后，强行停止应用仍可能保留代理。配置及节点凭据会存入仅 Root 可读的私有目录。自启通过 [Magisk](https://topjohnwu.github.io/Magisk/guides.html)、[KernelSU](https://kernelsu.org/guide/module.html) 或 [APatch](https://apatch.dev/apm-guide.html) 的 `service.d` 执行，可在首次解锁前运行。应用数据清除或授权标记删除会请求停机。手动停止会暂停后续自启，点启动或重新开启自启可恢复。卸载前请先停止再关闭独立守护，删除脚本和配置副本。

Root 管理器拒绝查询时，独立守护显示「状态待确认」并暂停下次自动启动。仍可从首页请求停止。恢复授权后点「检查状态」，需要继续自启时重新同步配置，需要卸载时关闭独立守护并清理副本。

选择多个节点的配置后，停止代理并进入「设置 → 接管范围 → 选择应用」。点已选应用旁的「默认」可单独指定节点。两个 Root 模式使用 UID 分流，VPN Service 在 Android 10 及以上使用系统连接归属接口。共享同一 UID 的应用共用出口。指定节点仅改变原本跟随默认节点的代理连接，保留直连、拒绝和 DNS 规则。全局模式下打开「应用节点」可直接指定节点。两种范围共享设置，切回选中模式后，名单外的应用仍直连。

进入「设置 → 后台运行」可请求忽略电池优化、打开 Android VPN 设置和应用信息。使用[始终开启 VPN](https://developer.android.com/develop/connectivity/vpn#always-on) 时，首页提供「管理 VPN」。若同时启用阻止无 VPN 连接，分应用模式下未选中的应用可能断网。系统强行停止、VPN 权限被撤销或厂商禁用自启动，都可能中断恢复。没有后台弹窗、强制解锁、定时唤醒或自动操作系统授权。

## 接管后怎样转发

- [Android 规则编译](app/src/main/kotlin/org/ruleproxy/Config.kt)保留 `DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`，其余转发目标指向当前节点。源配置的代理组仍可同步。需要逐组指定不同出口时，规则结果会与上游不同。
- [桌面规则编译](../ruleproxy/config.py)保留拒绝规则，进入核心的普通转发规则统一走当前节点，包括源配置中标记为 `DIRECT` 的规则。Windows 全局模式设置当前用户的系统代理，只覆盖遵循系统代理的应用。按应用模式使用 ProxiFyre 的程序路径匹配。
- VPN Service 使用 Android 的应用名单接口和 HEV。Root TUN 使用 Mihomo 主 TUN 接口，选中模式按[上游策略](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/engine/mihomo/MihomoRootTunPolicy.kt)补充系统 UID 0、1051、1052。分应用模式只生成去除自身后的 UID 白名单，全局模式只排除自身。TPROXY 使用 asteriskd，构建时在临时目录应用 [DNS 补丁](asteriskd/scoped-dns.patch)，复用原有 UID 链处理分应用 TCP 和 UDP 查询。VPN 与 Root 均保留私网绕过，设备本身、局域网、系统服务有各自的路由例外。

## 功能差异

| 领域 | 当前行为与影响 |
| --- | --- |
| 原生组件 | [asteriskd 和 HEV](NOTICE.md) 固定在上游对应提交。内置 Mihomo 1.19.35 和 GEO 数据，开放 GEO 更新和核心诊断。保留 IPv6、IPv6 优先、HTTP/TLS/QUIC 嗅探与强制 DNS 映射，自动分配本地端口 |
| DNS 和热点 | Android 优先使用非空源 DNS，缺省时采用 DoH。TPROXY 对经节点转发的单一标准 Google 或 Cloudflare DoT 地址并行尝试同一服务的 DoH。TPROXY 将含主机位的 fake-IP 网段转换成守护进程所需的网络地址，保留 Mihomo 原值。支持 Root 热点接口选择。实际转发取决于内核、接口和固件支持 |
| 配置与订阅 | [配置导入](app/src/main/kotlin/org/ruleproxy/Profile.kt)支持本地 YAML、手动拉取 HTTPS 订阅、配置切换及 16 类内联节点协议。非空外部 provider、脚本、子规则、tunnels、节点链等不兼容。上游的 [provider 管理](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/engine/mihomo/MihomoProviderSupport.kt) 和 [定时更新](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/features/subscription/runtime/SubscriptionWorker.kt) 没有移植 |
| 操作与监测 | 可查看总速率、流量、连接数和核心内存。缺少上游的 [逐连接监测](https://github.com/Asterisk4Magisk/AsteriskMETA/tree/v1.3.5/app/src/main/kotlin/features/monitoring)、[策略组交互](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/features/mihomo/MihomoProxyPage.kt)、[规则编辑器](https://github.com/Asterisk4Magisk/AsteriskMETA/blob/v1.3.5/app/src/main/kotlin/features/mihomo/MihomoRuleEditor.kt)和扫码导入 |
| 按设计删减 | 移除 BPF2SOCKS、TUN2SOCKS、Meow、AsteriskEnhance、eBPF 匹配、黑名单、广播与条件控制、覆写脚本、内置 Logcat 和部分外观选项。私网、接口、端口与嗅探细项不提供手工编辑 |
| 双端新增 | [隔离测速](app/src/main/kotlin/org/ruleproxy/Measurements.kt)使用独立认证回环监听，测速不切换在线节点。延迟测试为统一延迟、8 路并发、5 秒超时。支持手柄拖动、按指标排序及 [WebDAV 三方合并](../sync/README.md)，Android 应用名单独立备份 |

## 验证范围

[Android 验收](ci/acceptance.py)在普通应用权限下检查 VPN、重启、更新、WebDAV 往返与测速期间的在线请求。[原生验收](ci/native_root.py)使用 AOSP 模拟器的特权测试环境，从发行包提取二进制和脚本，检查不连续 UID、未选应用、DNS 转发、停止后的防火墙、策略路由与临时文件。[解析回归测试](ci/secure_dns.py)使用独立测试应用的 UID，让 Android 解析域名后再通过所选节点访问 HTTP 服务，分别模拟 DoT 和 DoH 故障。签名安装和 Root 管理器交互需另外在目标设备验证。模拟器或云手机的结果不能证明每款实体机的后台策略、热点转发、运营商 IPv6 或所有节点协议均兼容。
