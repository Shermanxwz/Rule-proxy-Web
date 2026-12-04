# RuleProxy Web

本机 Web 面板：导入自己的 Mihomo YAML、选择节点、自定义应用。按应用模式下，Windows 兼容模式使用 ProxiFyre 按程序路径转发；Linux 使用网络命名空间隔离。全局模式使用系统代理，不使用 TUN。

**源码版本 0.4.11（对应最新 Release `v0.4.11`）。Windows 按应用的兼容模式使用 ProxiFyre 2.6.4 + Mihomo 1.19.32，关闭 TUN。安装包验收前请核对对应 Release 的 `SHA256SUMS.txt` 以及[产品验收记录](https://github.com/Shermanxwz/Rule-proxy-Web/tree/main/verification/windows-2026-10-16/proxifyre-product)中与包摘要一致的报告；只有报告实际通过的项目属于已验证范围。**

Windows 的目标是让自定义应用走所选代理节点，但不提供 Linux 同等的 DNS、子进程和故障隔离（具体边界见下文）。0.4.8–0.4.11 将面板重构为精简单页桌面控制台（支持浅色/深色/跟随系统三态外观），新增不切换主节点的本机隔离下载/上传峰值测速与一键测速，并补齐 Windows/Linux 跨平台 Web 应用多开窗口、常驻面板无缝接管与 Windows 休眠/唤醒抗断网优化。Linux 保持原有网络命名空间隔离运行时，支持已安装 Web 应用识别（0.4.5）、原所属 Profile 显式共用（0.4.7）与沙箱内多开窗口（0.4.11）；Windows Web 应用同样支持原所属 Profile 显式共用（0.4.6）与多开窗口（0.4.8）。

## 选择接管范围

面板提供“按应用”和“全局”两种模式，默认按应用；停止核心和本工具启动的应用后才能切换。配置导入、节点选择和应用清单按原方式保留。全局模式下遵循系统代理的程序都会经过规则，应用开关只决定启动清单。

0.4.4 起移除重复的“系统代理兼容”开关。需要系统代理时统一选择全局；旧设置不会自动扩大为全局范围。旧版系统代理恢复记录仍按原流程处理，首次保存会备份含已移除开关的设置。

全局模式只把当前用户的系统代理指向本机核心（Windows：WinINet 系统代理；Linux：GNOME 兼容桌面的 gsettings），不安装 TUN，不改防火墙、路由和 DNS，不需要额外权限组件。开启前保存原系统代理，停止或核心退出时恢复；独立的同用户恢复进程会在面板意外退出后尝试还原，恢复失败时保留记录供重试。系统代理指向不可用端口期间，遵循系统代理的程序可能暂时无法联网。不读取系统代理的程序会直连。

Linux 按应用模式继续使用网络命名空间隔离。Windows 从 0.4.0 起只提供兼容模式：“独立网络（实验）”已移除。它和兼容模式存在同样的系统 DNS 与系统服务代办绕过，却只能转发 TCP、不支持商店应用和共用原应用资料，已绑定的隔间无法删除，也未通过产品验收。从 0.3.x 升级时，原先选择独立网络的应用自动转为兼容模式，安装程序会清除旧的隔间日志；已创建的隔间在重启 Windows 后消失。实验结论保留如下。

兼容模式在折叠的“高级网络设置”中保留“出站守卫（实验）”：SYSTEM 控制服务为路径清单中的程序写入自有 WFP 持久规则，允许本机代理连接及下述经过验证的应用本机通信，其余出站（直连、局域网、未经验证的本机端口、直连 DNS、UDP、IPv6）阻断，后端或面板故障时不恢复直连。系统服务代办的 DNS 解析仍可能外发；该功能尚未通过 Windows 原生不泄漏验收，不提供 Linux 等效隔离。**它与 ProxiFyre 透明转发互斥，默认关闭：**守卫在 WFP 连接授权层拦截，不读代理设置、靠 ProxiFyre 转发的程序发出的连接会先被拒绝，开启后这类应用会断网。[2026-10-26 Server 2025 实测](https://github.com/Shermanxwz/Rule-proxy-Web/actions/runs/40304434929)中，开启守卫后所选程序与其辅助程序的 TCP 均返回 WinError 10013、UDP 超时，未选程序照常直连；关闭后路径代理恢复。仅当所选应用本身使用本机 HTTP/SOCKS 代理时才适合开启。升级不改变已有守卫设置。

### Windows 自动本机通信

无需勾选兼容开关，也不限于 Antigravity。出站守卫启用时，以每个已选应用的主 exe、显式相关程序及已解析的软件包辅助程序组成路径组。控制服务确认基础守卫实际覆盖后，自动核验同一组、同一用户的 `127.0.0.1` TCP 监听端口，为确切客户端路径、服务端路径和端口建立动态规则。它不开放任意本地服务、局域网、IPv6 或 UDP，也不把两个无关应用组经共享辅助程序递归合并。

未启用守卫时无需额外放行；启用前已有监听实例会跳过并提示退出后重启。端口退出时先撤销再重新核验；端口归属冲突等故障仍保持出站限制。通过面板明确停止核心且完成清理后可以重新启动，不再靠“关闭兼容、再开启”清错。界面区分已配置、等待监听、等待重启、实际端口生效和故障；端口生效不代表互联网连接成功。Windows 规则仍按路径与用户生效，不是严格逐 PID 隔离。Antigravity 的启动恢复（自有 Job 内的语言服务与界面握手）继续保持专用，不对其他软件发送其私有协议。

**已移除的独立网络（实验）已知存在系统 DNS 和系统服务代办绕过，不能提供 Linux 等效隔离，也未通过产品验收。** [Windows Server 2025 普通用户实验](verification/windows-2026-10-19/compartment/primary-abi-fixed/assessment.json)确认 Edge 在保留低完整性受限子进程的情况下可以渲染代理页面，但同一普通账户仍可通过 WMI 启动隔间外进程并直连。六类系统 DNS 查询均有网卡外发记录，甚至 `getaddrinfo` 返回失败时也会外发。两种受限主令牌配置使 Python、PowerShell 或 Edge 启动失败，不能把这些失败算作防泄漏成功。此前的 [AppContainer 浏览器实验](verification/windows-2026-10-19/appcontainer-browser-experiment.json)同样未通过浏览器兼容验收。2026-10-20 在 Windows Server 2025 上的[诊断实验](verification/windows-2026-10-20/findings.json)用网卡抓包确认：零权限 AppContainer 内六类系统 DNS 查询没有在网卡上出现，带 `internetClient` 的对照容器则有；但 Chrome、Edge、Firefox 整体放进该容器后仍全部无法渲染，崩溃点各不相同。该实验只覆盖 DNS，未测直连 TCP/UDP、其它应用和交互式 Windows 11，不构成 Linux 等效隔离或产品验收。

[Windows 11 补测记录](verification/windows-2026-10-19/compartment/preflight-native/assessment.json)在修复便携 Python 漏文件后，确认六类普通用户系统 DNS 查询外发，以及普通用户 WMI 在默认隔间创建子进程并直连。普通用户 Edge 的隔间内外页面对照仍成功。整轮实验另有状态文件写入失败和 PowerShell 退出超时，仍按失败归档；它不代表安装版产品或可见界面验收通过。[此前含无效 Python 探针的记录](verification/windows-2026-10-19/compartment/native-abi-fixed/assessment.json)保留供对照。

[PSEC 与隔间组合实验](verification/windows-2026-10-19/compartment/psec-smoke-first/assessment.json)已在实际更新至 `26200.9711` 的 Windows 11 上运行：普通用户中继对照和 PSEC 接口探测成功，但执行器随后退出，尚未取得应用、子进程或浏览器成功运行的证据。该方向仍未通过功能验证，更未通过 DNS、系统服务和产品验收。 [官方 26H2 基础镜像对照](verification/windows-2026-10-19/compartment/psec-smoke-media/assessment.json)的实际版本为 `26300.9457`，固定执行器在能力检查阶段报告不支持所需的回环入口，没有尝试启动应用；它不能替代更新后的 `26200.9711` 运行，也不能用于宣称组合隔离通过。

Windows 卸载前请先用原安装账户停止全局代理；如果改用其他管理员账户且原连接标志尚未恢复，卸载会保留恢复组件并提示先完成恢复。恢复检测到设置冲突时也会保留记录，不覆盖无法确认归属的设置。

从 0.3.0-rc.14 及更早版本升级：面板会检查旧版全局 TUN 遗留的自有阻断规则和 DNS 策略。恢复未能确认时应先完成恢复，再启动新的代理；卸载也必须先恢复网络状态，再删除恢复组件。

旧版全局 TUN 导致断网：下载并解压本仓库，在受影响的 Windows 账户中双击 **`Recover-Windows-Network.cmd`**，确认管理员权限即可离线恢复本项目自己的服务、自启、WFP、NRPT、TUN 路由及可确认归属的系统代理。默认不动其他软件的代理与网络规则。[完整说明、只读检查与退出码](docs/windows-network-recovery.md)。不保证修复第三方 / 物理网络故障，也不会全机重置防火墙或网卡。

## Windows 开始使用

目标系统为 Windows 11 x64；ARM64、x86 未验证，Windows Server 仅作为自动化对照环境。系统需保留正常的驱动签名验证与 .NET Framework 4.7.2 以上组件。

1. 在 [GitHub Releases](https://github.com/Shermanxwz/Rule-proxy-Web/releases) 下载对应发布版本的 `RuleProxy-Web-<版本>-windows-x64-online-setup.zip`，核对同一发布页的 `SHA256SUMS.txt`，完整解压到可写目录。
2. 从日常登录账户双击 `Setup-Windows.cmd`。首次联网下载并校验固定版本的 Python、PyYAML、Mihomo、ProxiFyre、NDIS 驱动和 VC 运行库，无需预装 Python；准备完成后按需允许 UAC 安装。支持以该账户的管理员权限启动安装。固定许可证原文已随包附带，无需访问 GitHub 原始文件站点。
3. 下载失败时，保留 `.windows-cache`，从同一目录再次运行 `Setup-Windows.cmd`，可复用已经校验的依赖。临时连接中断会有界重试，校验不通过会停止。如果安装返回 `3010`，先重启，再运行同一安装入口续装。
4. 安装成功后会在后台启动，安装窗口保留结果供查看。需要操作时，以同一安装账户双击桌面的 `RuleProxy Web` 快捷方式，或 `%ProgramFiles%\RuleProxy-Web\Start-Windows.lnk`，即可打开 Web 面板，不弹 CMD、PowerShell 或 Mihomo 控制台。也可手动访问 `http://127.0.0.1:8879`。
5. 在 Web 面板导入自己的 YAML，选择真实代理节点，添加应用并启用其代理开关，再启动核心和应用。

安装包没有预装任何用户 YAML、订阅或节点凭证。[示例 YAML](https://github.com/Shermanxwz/Rule-proxy-Web/blob/main/examples/ruleproxy.example.yaml) 仅供源码阅读，需要换成自己的节点后导入。

Web 面板采用精简单页桌面控制台布局（0.4.10–0.4.11）：顶部统一为状态与启停控制舱，集成运行状态指示灯、当前节点胶囊、启动/停止主按钮、本机代理地址一键复制、接管范围切换与可折叠后端能力详情；顶部右侧支持浅色 / 深色 / 跟随系统（`外观：自动 / 浅色 / 深色`）三态外观切换，全站零外部资源依赖并保持严格本机 CSP。首屏聚焦三列平铺的「代理节点」卡片与双列「应用启动台」，低频的 YAML 配置导入（支持拖拽文件）与已安装应用扫描在已有配置/应用后自动折叠收纳。

节点卡片支持直接点击切换。启动核心后，可对单个或全部节点测试延迟与下载/上传峰值速度：

- **延迟测试（单个 / 全部）**：通过目标节点访问 Google 204 页面，卡片以红/黄/绿分级色标展示本次请求延迟；失败也可能是测试目标不可达，并不等于所有网站都不可用。
- **隔离峰值测速（0.4.9 起，`POST /api/node-speedtest`）**：单节点卡片提供「测速」按钮，节点栏提供「一键测速」（逐节点串行测速避免带宽争抢，显示实时进度条并可随时点击「停止测速」中断）。启动核心时自动在 `127.0.0.1` 分配带单次随机认证口令的独立测速监听器与隐藏策略组 `RuleProxySpeedtest`，**全程直连目标节点测速，不切换也不中断当前正在使用的主节点（`RuleProxySelected`）**。
- 测速引擎（`ruleproxy/speedtest.py`）纯 Python 标准库实现、零外部依赖，仅经本机独立测速代理连接固定的 `speed.cloudflare.com` 公开测速端点（不接受自定义 URL、不修改系统代理），以双流并发、有界时长与字节上限（下载单流上限 25 MiB / 4 秒，上传单流上限 16 MiB / 4 秒）及 `0.5s` 滑动窗口计算下载/上传峰值（Mbps），悬停可查看均值；上传阶段跳过初始本地回环缓冲并校验服务端 HTTP 200 确认，避免虚高。

登录后自启动可在 Web 面板中开启，静默运行，不自动打开浏览器；安装结束后的后台启动也不会打开浏览器。后台启动错误写入 `%LOCALAPPDATA%\RuleProxyWebSafe\panel.log`，核心日志为同目录的 `core.log`。`Start-Windows.cmd` 保留为兼容入口；直接双击 CMD 本身可能短暂显示命令行窗口，日常请使用上述快捷方式。首次安装仍会显示准备进度并请求 UAC 授权。

面板支持普通权限和当前安装账户的管理员权限，也支持 UAC 已关闭的环境，无需为启动 RuleProxy 改动 UAC 设置。面板、Mihomo 和所选应用沿用当前进程的权限；管理员运行时面板会显示权限继承提示。高权限面板根据真实本机 TCP 连接、进程令牌和 Windows 账户 SID 校验每个请求，允许同账户访问，拒绝其他账户；这是账户级校验，不区分同账户下的不同程序。

安装会拒绝接管另一个来源的既有 ProxiFyre。已有共享 NDIS/VC 组件只有符合兼容与签名检查时才复用。程序、服务入口和固定依赖放在受保护的 `%ProgramFiles%\RuleProxy-Web`；官方引擎位于 `%ProgramFiles%\ProxiFyre`。普通用户只能读取代码；控制服务协议只处理固定引擎和应用路径规则，不提供任意管理员命令执行接口。

| 组件 | 职责与权限 |
|---|---|
| 当前账户面板与按应用 Mihomo | 读取用户 YAML、管理节点、启动用户应用；沿用当前账户的实际启动权限 |
| 全局 Mihomo | 与按应用模式相同的本机用户核心，只监听 127.0.0.1；系统代理指向它，停止后恢复 |
| `RuleProxyControl` | 固定入口的 SYSTEM 服务；验证安装身份、请求结构、路径和核心进程；控制官方路径代理引擎、可选出站守卫及自动核验的本机通信例外 |
| `ProxiFyreService` | 官方 LocalSystem 服务，手动启动；把匹配应用的受支持流量交给本机 Mihomo SOCKS 入口 |
| 用户状态 | `%LOCALAPPDATA%\RuleProxyWebSafe`：导入配置、设置、日志和浏览器私有配置 |
| 安装状态与日志 | `%ProgramData%\RuleProxy-Web`：归属、续装状态和安装日志 |

0.4.8 起，Windows 休眠/唤醒与后台轮询经过专门加固：命名管道通信与看门狗改用防睡眠跳变的有界活跃计时，ACK 超时放宽至 5 秒，只读状态查询在瞬时超时或断连时执行有界退避重试（变更请求不重放），面板在检测到睡眠时间跳变后给予短暂唤醒宽限并要求连续 3 次状态超时才执行故障停机（真实后端停止或非超时错误仍立即按故障保留出站守卫）；同时 `RuleProxyControl` 保持 0.5 秒进程存活检测并将 WFP/TCP 自动本机通信刷新节流至 2 秒，降低约 80% 后台轮询开销。

控制服务不负责启动应用窗口。应用由面板在当前权限下创建，并放入本工具持有的 Windows Job 中。按应用启动时同时设置指向本机 HTTP 代理的环境变量，供支持代理的 CLI 及其子进程继承；Chromium 另外使用显式代理、关闭 QUIC 及限制非代理 WebRTC UDP。忽略这些设置的应用仍依赖路径转发。当前不创建已移除的实验隔间或中继。普通浏览器与 Windows Web 应用条目默认使用各应用独立的私有配置，也可显式选择下文的原应用数据模式；Web 应用开启后使用其原所属 Profile，不自动改变已有选择。

从源码使用时也可双击 `Setup-Windows.cmd`，采用相同的联网准备流程，下载缓存位于源码下的 `.windows-cache`。依赖准备在发起安装的账户下完成，失败时尚未执行系统安装。已准备的个人离线包 `RuleProxy-Web-0.3.0-windows-x64-personal.zip` 含完整固定依赖，直接进入安装；完整断网安装验收仍待完成，公开发布附件为联网安装包。

## Windows 应用规则与边界

以下路径规则及表格描述 Windows 兼容模式。

核心运行时，应用代理开关会同步已启用兼容条目的主 exe 和“相关程序路径”。每个应用最多填写 16 个相关路径，所有启用项去重后合计最多 128 个路径；不接受通配符、系统服务程序或代理组件本身。添加应用时可搜索本机清单，也可手动填写本地 exe 的绝对路径。

Windows 应用清单读取当前账户的 Appx/MSIX 注册信息，识别具有独立 exe 入口的商店桌面应用。新条目保存软件包家族与应用身份，在启动或同步规则前重新读取本机注册路径，并将当前软件包内经过验证的 exe 一并加入规则，覆盖异名辅助程序。包内其他入口、更新器也可能受影响；这是整个软件包的范围。缺少注册信息、出现歧义、遇到重解析目录或超出扫描上限时拒绝启动，不猜测路径或扫描整个 WindowsApps。UWP、宿主应用和需要系统激活的入口不在此范围。历史条目只在旧路径仍能对应唯一当前注册入口时自动迁移，否则请重新添加当前清单条目。

### 已安装 Web 应用（PWA）

Windows 清单也识别 Chrome、Edge、Brave、Chromium、Vivaldi 的 Web 应用快捷方式，保留浏览器、原资料目录和应用身份，普通浏览器与同浏览器的多个 Web 应用分别列出。仅解析快捷方式及所需安装元数据，不执行快捷方式，不读取 Cookie、密码库或历史记录。

默认添加后用真实浏览器 exe、已验证的 HTTP(S) 启动网址及 RuleProxy 独立资料目录打开应用窗口，不把原来的 `--app-id` 直接传进未安装 PWA 的空资料目录。首次需要重新登录，之后独立资料会保留。未解析到启动网址时展示原因并禁用添加，避免打开错误网址。

0.4.6 起，Windows 已添加的 Web 应用可显式勾选 **使用原应用数据**；默认仍为 `false`，已有条目不会批量开启。开启后按已保存并核验的浏览器和原所属 Profile 精确启动：有应用 ID 时优先使用 `--app-id=<id>`，仅有启动网址的入口使用 `--app=<url>`。直接共用该 Profile 的登录资料和浏览器配置，修改互通；不复制 Cookie、密码或历史数据库，也不选择任意其他资料目录。

选项按应用保存，下次启动生效；已创建的应用快捷方式跟随当前保存的选择，无需为切换资料模式重新创建。切换前请先关闭本工具启动的实例，并等待清理、资料检查完成；运行或处理中时开关保持禁用。若由本工具新建浏览器实例，之后的其他 PWA 或普通窗口可能共用该实例；点击“关闭共享实例”、停止核心或退出面板时，这些同实例窗口会一起关闭，并非只关闭当前 PWA 窗口。已有 Chrome 等外部浏览器进程也可能接力打开原 Profile 的应用窗口，但这些原有进程不纳入本工具的关闭范围，也不会被强制结束。

0.4.8 起，Windows 兼容与全局模式均支持同 Web 应用多开窗口：对运行中的 Web 应用点击面板「新开窗口 ↗」或再次触发快捷方式启动时，以 `--new-window --app=<start_url>` 在同一独立资料或原所属 Profile 下再开独立应用窗口，并纳入副进程跟踪与实例关闭范围。

0.4.5 起，创建快捷方式时优先使用该 PWA 已安装的原始 ICO 图标，而非浏览器图标。图标经校验后缓存到 RuleProxy 状态目录下的 `shortcut-icons/<应用 ID>/<内容摘要>.ico`，不修改原图标或读取登录数据；原图标缺失、损坏或有歧义时才回退浏览器图标。快捷方式仍启动 RuleProxy 保存的应用，图标变化不改变代理和资料选择。

**这是安装入口识别和应用资料选择，不是按网站隔离流量。** Web 应用、普通浏览器及其他 PWA 若共用 exe，就共用 Windows 路径代理范围；停用一个条目而另一个同路径条目仍启用时，该路径仍受代理规则影响。独立资料模式不会自动迁移原配置中的扩展、离线缓存和后台通知；原资料模式直接使用原 Profile，不执行资料迁移。

源码版识别当前用户安装的 Google Gemini 桌面版：启动时不注入它拒绝的 Chromium 代理参数，按应用模式同步其启动器与版本目录中的主程序和辅助程序路径。Gemini 更新后，应从面板重新启动以刷新路径规则；第三方更新器或系统服务代发的流量不在此保证范围内。此兼容方案仍需针对实际 Gemini 登录和流量完成验收。

**兼容模式的规则按程序路径作用，不能只限定面板启动的某一个 PID。** 同路径的其他实例也会受影响；已有连接可能要重启应用后才按新规则建立。上游对含目录分隔符的条目使用完整路径文本的“包含匹配”，因此少数包含同样文本的相似路径也可能命中。[官方匹配规则](https://github.com/wiresock/proxifyre/blob/v2.6.4/docs/configuration.md#application-matching-and-rule-order)

同 exe 的新实例使用同一路径规则。已识别商店软件包内的辅助 exe 自动纳入；包外或普通安装程序的异名辅助 exe 仍需加入“相关程序路径”。Job 管理进程生命周期不代表路由规则会自动继承。通过既有系统服务代发的流量也不能可靠归属于所选应用。

| 范围 | 当前行为与限制 |
|---|---|
| TCP / 一般 UDP | 配置为经本机 Mihomo SOCKS 转发；UDP 还依赖所选节点及其协议支持。实际通过范围以对应 ZIP 的产品验收报告为准 |
| UDP 53 | ProxiFyre 2.6.4 源码直接放行该端口；不提供 DNS 防泄漏保证 |
| 系统 DNS | 系统解析服务代发的查询无法可靠按原始应用归因，不由本工具全面接管 |
| IPv6 | 配置启用，但尚无本项目完整原生实证；上游明确允许 IPv6 分片直通，不能保证没有直连 |
| 引擎退出或驱动故障 | 可能恢复直连；不能保证故障期间持续阻断 |
| 未选应用 | 不配置全机默认代理、TUN 或全机断网规则；路径包含匹配的额外命中仍需留意 |

另一个[专用低权限账户原生实验](https://github.com/Shermanxwz/Rule-proxy-Web/actions/runs/39155586929)中，按账户 SID 设置 WFP 规则后，直接 TCP/UDP socket 被阻断，但系统解析器仍成功解析全新的 DNS 名。该路线已停止，不作为产品隔离方案。Linux 按应用模式继续使用下文的独立网络命名空间。

当前未完成 ChatGPT/Claude 登录流程、真实互联网出口或平台风控结果的验收，不能据此保证登录成功或账户使用结果。

上游的 [IPv6 与分片说明](https://github.com/wiresock/proxifyre/blob/v2.6.4/docs/configuration.md#protocols-and-address-families) 和 [UDP 53 处理源码](https://github.com/wiresock/proxifyre/blob/v2.6.4/netlib/src/proxy/socks_local_router.h) 是这些限制的依据。本项目的监视器会尝试处理核心或后端退出，Job 会管理自身创建的进程；两者都不等于持久的网络拒绝边界。

兼容模式的正常停止顺序是：先关闭本工具启动的应用，再停止 ProxiFyre 引擎，最后停止自己的 Mihomo。其他已存在实例不会被本工具强杀，但路径规则撤销后它们可能恢复直连。关闭浏览器页面不会停止面板；“退出面板”会执行应用和核心的停止流程。

## Linux 开始使用

要求 x86-64、Python 3.10+、bubblewrap，以及可用的用户和网络命名空间。在 Ubuntu 22.04 / 24.04 上：

```sh
sudo apt install -y git
git clone https://github.com/Shermanxwz/Rule-proxy-Web.git
cd Rule-proxy-Web
sh start-linux.sh
```

请用登录桌面的普通用户运行。面板拒绝以 root 运行；不会通过 `--no-sandbox` 启动浏览器。

首次启动会执行 `setup-linux.sh`，仅在需要时请求 sudo：安装缺少的 bubblewrap/PyYAML，准备 Ubuntu 专用 AppArmor 策略，下载固定 Mihomo，并检查隔离是否可用。pyenv、conda 等非 apt Python 会把 PyYAML 装入项目 `vendor`；没有 apt 的发行版需先用本机包管理器安装依赖。检查失败会说明原因并停止。

之后运行 `sh start-linux.sh` 即可。更新源码后，下次启动会补齐所需组件；也可单独执行 `sh setup-linux.sh`。Ubuntu 升级 bubblewrap 后应重新执行准备脚本，刷新项目专用副本。

每个 Linux 应用及子进程进入独立网络和进程命名空间，网络只有 loopback，通过专用 Unix socket 把 TCP 代理通道交给宿主 Mihomo。没有 veth、NAT、全机 TUN 或宿主防火墙规则。忽略代理设置的直连流量无法使用上联网卡；本版本的 Linux 应用通道主要提供 TCP HTTP/SOCKS，不承诺 UDP 应用兼容。

Linux Chromium 保留自己的 user namespace 与 seccomp 沙箱；仅禁用与外层运行方式不兼容的旧 SUID helper 路径。沙箱无法启动时会失败，不回退到无沙箱模式。Ubuntu 上使用项目专用、root 所有的 bubblewrap 副本及 AppArmor 策略，原 `/usr/bin/bwrap` 和全机 user namespace 限制保持原样。撤销专用配置：

```sh
sudo sh scripts/remove-linux-apparmor.sh
```

策略来源与背景见 [Ubuntu AppArmor 权限限制](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/)。默认不开放 D-Bus、桌面门户或音频服务，只按需开放直接的 X11/Wayland 显示连接；选择原应用数据时仅为 Chromium 提供受限的桌面密钥服务连接，不开放完整会话总线。隔离外既有服务不在保护范围内。

隔离应用可读写当前用户的“下载”文件夹，默认 `~/Downloads`，也读取 `user-dirs.dirs` 设置。上传文件请先放到该目录。家目录的其他文件不向隔离应用开放；下载目录若与家目录、面板数据或所有权边界冲突，则拒绝共享。面板会显示实际开放目录。

### Linux 已安装 Web 应用（PWA）

0.4.5 起识别当前用户 XDG 应用目录中的 Chromium 系 Web 应用桌面入口，支持已知安装布局的 Chrome、Chromium、Edge、Brave、Vivaldi 及所列发行渠道。仅核验桌面入口、对应的实际 ELF 程序及必要的 Web 应用安装元数据；不执行入口脚本，不读取 Cookie、密码或历史。原资料目录按 `CHROME_CONFIG_HOME`、`XDG_CONFIG_HOME` 与默认目录规则解析，标准 `Default` / `Profile N` 之外的布局保留未解析状态，不搜索其他资料目录猜测。

普通浏览器、不同 PWA 及不同原资料入口分别列出。默认添加后使用已核验的 HTTP(S) 网址和 RuleProxy 独立资料目录打开应用窗口，首次重新登录，之后保留独立资料；不把裸 `--app-id` 传给空资料目录。缺少可靠启动网址时显示原因并停用添加按钮。

0.4.7 起，Linux 已添加的 Web 应用也可显式勾选 **使用原应用数据**。默认仍为 `false`，已有选择不批量修改；开启后核验原浏览器安装渠道、资料根及已保存的精确 `Default` / `Profile N`，有原应用 ID 时优先使用 `--app-id=<id>`，URL-only 入口使用已核验的 `--app=<url>`。直接使用该 Profile 的登录资料，修改互通，不复制 Cookie、密码或历史数据库，也不猜测其他 Profile。

开启及启动原资料模式前，请完全退出占用该原资料根的浏览器，包括后台进程。原资料根或所选 Profile 缺失、未初始化、归属异常、遇到链接或资料锁时会提示处理；不移除锁或强制关闭外部浏览器，不自动换用其他资料。选项按应用保存、下次启动生效，已有快捷方式继续按已保存应用 ID 使用当前选择；运行、资料检查或清理期间先关闭本工具实例并等待处理结束，再切换选项。

0.4.11 起，Linux 端完整对齐 Windows 的 Web 应用多开与运行中再次唤起能力：Linux 按应用隔离模式通过 `namespace_helper.py` 建立宿主到 bubblewrap 沙箱的受限控制通道（仅允许同一已核验浏览器二进制在当前隔离空间内派生新窗口，不破坏网络/PID 隔离与 Profile 锁），按应用与全局模式均支持面板「新开窗口 ↗」及桌面快捷方式再次点击新开窗口。

**按应用模式只接管本工具新建的隔离实例，外部浏览器不由本工具接管或关闭。** 不采用 Windows 的同 exe 路径规则。原资料模式仍使用既有网络与进程命名空间，只额外绑定经核验的原浏览器资料根，并通过受限通道访问原桌面密钥服务；精确选择 Profile 不等于只挂载单个 Profile 子目录，不开放整个家目录或原始桌面会话总线。缺少所需密钥服务时停止启动，不切换密码存储。同一应用及子进程继续共享私有 loopback 与 Unix 通信；宿主 loopback 保持分隔，HTTP 本地请求遵循现有浏览器代理规则。全局模式继续使用系统代理，其启动不附带按应用命名空间隔离。独立资料模式不迁移原 PWA 的离线缓存、扩展与系统安装注册；原资料模式直接使用原 Profile，不执行资料迁移。

## YAML、节点与本地数据

Web 面板支持内联的真实代理节点，包括当前编译器支持的 VLESS、VMess、Trojan、SS 等。导入会重新编译本机配置：

- 关闭 TUN，只监听 `127.0.0.1`；导入的系统网络设置与额外监听器不生效。
- 保留支持的规则匹配条件和顺序；`REJECT` / `REJECT-DROP` 继续拒绝。
- 所有放行动作，包括原 `DIRECT`，统一改为所选真实节点；未匹配的流量也走该节点。不能选择 `DIRECT`、`dns-out` 等特殊出口。
- `proxy-providers`、`rule-providers`、脚本、插件、本地证书文件引用，以及进程/UID 分流规则不支持时明确报错，不静默换成另一种行为。
- Mihomo 收到域名目标时，目标解析使用经所选节点发送的 DoH；节点服务器本身的域名引导解析使用系统 DNS。这不覆盖 Windows 应用先交给系统解析器的查询，也不会修改网卡 DNS。

导入后会显示改写与忽略设置的说明。源 YAML、节点凭证只保存在本机用户状态目录；状态 API 不返回服务器、UUID 或密码。请勿将真实节点 YAML 提交到仓库或 CI 产物。

浏览器默认使用数据目录下的 `profiles/<id>` 独立配置，之后会保留该配置中的登录状态。Windows 和 Linux 的普通浏览器应用行都可在“创建快捷方式”旁开启 **使用原应用数据**：直接共用原资料，书签、历史和设置的修改会同步，不复制一份新资料。Windows 0.4.6、Linux 0.4.7 起的 Web 应用也提供此开关，均默认使用独立资料，显式开启后绑定原所属 Profile。选项按应用保存，已有应用快捷方式也会使用当前选择；下次启动生效，切换前需关闭此工具启动的实例并等待清理或资料检查完成。

普通 Windows 浏览器开启后由应用选择原生资料目录；Windows Web 应用则精确绑定已记录并核验的原所属 Profile，优先使用原应用 ID，URL-only 入口使用已核验的启动网址，不改用其他默认 Profile。已有窗口可能接力打开；面板不会接管或关闭这些原有进程。普通 Windows 应用本来就沿用自身数据，不额外显示这个浏览器选项。

Linux 共用时，请先完全关闭占用原资料根的应用。普通浏览器支持自动识别的 Chrome、Chromium、Edge、Brave、Firefox 及部分常见 Electron 应用；Web 应用按上节的安装渠道和已保存 Profile 精确解析，包括所支持的 Vivaldi 入口。找不到唯一、已初始化且未被占用的资料目录时会明确提示，不猜测其他目录。按应用模式只额外开放该应用经核验的原资料根，网络、进程和家目录隔离继续生效；Chromium 登录资料经受限连接访问原桌面密钥服务，缺少服务时停止启动，不切换密码存储。Firefox 的代理设置通过隔离环境内的临时策略生效，不替换原配置文件。全局模式使用系统代理，不附带按应用命名空间隔离。特殊安装、多默认配置或未识别的应用可能仍需使用独立资料。

配置损坏、过大或不再受支持时，面板仍会打开并提示重新导入。暂时不存在的 exe 会保留列表与登录数据，在启动时说明原因。无效设置首次保存前会另存为 `settings.recovery-<标识>.json`。最多保存 128 个应用；Windows 还需满足启用路径的总数上限。

## 快捷方式与后台运行

在应用行创建快捷方式后，可直接请求面板启动核心和应用。Windows 使用受保护安装中的私有 Python，并在桌面及“开始菜单 → RuleProxy Web”生成 `.lnk`；Linux 写入应用菜单，若存在桌面目录也会放置一份。删除应用会清理其快捷方式。

面板已经运行时复用同一实例；未运行时，应用快捷方式可启动临时托管的后台面板。0.4.8 起新增 `POST /api/promote`：常驻面板（如开机自启或桌面面板快捷方式）启动时若发现已有快捷方式临时托管的面板占用 8879 端口，会自动将其无缝升级接管为常驻模式，避免端口竞态；未接管的托管面板在所有应用与页面关闭后约 30 秒自动退出（正常空闲退出一并撤销出站守卫，异常或故障退出仍保留出站守卫）。Windows 无控制台快捷方式启动失败时，在交互式桌面下通过原生 `MessageBoxTimeoutW` 弹出有界错误提示（非交互环境静默记录 `panel.log`）。快捷方式写入创建时的端口和数据目录，更改后需要重新创建。

“登录后在后台运行”只登记当前用户的登录启动项，不需要 UAC：Windows 使用用户 Run 项，Linux 使用 `~/.config/autostart/ruleproxy-web.desktop`。登录后不自动打开页面、不自动启动核心。Windows 后台输出写入 `%LOCALAPPDATA%\RuleProxyWebSafe\panel.log`。

端口参数为 `--port`（默认 `8879`）、`--proxy-port`（`10809`）、`--controller-port`（`19097`）；必须互不相同且位于 `1025`–`65535`。默认不自动启动核心，显式 `--start-core` 需要已有可用 YAML。

## Windows 更新与卸载

更新或修复时，从新的完整联网安装包或个人离线包运行 `Setup-Windows.cmd`。安装会核对归属和固定组件，关闭本安装中该用户的旧面板/核心，替换受保护程序，保留用户数据。若已完成的旧部署、文件摘要、服务注册、安装器固定版本、VC 组件和已签名驱动全部通过检查，则复用这些组件，跳过官方组件与网络驱动的修复；否则进入原有安装或修复流程。安装日志会说明采用哪条路径。中断或 `3010` 后按提示续装。同一组固定引擎/驱动依赖下，程序目录替换失败会尝试恢复旧程序；不承诺未来版本的 ProxiFyre MSI 或共享驱动可以降级回滚。

安装会检查后台面板是否实际响应。若程序已装好但面板未能启动，安装窗口会保留失败原因并指向当前用户的 `panel.log`；详细安装会话日志位于 `%ProgramData%\RuleProxy-Web\setup-logs`。

完整卸载入口是已安装的脚本。在原安装用户的普通 PowerShell 中执行，它会按需请求 UAC：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$env:ProgramFiles\RuleProxy-Web\scripts\windows-uninstall.ps1"
```

卸载只处理归属已验证的控制服务、官方 ProxiFyre 安装、程序文件及指向本安装的用户快捷方式/启动项。保留共享 NDIS 驱动、VC 运行库及用户数据。先停止本安装的应用与面板有助于正常关闭；若共享组件要求重启，会返回 `3010`。不要直接删除 Program Files 目录来代替卸载。

## 构建与验证状态

开发分支的来源、合并范围和提交历史见[主线收拢记录](verification/windows-2026-10-19/main-consolidation.json)。实验报告统一保存在 [verification](verification/)；原独立 results 分支的六轮原始报告见[实验档案及逐文件校验清单](verification/windows-2026-10-19/compartment/lab-history/source-manifest.json)。失败与未完成实验保留原状态，旧实现仍可从记录中的历史提交追溯。2026-10-20 的诊断实验分支同样已并入主线，分支祖先与原始报告的逐文件校验清单见[收拢记录](verification/windows-2026-10-20/main-consolidation.json)和[校验清单](verification/windows-2026-10-20/diagnostics/source-manifest.json)。

```sh
python3 -B -m unittest discover -s tests -v
python3 -B .github/build_windows_package.py /tmp/ruleproxy-personal-package --asset-cache /tmp/ruleproxy-pinned-assets
```

构建器只收集程序文件，拒绝在非空暂存目录中混入旧文件；固定资产下载后校验 SHA-256，生成含逐文件摘要的 `package-manifest.json`。包中包含 ProxiFyre AGPL 许可及依赖说明。完整依赖与来源见 [THIRD-PARTY.md](THIRD-PARTY.md)，资产固定在 [windows_proxy_pins.py](ruleproxy/windows_proxy_pins.py)。Linux 保留自己的安装和测试流程。

当前更新流程先在本地或开发机执行单元测试、构建与设备验收，通过后直接推送；本轮不触发 GitHub CI。历史检查脚本保留供复现。产品验收入口 `.github/windows_proxifyre_product_acceptance.py` 针对实际 ZIP 检查安装、重复安装、卸载后重装、普通用户权限、服务身份、Web 导入、相关程序路径、节点切换、生产启动入口和异常清理。Windows Server 对照与 Windows 11 原生验收分别记录；可见窗口、真实互联网出口、浏览器登录和下载也分别标识。请以[当前验收状态](https://github.com/Shermanxwz/Rule-proxy-Web/blob/main/verification/windows-2026-10-16/proxifyre-product/current-status.json)中与 ZIP SHA-256 相同的证据为准，脚本存在不代表相应项目已经通过。

之前的 Windows Server 候选比较（包括运行 `38770720406`）仅证明其报告实际完成的候选路径，不代表这个最终产品包已通过。旧 MXC/PSEC 脚本与报告保留供历史复现，不是当前 Windows 默认入口；旧产品说明见 [0.2.2 历史文档](https://github.com/Shermanxwz/Rule-proxy-Web/blob/main/verification/windows-2026-10-15/mxc-0.2.2-readme.md)。

本次离线包用于个人自用。Windows Packet Filter 官方为个人/学术非商业使用提供永久免费许可，但这不等于获得商业分发权；无需为本次个人安装新增付费或许可确认步骤。[官方许可](https://www.ntkernel.com/windows-packet-filter/licensing/)

公开源码与个人离线载荷分别管理。当前不会自动把捆绑 NDIS/VC 的个人二进制包发布到公共 Release；公开分发需要另行满足各组件的许可和源码提供条件。
