# 更新记录

## 0.5.13

- Windows 与 Linux 面板在「后台与系统」中将开机自启拆分为双开关：保留「登录后在后台运行」，下方新增「同时自动启动核心」子开关（仅主开关开启时可用），双端注册表与 XDG `.desktop` 参数与文案保持一致，且仅留在本机不进入 WebDAV 同步。
- 新增安全后台拉起模式 `--auto-start-core`（保留原有 `--start-core` 严格语义）：登录启面板后仅在已导入配置时于后台退避重试拉起核心，遇到冷开机服务尚未就绪时温和重试，用户手动启/停/退出面板立即取消，失败绝不退出面板。
- Android 功能与 `0.5.12` 保持一致。
- Split Windows and Linux login autostart into dual switches ("Run in background at login" + "Also auto-start core") backed by a gentle `--auto-start-core` background worker with bounded cold-boot backoff retries, immediate cancellation on manual start/stop/quit, and non-fatal failure handling; Android behavior is unchanged.

## 0.5.12

- Windows、Linux 与 Android 修复高延迟、抖动或出口受限节点测速时下载/上传峰值偶发缺失或显示失败的问题：下载侧结算已确认的有效 HTTP 2xx 流量（≥ 64 KiB 或正常 EOF）并防范提前截断误判，新增自动切换独立 HTTPS 下载备用源并在 `403` / `429` 时跳过主源重试。
- 双端上传改为自适应定长 `Content-Length` 分块（`128 KiB → 2 MiB`）与服务器 HTTP 2xx 逐块确认，复用 `keep-alive` 隧道连接（Android 独立连接池用完即释放，桌面端安全排空响应体）并将首次冷 TCP+TLS 握手耗时排除在上传测速基准之外。
- 并发流改用受总时长上限约束的公平采样窗口；测速前延迟探测失败自动重试 1 次，桌面端与 Android 统一区分「不可达 / 节点不可达」与「峰值测速失败」，桌面端补充异常悬浮提示并补全跨端离线回归单测。
- Improved peak download/upload speedtest reliability across Windows, Linux, and Android: settles valid partial HTTP 2xx downloads with truncated-EOF guard and HTTPS fallback mirrors (skipping primary retries on 403/429), replaces indefinite chunked uploads with adaptive fixed-length server-acknowledged chunks over reused keep-alive tunnels excluding cold handshake latency, adds pre-flight delay retry, and distinguishes unreachable nodes from speedtest endpoint failures.

## 0.5.11

- Windows、Linux 与 Android 在节点测速中新增免 Root 丢包率（%）与抖动（ms）检测，原有「测试全部延迟」保持轻量不变。TCP 入口节点直接探测入口握手（含 SYN 首次重传尖峰识别、双栈地址回退与 `ip-version` 遵循）；纯 UDP 节点（Hysteria2 / TUIC / WireGuard 等）经独立测速隧道探测并标注「隧道」口径。
- Android VPN Service 模式通过同 UID 私有 Binder 将 TCP 入口探测委派给 `VpnHost` 并调用 `VpnService.protect()` 防止自环，同时同步 `优先 IPv6` 与取消即时响应。
- 桌面端与 Android 统一升级遥测卡片视觉（等宽数字、红黄绿语义色阶、窄屏与深浅色自适应）并新增「丢包 / 稳定性」排序，保留自定义排序与保存顺序。
- Windows 分应用节点本地端口预留改为优先绑定 UDP 端口，避免落入系统保留 UDP 端口段导致分配失败。
- Added rootless packet loss (%) and jitter (ms) telemetry across Windows, Linux and Android speed tests, with `VpnService.protect()` loop-free probing on Android, Loss / Stability sorting, aligned tabular-numeral card UI, and UDP-first local port reservation on Windows.

## 0.5.10

- Android 三种引擎在开机、解锁和安装应用后复核所选应用与系统 UID 的对应关系。无需切换到全局触发重新读取。保留单独指定的节点，身份未变化时避免重启引擎。
- 「检查接管范围」列出待就绪的应用，以及可能代办请求的应用。关联提示仅供检查，不会自动扩大接管范围。
- All three Android engines reconcile selected app identities after boot, unlock and package changes. Existing pins are preserved. The app picker shows pending selections and possible delegates without adding apps automatically.
- Windows and Linux behavior is unchanged.

## 0.5.9

- Android 在「全部应用 · 全局」中增加「应用节点」。TPROXY ROOT、TUN ROOT 和 Android 10 及以上的 VPN Service 均可指定应用节点。全局模式自动识别已指定网页应用的宿主浏览器，切换范围保留原有名单。

- Windows 与 Linux 启动台支持单独为应用和 Web 应用指定代理节点。默认跟随主节点，按应用和全局系统代理两种模式都生效。固定节点的 Chromium 卡片使用独立资料，保留原资料和原有选择。
- Windows 卡片上直接选择智能、仅主程序、安装目录或全部子进程。同一程序共享路径范围，Web 应用可各自选择节点。透明转发在常用 Web 端口尝试恢复请求域名，减轻错误解析导致的连接失败。
- Windows 移除实验性出站守卫及应用版本校验、手动直连排除、全机 DNS 代理和深度采样。保留旧规则清理、Gemini 未完成回执恢复、代理组件防环及三档 IPv6 策略。DNS 直连。Windows 转发停止时应用可能直连。Linux 继续使用隔离网络。
- Windows and Linux cards can follow the main selector or pin a node in either mode. Pinned Chromium cards use separate profiles. Windows adds inline scope controls and hostname recovery for transparent web traffic. The experimental application guard, manual exclusions, machine-wide DNS proxy and deep sampling are retired. Upgrade with Setup-Windows.cmd to update the controller and clean up legacy rules. The WebDAV format is unchanged.
- Android now supports per-app nodes in All apps across TPROXY ROOT, TUN ROOT and VPN Service on Android 10+. All apps detects a pinned WebAPK’s browser automatically and preserves the selected-app list.

## 0.5.8

- Android 支持为各个选中应用指定代理节点。停止代理，进入「设置 → 接管范围 → 选择应用」，点已选应用旁的「默认」即可指定节点。点「跟随默认」撤销。TPROXY ROOT、TUN ROOT 和 Android 10 及以上的 VPN Service 均支持。
- Root 守护升级到 `asteriskd 2.5.3`，改善 Android 切换网络和重新验证期间的连接。TPROXY 提前处理代理标记。开启 IPv6 时，兼容的纯 IPv4 网络可为接管范围内的 UID 提供临时 IPv6 路由。
- Chromium WebAPK 可关联宿主浏览器并为指定域名和端口选择节点。同一浏览器中访问相同域名和端口的标签页共用该节点。
- TUN ROOT 补充处理内网 DNS 查询，保留普通局域网直连。
- Android 修复了部分应用能连接 IP、却在解析域名时断网的问题。对单独经节点转发的标准 Google 或 Cloudflare DoT，运行时并行尝试同一服务的 DoH。保留原有 DNS 分组、代理路径与同步文件。
- 切换节点或默认网络上的 DNS、地址、网关变化时刷新解析状态。独立守护完成 DNS 初始化后才报告就绪。启动时统一读取所选应用的 UID，保持分应用范围。
- 可覆盖安装。若首页提示独立守护仍在运行旧版，请停止再启动一次。Windows 和 Linux 仅同步版本号与文档。
- Assign nodes per app from the new selector beside each selected application. TPROXY ROOT and TUN ROOT use Android UIDs. VPN Service supports pins on Android 10 and later. The selection is local to the profile and leaves DNS, direct and reject rules intact.
- Updated the Root supervisor to `asteriskd 2.5.3` for network handovers and Android validation. TPROXY handles marked traffic earlier and can provide UID-scoped routes on supported IPv4-only networks when IPv6 is enabled.
- Chromium WebAPKs can use a chosen node for the site's hostname and port in their selected browser, including ordinary tabs for the same destination.
- TUN ROOT now handles DNS on private networks within the app scope and preserves other LAN routes.
- All three Android engines add a same-provider HTTPS path for a single standard proxied Google or Cloudflare DNS-over-TLS resolver. Both encrypted paths use the default node. DNS groups, source profiles and sync files stay intact.
- Refresh resolver state after node or link changes. Report independent Root readiness after DNS setup and use one package-to-UID mapping throughout startup. Install over the previous APK. Stop and start once if the dashboard reports an older independent session. Desktop changes are limited to versioning and documentation.

## 0.5.7

- 按应用模式升级至 ProxiFyre 2.11.0。使用新版 `Setup-Windows.cmd` 原地升级引擎和控制服务。首页保留选中应用与 WinINet 系统代理两种模式。
- 支持单个 EXE、递归安装目录、ETW 子进程继承和直连排除。默认模式按安装位置和启动链识别 Gemini、Antigravity 等程序，继续恢复旧版偏好。高级设置提供默认关闭的全机 DNS 代理、IPv6 自动或手动策略，以及默认关闭的实验性 WFP 守卫。Direct 下 TCP/53 与 UDP/53 均直连。
- 修复仅修改接管范围、排除项、DNS、地址族或日志级别时规则未重载的问题。常规联网诊断无需重启。需确认的深度采样限时运行，结束或取消后恢复 Info 并清理临时文件。
- Windows per-app routing moves to ProxiFyre 2.11.0. Run the new setup to upgrade both services in place. Choose an EXE, installation tree or ETW descendants and add direct exclusions. Smart recommendations follow version changes without a fixed Gemini archive hash or Antigravity helper pair.
- Changes to any compiled policy field now reload the engine. Advanced settings add optional system-wide DNS, IPv6 controls and evidence-based route diagnostics. Direct DNS bypasses the proxy for both TCP and UDP port 53. Deep sampling requires confirmation, restarts ProxiFyre briefly and restores Info automatically. The WFP guard remains experimental and off by default. The WebDAV format is unchanged.
- Android now supports per-app nodes in All apps across TPROXY ROOT, TUN ROOT and VPN Service on Android 10+. All apps detects a pinned WebAPK’s browser automatically and preserves the selected-app list.

## 0.5.6

- 在「代理 → 调整顺序」拖动卡片右侧的手柄，取消或保存。保存后仍使用当前节点，重开应用保留顺序，手动 WebDAV 同步可带到桌面端。未测速时隐藏空白数据。快速滑动遇到中间触控事件丢失时，避免误选起点的节点。可按延迟、下载或上传速度预览排序，点「保存顺序」后才会改写自定义顺序。
- 修复 TUN ROOT 分应用模式可能错误接管相邻 UID 的问题。TPROXY ROOT 按应用范围处理本机 TCP 和 UDP 端口 53 查询，避免未选应用的独立 DNS 请求依赖代理节点。系统解析器和缓存仍可能由多个应用共享。刷新缓存时不再调用可能清除 DNS 服务器配置的旧命令。
- 修复 Android 15 在强行停止应用后重新打开时可能误触发开机自启的问题。手动停止后保持停止，真正重启设备仍按设置自动连接。
- 本地 YAML 导入会等待代理状态确认，避免从系统文件选择器返回时小文件偶发导入失败。停止代理并关闭独立守护后，可移除本机配置，源文件和 WebDAV 不受影响。
- 可覆盖升级。独立 Root 守护会保留当前连接。若首页提示仍在运行旧版，点「停止」再点「启动」应用新规则。桌面端同步版本号和文档。
- In Proxies → Reorder, drag the handles and cancel or save. Saving keeps the active node and survives a restart. Sync manually over WebDAV to share the order with desktop. Unmeasured cards hide empty rates. A swipe missing intermediate touch events no longer selects the card under the initial press. Preview latency, download or upload rankings and use Save order to replace your custom order.
- TUN ROOT now keeps neighboring UIDs out of selected-app routes. TPROXY ROOT applies the app policy to local TCP and UDP port 53 traffic so independent queries from unselected apps can bypass the proxy. Android can still share its system resolver and cache. Cache refresh no longer invokes a legacy command that can remove configured DNS servers.
- On Android 15, reopening a force-stopped app no longer treats a repeated boot broadcast as a device restart. An opted-in connection can still start after a real reboot.
- Small local YAML imports wait for the proxy service to report its state after returning from the document picker. With the proxy stopped and independent mode off, you can remove a local profile while keeping the source file and WebDAV intact.
- Install over the previous release. Independent Root keeps your connection active. If Home reports a previous version still running, tap Stop and then Start to apply the new rules. Desktop changes are limited to documentation and versioning.

## 0.5.5

- 修复 Android 13+ 在 Root 分应用代理模式下偶发无网、切到全局后才恢复的问题：分应用 Root 会话自动使用 `redir-host` 与经代理的加密 DNS，接管系统 DNS 解析 UID（`AID_DNS` / `AID_DNS_TETHER`），会话期间临时关闭自动私人 DNS（保留显式严格模式）并在停止或退出时自动还原并刷新 DNS 缓存。
- 重写源配置 DNS `detour` 至当前节点，补全 `default-nameserver` / `proxy-server-nameserver` 与 `respect-rules`，并在启停与网络切换时清理 Root/VPN 失效连接与解析缓存。
- Fixed intermittent Android 13+ Root per-app proxy outages: per-app Root sessions now use `redir-host` with proxied encrypted DNS, intercept system DNS resolver UIDs (`AID_DNS` / `AID_DNS_TETHER`), temporarily disable opportunistic Private DNS (preserving explicit Strict mode) and restore it on stop/exit while flushing system DNS caches.
- Rewrote DNS `detour` rules to the active node, populated `default-nameserver`, `proxy-server-nameserver`, and `respect-rules`, and flushed stale connections and DNS caches on Root/VPN uplink handover.
- 桌面端仅同步版本号和文档。Desktop changes are limited to versioning and documentation.

## 0.5.4

- Android 设置页精简「界面与体验」分组，保留通知栏统计、外观和语言。WebDAV 从「配置」页进入，RuleProxy 磁贴可在系统控制中心编辑添加。原有同步设置、代理和后台运行逻辑保持不变。
- On Android, Display and language contains notification statistics, appearance and language. Open WebDAV from Profiles and add RuleProxy in the system Quick Settings editor. Saved sync preferences, proxy routing and background operation are unchanged.
- 桌面端仅同步版本号和文档。Desktop changes are limited to versioning and documentation.

## 0.5.3

- Android 的 VPN Service、TPROXY 和 TUN 改用独立于界面的前台服务进程。划掉最近任务不停止代理。系统回收服务后可按已授权的会话重建连接。
- 核心中断时，VPN 保留接口并退避重试。Root 在旧会话清理确认后尝试恢复。设置增加后台运行说明、始终开启 VPN 与应用信息入口。
- VPN 冷启动等待网络可用，切网后更新底层网络并清理失效连接与 DNS 缓存。锁屏启动只记录待解锁状态。恢复系统快捷磁贴，增加忽略电池优化申请入口。无界面且无实时通知时降低采样频率。
- 可选择独立 Root 守护并启用 service.d 自启。配置按版本原子发布，启动前校验应用与 UID。手动停止会暂停后续自动启动。
- The VPN waits for connectivity and refreshes its underlying network, connections and DNS cache on change. Device-protected startup flags defer profile access until unlock. Quick Settings, a battery exemption request and demand-based monitoring are included.
- Optional independent Root supervision includes service.d startup, atomic generations and UID verification. Stop also disarms subsequent automatic starts.
- Android runs VPN and root engines outside the dashboard process. Swiping away the task keeps an active service. Android may restore a reclaimed service. A failed VPN core can reconnect on the same interface. Root retries require a confirmed cleanup. Background settings link to Android's always-on VPN and app controls.
- 本次桌面端只同步版本号和文档。Desktop changes are limited to versioning and documentation.

## 0.5.2

- Android 的 VPN Service 支持无 Root 开机自动连接。首次授权后，重启解锁可在后台连接。覆盖更新仅恢复中断的 VPN，授权失效时给出提示。
- 设置首页直接切换应用接管范围，首页显示当前范围。修复 Root 启停与退出确认、TUN 路由回收及 fake-IP 网段兼容问题。减少通知刷新和空闲写入。
- Windows 和 Linux 面板按状态显示启停操作，区分应用路径与系统代理的作用范围，优化紧凑布局和主题。
- 双端 WebDAV 新增只读连接测试、具体失败原因与独立的同步范围设置。新配置默认同步当前节点和源 DNS，升级保留已有选择。
- Android VPN Service supports opt-in background connection after boot and unlock without root. Updates resume interrupted VPN sessions. Expired consent prompts the user to renew it.
- Move app scope into Settings and show it on Home. Improve root session diagnostics, TUN cleanup and fake-IP CIDR handling. Avoid redundant notifications and idle writes.
- Desktop controls follow the current state, clarify app and system proxy coverage and adapt to compact layouts and themes.
- WebDAV adds read-only connection checks, specific errors and locally saved scope switches. New setups include node selection and profile DNS by default. Existing preferences are preserved.

## 0.5.1

- Android: Allow empty `proxy-providers` / `rule-providers`, null YAML fields, and string ports during import; surface specific import/network error messages instead of a generic banner and clear stale banners on tab switch.
- Android: Speed up per-app proxy list with lazy icon decoding, add `<queries>` launcher fallback, and provide a system permission shortcut when the OS restricts installed-app visibility.
- Android: Remove duplicate "Add a profile" CTA on the Home hero card and align the adaptive/legacy app icons with Web `web/favicon.svg`.

## 0.5.0

- 桌面和 Android 统一使用 Mihomo 1.19.35，默认启用 unified-delay，延迟测试最多 8 路并发，单次 5 秒。测速走独立认证通道，可按延迟或双向速率排序。
- 新增私有 HTTPS WebDAV 上传、拉取与三方合并。按旧字节数补空格，重新下载校验后才更新合并基线。
- Android 首版支持 TPROXY ROOT、TUN ROOT 和 VPN Service。分应用白名单单独备份。桌面端继续采用 MIT，Android 基于 AsteriskMETA 1.3.5，采用 GPL-3.0。
- Both clients use Mihomo 1.19.35, unified delay, eight concurrent five-second probes, isolated throughput tests and saved node ordering.
- Private HTTPS WebDAV supports pull, push and conflict-aware three-way merge with byte-for-byte verification and safe short writes.
- The first Android release includes two root modes, per-app VPN and separate app-list backup. Desktop code remains MIT. Android derives from AsteriskMETA 1.3.5 under GPL-3.0.

## 0.4.11

- 精简面板节点栏：移除节点排序切换控件，保持三列平铺节点的极简直观视图。
- 完整对齐 Linux 端 Web 应用多开与运行中再次唤起能力：Linux 按应用隔离模式（bubblewrap 独立网络/PID 命名空间）新增宿主到沙箱的受限控制通道（`namespace_helper.py` 仅允许同沙箱已核验的同一浏览器二进制派生新窗口，不破坏网络隔离与 Profile 锁），Linux 按应用与全局模式均与 Windows 一致支持面板「新开窗口 ↗」及桌面快捷方式再次点击新开窗口。
- 增强跨平台冒烟验收（`.github/smoke_panel.py`）：在真实 Ubuntu 与 Windows CI 环境中额外校验精简单页 UI 与隔离测速接口 `/api/node-speedtest`。

## 0.4.10

- 全面重构面板为精简单页桌面控制台布局：顶部统一为状态与启停控制舱（含当前节点胶囊、本机代理地址一键复制、接管范围切换与可折叠后端能力详情），首屏全宽聚焦「代理节点与测速」和紧凑双列「应用启动台」。
- 节点区新增按「默认 / 延迟 / 下载 / 上传」即时排序、延迟红黄绿分级色标、测速均值悬停提示及批量测速实时进度条；低频的 YAML 配置导入（支持拖拽文件）与已安装应用扫描在已有配置/应用后自动折叠收纳。
- 新增浅色 / 深色 / 跟随系统三态外观切换（纯本机 CSS 变量与 `localStorage`，零外部资源依赖），并将全站字体比例升级至 12–14px 舒适桌面阅读体验；完整保留既有 DOM 契约与严格本机 CSP。

## 0.4.9

- 新增节点下载峰值与上传峰值本机测速（`POST /api/node-speedtest`）及面板「一键测速」：启动核心时自动在 `127.0.0.1` 分配带单次随机认证口令的独立测速监听器与隐藏测速选择器（`RuleProxySpeedtest`），全程直连目标节点测速，不切换也不中断当前正在使用的主节点（`RuleProxySelected`）。
- 测速引擎（`ruleproxy/speedtest.py`）纯 Python 标准库实现，零外部依赖；通过本机独立代理隧道对接公开测速端点，双流并发并以 0.5 秒滑动窗口计算下载/上传峰值（Mbps），上传剔除初始本地缓冲填充并校验服务端 200 响应确认，避免虚高。
- 面板节点栏与「测试全部延迟」并排新增「一键测速」（逐节点串行测速避免带宽争抢，测速中可一键停止），单节点卡片同时提供「延迟」与「测速」按钮并展示延迟及下载/上传峰值。

## 0.4.8

- 修复 Windows 休眠/唤醒与瞬时管道抖动触发的误熔断断网：`PipeAPI.operation`、`ServiceControl.set_running` 和管道连接等待改用防睡眠跳变的有界活跃计时；命名管道 ACK 超时放宽至 5 秒，只读状态查询（`status` / `global_status`）在瞬时超时或管道断连时有限退避重试（变更请求不重放）；面板监控在检测到睡眠时间跳变后给予短暂唤醒宽限，并要求连续 3 次状态超时才执行故障停机，真实后端停止或非超时错误仍立即按故障保留出站守卫。
- 显著降低 `RuleProxyControl` 后台轮询开销：服务看门狗保持 0.5 秒进程存活检测，将自动本机通信 WFP/TCP 刷新节流至 2 秒；只读 `status` 请求复用 2 秒内刷新结果，面板监控周期调整至 2 秒，减少约 80% 的 WFP 引擎与 TCP 全表扫描占用。
- 修复开机自启与桌面快捷方式争抢 8879 端口的竞态：新增 `POST /api/promote`，常驻面板启动发现已有快捷方式临时托管的面板时自动升级接管为常驻模式（若托管面板恰好在退出则无缝接管绑定端口）；延长未接管托管面板的空闲宽限至 30 秒，无故障正常空闲退出时一并正常撤销出站守卫，发生故障或异常信号退出仍保留出站守卫。
- 修复 Windows Web 应用在同浏览器进程存活时“按不出来”的问题并支持同应用多开窗口：对运行中的 Web 应用再次触发启动或点击面板“新开窗口 ↗”按钮时，以 `--new-window --app=<start_url>` 在同一 Profile 或独立资料下再开独立应用窗口，并纳入副进程跟踪与实例关闭范围；无控制台 Windows 快捷方式启动失败时，在交互式桌面下通过原生 `MessageBoxTimeoutW` 弹出有界错误提示（无外部子进程，非交互环境静默记录 `panel.log`）。

## 0.4.7

- Linux 已添加的 Chromium 系 Web 应用增加“使用原应用数据”开关，默认独立资料及已有选择保持不变。原资料模式精确核验原安装渠道、资料根和所选 Profile，优先按原应用 ID 启动，URL-only 入口使用核验过的网址；不复制登录数据库或猜测其他 Profile。
- Linux 开启或启动原资料模式前需退出占用原资料根的浏览器；资料或锁检查失败时保留选项和错误，不移除锁或强制关闭外部进程。按应用模式继续使用 namespace、受限原资料根绑定与密钥服务通道；全局模式仍使用系统代理、不附带命名空间隔离。
- Linux 界面资料说明、标识、保存和快捷方式选择与实际模式一致；运行、准备和清理门禁、错误回读及焦点保持不变。模式切换后即使应用记录相同也刷新说明，补充现有 Node DOM 行为回归。
- Windows 0.4.6 的原资料启动、共享实例关闭及外部浏览器接力行为保持不变；普通浏览器、应用身份比较和快捷方式参数保持原样。

## 0.4.6

- Windows 已添加的 Web 应用增加“使用原应用数据”开关：默认仍用独立资料，已有选择不批量改变；显式开启后使用已核验的原所属 Profile，优先按原应用 ID 启动，URL-only 入口使用已核验的网址。
- 原资料模式直接共享该 Profile 的登录资料和浏览器配置，修改互通，不复制 Cookie、密码或历史数据库；关闭本工具新建的共享实例会一并关闭其中其他窗口，外部原有浏览器接力进程仍不纳入关闭范围。同 exe 的 Windows 路径代理范围保持不变。
- 界面资料说明与标识随保存的选项同步，失败时恢复实际状态和焦点；运行、清理或检查资料期间继续禁用切换，并提示先关闭本工具实例。选项下次启动生效，已创建快捷方式跟随保存设置。
- Linux Web 应用继续使用独立资料、不显示原资料开关；普通浏览器功能与 Web 应用身份比较保持原样。补充实际 JavaScript DOM/请求行为回归，同步联网安装包说明。

## 0.4.5

- Linux 已安装应用清单增加 Chromium 系浏览器 Web 应用识别：严格解析桌面入口，核对实际 ELF 浏览器及当前用户所需的安装元数据；有歧义或缺少启动网址时保留说明，不执行入口脚本或猜测网址。
- Linux Web 应用以独立资料和已核验的 HTTP(S) 网址启动。按应用模式继续使用既有网络/进程命名空间；不复制原 Cookie、密码或历史，不改变宿主 loopback、浏览器代理规则和全局模式行为。
- 同浏览器的多个 Web 应用及资料目录分别识别，快捷方式按保存的应用 ID 区分。界面路径和资料身份比较在 Linux 保持大小写及反斜杠语义，Windows 原有比较规则保持不变。
- Windows Web 应用快捷方式优先使用该 PWA 已安装的原始图标：只读取匹配浏览器、资料与应用 ID 的图标，校验后缓存到 RuleProxy 独立目录。原图标缺失、损坏或有歧义时回退浏览器图标；普通应用图标与快捷方式启动参数保持原样。
- 保留 0.4.4 的绿色图标、简化设置和 Windows 自动本机通信；本轮不更改 Windows 后端、Linux 隔离运行时或既有出站守卫偏好。上传/下载峰值测速继续暂缓。

## 0.4.4

- Web 面板复用原绿色三竖线品牌图形，补齐 SVG、ICO 和触屏书签图标。
- 移除重复的“系统代理兼容”开关与 HTTP 设置接口；系统代理统一通过“全局（系统代理）”选择。旧配置中的兼容开关不再生效，也不会自动把按应用模式变成全局模式；已有恢复凭据继续处理，首次保存保留设置备份。
- 本机通信改为随应用自动核验，不再显示 Antigravity 专用勾选项。启用现有出站守卫时，对同应用路径组、同用户、经验证的 IPv4 loopback TCP 监听端口创建动态例外；支持同 exe、多辅助程序，不跨无关应用组放行。已运行的旧进程提示重新启动；明确停止且完成撤销后清除故障。
- 出站守卫移入默认折叠的高级网络设置，不改变既有开关；主界面保留真实守卫与本机通信状态摘要。Antigravity 自有 Job 的启动恢复仍限于 Antigravity。
- Windows 已安装应用识别浏览器 Web 应用（PWA），按浏览器、原资料目录与应用身份区分，转换为独立资料的应用窗口启动。首次需重新登录；多个 PWA 与普通浏览器可共存，但 Windows 路径代理仍影响共用 exe 的其他实例。启动网址未可靠解析时显示原因，不猜测网址或执行快捷方式参数。
- 节点按钮明确标注延迟测试；下载/上传峰值测速本轮不实现，避免复用当前节点选择器扰动正在使用的代理。

## 0.4.3

- 从已安装应用清单排除卸载、安装、更新和维护辅助程序，减少无效入口。

## 0.4.2

- 修复 Windows 8.3 短路径与规范长路径混用造成的 Antigravity 安装位置误判，以及安装部署摘要中的相对路径截取错误；保留目录归属和重解析点检查。
- 修正 Gemini 路径测试的规范化预期，补充长短路径兼容回归；采用兼容 Python 3.10 的流式 SHA-256，保留修改原资料前的程序摘要核验。
- 更新系统代理恢复监控测试夹具，保留生产环境的存活检查与故障阻断；隔离测试的进程清理，避免模拟 PID 被用于真实进程组停止。
- 保留 0.4.1 的 Gemini/Antigravity 原资料兼容与按应用代理行为；不改变现有应用选择、用户设置或系统代理默认选项。
- 发布仍为 Windows x64 联网安装源码包及 SHA256SUMS，首次安装需要下载固定摘要依赖。完整 CI 运行证据见对应版本的 Release。

## 0.4.1

- 补齐 Gemini 原资料代理兼容、偏好备份与恢复，保留原登录资料。
- 修复 Antigravity 正常关闭后重开的 IPC 生命周期；区分正常监听退出与归属错误，先撤销旧许可再重建，避免同一请求重复授权。
- 保留按应用代理及持久出站守卫，改进重启、故障与恢复过程；不依赖开启系统代理或全局 TUN。
- 原生 Windows 兼容回归运行 547 项：535 通过，12 项 Linux 专用测试跳过。Antigravity 原窗口两次不同问答及三轮正常关窗重开通过；Gemini 由用户实测验收。
- 本次验证针对上述兼容链路，不代表所有平台、所有应用、卸载重装和全部故障场景已完成资格认证。历史 IPC 权限错误的最初触发点仍未最终定位。
- 发布 Windows x64 联网安装源码包及 SHA256SUMS；首次安装仍需下载固定摘要的依赖，不是离线完整运行时包。

## 0.4.0

- 移除 Windows “独立网络（实验）”。它和兼容模式存在同样的系统 DNS 与系统服务代办绕过，却只能转发 TCP、不支持商店应用和共用原应用资料，已绑定的隔间无法删除，也未通过产品验收。面板不再显示该选项，SYSTEM 控制服务去掉隔间接口，安装清单不再包含 `windows_compartment.py`。
- 从 0.3.x 升级：原先选择独立网络的应用自动转为兼容模式（ProxiFyre 按路径代理），应用记录和资料保留；安装程序清除 `ProgramData\RuleProxy-Web\compartments` 下的旧隔间日志，已创建的隔间在重启 Windows 后消失。
- 产品验收脚本去掉隔间 CLI 检查；未发布的隔间同次启动重装修复随功能一并移除。隔间相关实验 workflow 已停用，实验记录保留在 verification/ 与归档标签中。
- 出站守卫经实测与 ProxiFyre 透明转发互斥：开启后不读代理设置的所选应用 TCP 被拒（WinError 10013）、UDP 超时。默认保持关闭，README 说明仅适用于自身使用本机代理的应用。

## 0.3.0

- Windows 按应用兼容模式新增“出站守卫（实验）”：开启后，SYSTEM 控制服务为当前路径清单中的程序写入自有 WFP 持久规则，仅放行其到本机代理端口的回环连接，直连、局域网、其他本机端口、直连 DNS、UDP 与 IPv6 出站一律阻断；面板或服务异常退出时保留规则，显式停止、模式切换或卸载才撤销。系统服务代办的 DNS 解析仍可能外发；尚未通过 Windows 原生不泄漏验收，不提供 Linux 等效隔离。
- 新增双击入口 `Recover-Windows-Network.cmd` 和单文件离线恢复脚本；默认检查，`-Apply` 预检、记录后恢复旧 TUN 遗留的自有服务、自启、WFP、NRPT、虚拟网卡路由和用户代理。WFP 使用官方枚举接口、产品 UUID 及事务内身份复核，不依赖 XML 布局；失败不冒称无修改或已恢复联网。保留第三方网络配置，未知死回环代理仅在明确选择时重置；增加 Windows 原生残留与外来对象保留测试、独立恢复包 CI。

- rc.16：通过正式 WinINet 接口保存、设置及恢复自动检测/PAC 连接标志；不再用缺失的注册表值推定自动检测已关闭。恢复遇到未知冲突保留记录；跨管理员账户不会误改对方设置。修正 Windows 枚举 AppContainer 名称大小写导致的误拒绝，仍严格校验实际所有者和完整 SID。
- rc.16：系统代理改为有界事务恢复，部分写入失败、跨模式重开、应用关闭失败均保留恢复入口；恢复失败不删除备份。独立同用户监控绑定真实进程身份与会话，面板或核心退出后尝试还原，不回滚其他新会话。Linux 全局核心随面板退出回收。
- rc.16：卸载先恢复实际安装账户的系统代理，再清理本安装遗留的 DNS、WFP 和 AppContainer 门禁；保留外来策略。强隔离撤销失败可重试，服务重启及面板退出会回收自有规则。新增普通用户 Web 面板至 SYSTEM 服务的 CLI 验收，实际通过范围以发布记录为准。
- rc.16：补齐 Edge、Chrome、Firefox 的有界对照，三者均未通过当前 AppContainer 启动兼容验证；浏览器不获得强隔离兼容资格。专用账户网络过滤仅作为独立的一次性实验，不启用为产品后端。
- rc.15：全局模式改为系统代理，Windows 与 Linux 均移除 TUN 全局。全局只把当前用户的系统代理（Windows WinINet、Linux GNOME 兼容桌面 gsettings）指向本机核心，不再安装故障阻断层、NRPT/DNS 策略或路由；增加停止、核心退出或下次打开面板时恢复原系统代理的流程。系统代理恢复失败或面板崩溃仍可能影响遵循系统代理的应用联网。特权服务与 Linux helper 不再接受 TUN 启动，只保留旧状态清理。
- rc.15：Windows 按应用模式新增“强隔离（实验）”：应用在零能力 AppContainer 中启动，由 SYSTEM 服务写入按包 SID 匹配的持久 WFP 规则，只放行本机代理端口；Windows Server 2025 实机验证直连外网、局域网、其他本机端口、DNS 与子进程均阻断，关闭防火墙仍成立。Edge/Chromium 暂不支持。
- rc.14：Windows 面板开放普通全局。启动时同样安装独立故障阻断层与 NRPT DNS 保护并回读确认，状态卡标注“普通全局可用（未认证）”；完整原生资格（认证）不再是启动前提，取得后状态显示为全局接管组件可用。普通全局尚未完成全部原生故障场景认证，极端故障下不保证零泄漏。
- rc.14：修复核心控制接口先于 TUN 网卡就绪时全局启动被误判失败：TUN 就绪前只要求持久前置守卫，就绪后再确认完整接管。停止时撤销 NRPT DNS 规则遇到系统组件首次加载慢或策略生效延迟，进行最多 3 次有界重试，仍未撤销则保留原错误。
- rc.12：增加按应用与全局接管范围选择，只有全局允许 TUN。Linux 全局使用固定权限 helper、独立故障守卫与精确恢复；真实内核与固定核心的受控双栈 TCP/UDP、DNS 拦截、故障保持阻断和停止恢复验收通过。交互式 polkit 与用户实机仍待验证。Windows 严格全局资格尚未完成，面板显示启动受阻并禁用启动，保留恢复入口。
- rc.12：Windows 商店应用保存注册身份，在本机重新定位版本目录，并验证、接管当前软件包内的辅助 exe；不绑定开发设备路径。注册或完整扫描失败时不启动应用。
- rc.12：Windows 按应用启动设置本机 HTTP 代理环境供兼容 CLI 与子进程继承；Chromium 同时使用显式代理、关闭 QUIC 与限制非代理 WebRTC UDP。按 PE 子系统识别命令行 helper，避免误加浏览器启动参数。此改动不消除 ProxiFyre 的全部 DNS、IPv6 与故障边界，也未证明特定账号登录一定成功。

- rc.11：应用清单新增“显示更多”和“显示全部”，默认展示之外的应用可直接浏览；搜索仍匹配完整清单，轮询刷新保留展开状态，Windows 与 Linux 均可使用。
- rc.10：Windows 应用清单新增当前账户已注册商店桌面应用识别，从 Appx/MSIX 清单解析包内真实 exe；展示商店标识和完整路径提示，继续使用现有应用校验、Job 与 ProxiFyre 路径规则。商店版本路径失效时提示停用旧条目、重新扫描并添加当前版本。
- rc.9（替代未公开的 rc.8 候选）：使用与创建快捷方式一致的 Unicode 接口读取已有快捷方式，修复中文桌面路径下目标读空、已有自有快捷方式无法更新的问题；继续核对目标归属并保留外来快捷方式。
- rc.8（替代未公开的 rc.7 候选）：规范原生 Windows 安装测试的临时短路径，并补齐快捷方式归属比较诊断；旧文件桥接对 Windows C 运行库返回的临时访问冲突也进行既有的有界重试，持续拒绝访问仍保留原始错误。
- rc.7（替代未公开的 rc.6 候选）：保留管理员环境启动与安装完成修复，完善原生 Windows 安装快捷方式测试夹具及真实 Edge 冷启动诊断；不调整系统 UAC、IPv6 或防火墙设置。
- rc.6：修复 Windows 管理员权限及 UAC 关闭环境下，面板、核心与应用被错误拒绝启动的问题；沿用当前账户权限，并对高权限面板增加同 Windows 账户的真实连接身份校验。管理员方式安装也会创建桌面快捷方式并静默启动后台；安装保留阶段、退出码及受保护日志，并检查面板实际响应。完整且固定版本一致的旧部署通过全部校验后复用依赖，跳过官方组件与网络驱动修复。
- rc.5（替代未公开的 rc.4 候选）：Windows 和 Linux 的浏览器应用行新增“使用原应用数据”，与创建快捷方式并列，按应用保存；开启后直接共用原资料并同步修改，默认仍使用独立配置。Linux 保留隔离与原目录占用检查，为既有登录资料提供受限密钥服务连接；Firefox 使用隔离内临时代理策略，避免改写原代理偏好。修正新增测试样例在 Windows 缺少 exe 后缀的问题。
- rc.3：修正桌面快捷方式点击后没有可见反馈的问题。手动双击快捷方式会打开 Web 面板并复用已运行后台；安装后的后台启动、登录自启及 Mihomo 仍不弹命令行窗口或自动打开浏览器。
- rc.2：修复联网安装在下载许可证原文时因 GitHub 连接重置而中断。固定许可证随包附带并继续校验摘要；依赖下载增加临时网络故障的有界重试、具体资产提示和失败后复用缓存的说明。
- rc.2：Windows 安装后、日常启动和登录自启动默认静默运行，浏览器由用户手动打开。新增直接指向 `pythonw` 的后台启动快捷方式，Mihomo 校验和运行不创建控制台；后台错误记录日志。
- Windows 默认改用 ProxiFyre 2.6.4 与 Mihomo 1.19.32，不再使用 MXC 运行载荷，不启用 TUN；Linux 原有隔离与准备流程保持不变。
- 保留 Web 自定义 YAML、节点切换和应用开关；核心运行时同步所有启用主 exe 与相关程序路径。每应用可填 16 个相关路径，启用路径合计最多 128 个。Windows 应用由普通用户在 Job 中启动，不注入代理参数或环境变量，浏览器保留独立配置。
- 新增个人自用的完整离线 x64 包及一次 UAC 安装：固定 Python/PyYAML/Mihomo、官方 VC/NDIS/ProxiFyre 安装器和文件摘要。服务和代码位于受保护 Program Files，用户配置留在 AppData；未预装任何用户 YAML 或节点凭证。
- 新增限于固定协议的控制服务、归属记录、重复安装和重启续装，以及保留共享 NDIS/VC 和用户数据的卸载入口。程序替换回滚不等于未来驱动或引擎版本降级保证。
- 修复升级时旧目录移走、新目录替换失败的即时恢复；回滚前核对本次目录归属与摘要，保留原始错误、用户状态和无法安全处理的目录。
- 明确 Windows 边界：完整路径仍按包含匹配，同路径或相似路径实例可能命中；异名子进程需手动登记，UDP 53 和系统 DNS 不保证代理，IPv6 尚待实证且分片可直通，后端故障可能恢复直连。监视器和 Job 不构成持久断网隔离。
- 新服务、最终安装包及 Windows 11 原生产品验收逐项记录于 `verification/windows-2026-10-16/proxifyre-product`，以对应 ZIP SHA-256 的实测报告判定通过范围。候选比较与旧 MXC/PSEC 证据保留为历史记录。

## 0.2.2

- 在原有 MXC / BaseContainer 体系中，仅允许固定内部 TCP 代理端口。历史 ARM 辅助诊断通过了父子 HTTP / SOCKS 与宿主同端口接管检查；该结果不代表当前 G 构建或原生 x64 产品验收。目标系统的 GUI、代理、DNS / UDP、清理及宿主状态完整验证仍待完成。
- 补齐应用私有配置目录中的标准 `AppData/Local` 和 `AppData/Roaming`，修复独立 Windows 对照已复现的 Known Folder 路径不存在问题；保留已有配置与缓存。
- 启动前实际观察固定宿主 UDP 端点，并核验只读配置与宿主批准记录；公网 UDP 和系统 DNS 保留独立原始诊断，不再把发送返回值当作数据包到达或阻断证据。宿主与容器同一固定 IPv6 公网目标均无路由时，保留不可用状态，不伪造拒绝结果。
- 停止时绑定本次可信工作负载的内核句柄与创建时间，容纳实际的系统控制台助手，并在 MXC 正常销毁后核验所有持有进程均退出。保留普通复制粘贴和中文输入，继续隔离其它窗口句柄与系统设置操作。
- 文件通道的轮询与文件锁等待使用独立期限，避免繁忙磁盘或调度下正常锁竞争触发提前断流；共享映射按本地一致性读取，不再逐帧同步写回整张映射。
- 修复 Windows 正常的 `ProgramFiles(x86)`、ARM 目录环境变量导致应用启动被拒绝；按 Win32 名称规则处理，继续拒绝环境条目边界注入与无效 Unicode。
- Windows 启动自检拒绝后，守卫未及时退出时仍由面板持有，可以继续安全清理；文件中继提前退出时不再启动应用。补齐中继连接、文件映射和进程句柄的异常清理，显式禁止 DACL 降级。
- “退出面板”先关闭受保护实例和核心；清理失败时保留面板供重试，退出期间拒绝新的启动请求。
- 损坏、过大或包含无效记录的设置不会阻止打开面板；有效应用和登录配置保留，首次保存前备份原设置。暂时找不到程序的应用保留在列表中，启动时再检查。最多保存 128 个应用。
- 运行组件先在临时目录下载并校验，替换失败恢复旧安装；完整性检查包括 DLL 和文件摘要。运行包归档不再受文件时间和主机权限影响。
- Windows 启动脚本处理中文、空格、感叹号、百分号及 UNC 路径；CI 对特殊路径下的源码启动、重复启动和运行包进行真实检查。
- 按项目固定的 MXC 1.0.0 官方文档修正系统要求。新增 Windows 真实能力及网络、父子进程、核心故障清理验收脚本；脚本可用不代表已通过目标系统验收。
- CI 增加真实 Windows 11 ARM 通道与 Edge 检查，以及经官方镜像校验的 KVM 原生 x64 普通用户验收；本地测试数据报告与完整真实节点验收分别标识。宿主网络快照选择系统原生 PowerShell，为首次 CIM 加载提供有界等待并保留失败诊断。
- 真实 Windows 11 ARM 26200 与原生 x64 26300 均拒绝严格 Model 3 下的隔离子进程内部代理连接（WinError 10013）；能力检查通过不能视为通道可用。Windows 发布仍由实际验收阻止，尚未完成封存。
- 增加使用真实 Manager/Mihomo 的固定本机数据验收，检查正常停止与核心故障后的父子进程和资源清理；不改变生产节点导入规则。
- 启动前检查固定内部代理通道、无关内部端口及父子两代直连/宿主回环限制；逐项保留有界错误码和实际观察，证据不足就拒绝启动。真实 CI 的独立检查继续记录其它结果，尚未完成 Windows 发布验收。

## 0.2.1

- 修复：运行包放在顶层文件夹名以中文开头的位置（例如 `C:\应用\…`）时，隔离能力检查失败，显示 MXC “panicked … is not a char boundary”。这是 MXC 1.0.0 自身的问题：它在检查 `plm.exe` 时按字节截断路径。`plm.exe` 只用于本工具用不到的诊断功能，运行包不再附带；在 0.2.0 上覆盖升级时，面板会删掉旧包留下的这个文件。
- 隔离不可用时说明得更清楚：系统缺少 BaseContainer 接口时，直接写出需要的 Windows 版本；不再列出只在可用时才成立的说明。

## 0.2.0

- 修复：中文 Windows 上面板一直显示“无法连接本机服务”。隔离能力检查按系统代码页（GBK）读取 MXC 的 UTF-8 输出，读取出错后状态请求随之失败。现在按 UTF-8 读取；检查本身再出错，也只显示为“不支持”并给出原因，不影响面板。
- 新增：登录后在后台自动启动（面板底部的开关）。只写当前用户的启动项，不需要管理员权限。
- 新增：“退出面板”按钮。Windows 上 `Start-Windows.cmd` 改为无窗口启动；面板输出写入数据目录的 `panel.log`，启动失败会弹窗说明原因。
- Linux 上应用输出按 UTF-8 读取，出现无效字节也不会让输出记录停下。

## 0.1.0

- 第一个发布版本：Windows 运行包（自带 Python、PyYAML、Mihomo 和 MXC）和 Linux 一步安装。
