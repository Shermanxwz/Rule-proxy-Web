**简体中文** | [English](README.en.md)

# RuleProxy Web

在 Windows 或 Linux 桌面上，用本地网页管理 Mihomo。导入自己的 YAML 配置后，可以只让选中的应用使用代理，也可以切换当前用户的系统代理。两种模式都无需 TUN。安装包不提供节点或订阅。

**按应用指定节点**　Windows、Linux 和 Android 都能为单个应用固定节点。切换主节点时，固定的应用继续使用自己的节点。

**[v0.5.10 发布说明](https://github.com/Shermanxwz/Rule-proxy-Web/releases/tag/v0.5.10)** · [最新版本](https://github.com/Shermanxwz/Rule-proxy-Web/releases/latest)

| 平台 | 下载 | 第一次启动 |
| --- | --- | --- |
| Windows x64 | [联网安装包](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-Web-0.5.10-windows-x64-online-setup.zip) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/SHA256SUMS.txt) | 校验并完整解压，运行 `Setup-Windows.cmd`，再运行 `Start-Windows.cmd`。首次安装需要联网下载依赖。 |
| Linux x86-64 桌面 | [本版源码 ZIP](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-Web-0.5.10-linux-x64.zip) | 解压后在项目目录用当前桌面用户运行 `sh setup-linux.sh` 和 `sh start-linux.sh`。 |
| Android 8+ · arm64-v8a / x86_64 | [正式签名 APK](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-0.5.10-android.apk) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.5.10/RuleProxy-0.5.10-android.apk.sha256) | 安装后导入 YAML 或 HTTPS 订阅，选择应用。无 Root 设备请选择 VPN Service。 |

## Android 与私有同步

- **Android** 默认使用 TPROXY ROOT 和「选中应用」。在「设置 → 接管范围」切换到「全部应用 · 全局」后，所有应用按配置分流，保留直连和拒绝规则。切回原模式保留已选名单。TUN ROOT 和 VPN Service 也支持两种范围。热点共享需要 Root。
- **为应用指定节点**　停止代理，进入「设置 → 接管范围」。在「选中应用」下打开「选择应用」，在「全部应用 · 全局」下打开「应用节点」。点应用旁的「默认」选择节点，点「跟随默认」撤销。两个模式共用节点选择。全局下指定节点不会改变已选名单，切回后名单外的应用仍直连。TPROXY ROOT、TUN ROOT 和 Android 10 及以上的 VPN Service 均支持。指定结果按配置保存在本机。未指定的应用继续跟随默认节点，原有直连、拒绝和 DNS 规则保留。
- **网页应用**　使用 Chrome 等浏览器安装的 WebAPK 由浏览器联网。「选中应用」需要同时选中网页应用和宿主浏览器。「全部应用 · 全局」自动识别宿主，直接给网页应用选节点即可。同一浏览器中，匹配该域名和端口的连接共用此节点，包括普通标签页。其他域名或端口沿用浏览器设置。
- **应用范围**　Root 分应用模式使用真实地址解析，按 UID 限定流量。Android 仍可能共享系统解析器和缓存。登录或同步由其他应用代办时，请检查实际发起请求的应用是否在名单中。RuleProxy 不会自动扩大你的名单。
- **分应用恢复**　重启、解锁或重装应用后重新核对应用身份。先接管就绪的应用，待就绪项恢复后自动加入。点击「选择应用 → 检查接管范围」可查看哪些应用尚未就绪，或哪些商店和浏览器可能代为联网。提示仅供参考，是否接管由你决定。更新独立 Root 守护后请停止并启动一次。
- **Root 联网恢复**　`asteriskd 2.5.3` 在 Android 验证新网络时跟随明确的默认出口。开启 IPv6 后，TPROXY 在兼容的纯 IPv4 网络上可为接管范围内的 UID 补充临时 IPv6 路由。详见 [Root 网络行为](android/README.md#tproxy-root-and-per-app-dns)。
- **TUN ROOT 局域网 DNS**　路由器提供内网 DNS 地址时，按接管范围处理普通 DNS 查询。其他局域网访问仍然直连。
- **Android 域名解析**　当某一组 DNS 只有一条经节点转发的标准 Google 或 Cloudflare DoT 地址时，运行时会同时尝试同一服务的加密 HTTPS 查询。两条路径都通过默认节点，保留原配置和 WebDAV 内容。自定义服务、明确直连、多解析器列表和非标准端口保持原设置。
- **无 Root 开机连接**　在「设置」选 VPN Service，打开「开机自动连接」并允许系统 VPN 请求。选好配置和应用后，重启并解锁即可在后台连接，系统会保留 VPN 标识和服务通知。覆盖更新仅恢复中断的 VPN。授权失效请点「启动」重新授权。部分系统还需允许应用自启动。Root 自启和 VPN 自动连接分别保存，默认关闭。详见 [AsteriskMETA 功能对照](android/COMPARISON.md)。
- **VPN 后台运行**　划掉最近任务后，独立的 VPN 服务继续工作。核心异常退出时保留原 VPN 接口并重试。服务进程被系统回收后由 Android 调度恢复。要使用系统管理的连接，请在「设置 → 后台运行 → 始终开启 VPN」进入系统设置，点 RuleProxy 旁的齿轮。系统强行停止和撤销授权需要手动恢复。
- **断网恢复与快捷操作**　无网时，VPN 等待网络恢复。等待期间点「停止」会取消本次连接，恢复联网后保持停止。切网后更新底层网络并清理旧连接和 DNS 缓存。下拉系统控制中心，点「编辑」添加 RuleProxy 磁贴。在「设置 → 后台运行」可申请忽略电池优化。
- **独立 Root 守护**　TPROXY 和 TUN 默认由 Android 服务管理。可单独授权独立守护，并按需打开 Root 自启。自启使用 `service.d`，配置和节点凭据会复制到仅 Root 可读的目录。强行停止应用后代理仍可能运行。覆盖安装新版时，如果首页提示独立守护仍在运行旧版，请在方便短暂断开时点「停止」再点「启动」，让新规则生效。请用首页或磁贴停止，手动停止会暂停后续自启。卸载前请先停用独立守护，清除脚本和配置副本。
  - 首页显示「状态待确认」时，仍可点「请求停止」。恢复 Root 授权后点「检查状态」，确认停止后再关闭独立守护。
- **本地配置** 从系统文件选择器导入 YAML，等待服务确认状态后再保存。停止代理并关闭独立守护后，可在「配置」中单独移除应用内的配置。源文件和远端 WebDAV 不会被删除，也不会自动切换到其他节点。
- **测试** 使用 Mihomo 1.19.35，默认统一延迟，Google 204 最多并发 8 路，单次超时 5 秒。独立测速监听仅绑定本机并要求认证。双端都可以拖动节点卡片。在 Android「代理 → 调整顺序」拖动右侧手柄，点「保存顺序」。排序不会切换当前节点，手动同步时可将顺序带到另一端。双端每个方向采用两路并发、4 秒采样和 500 毫秒峰值窗口，上传以服务器应答为准。单个节点最多请求 50 MiB 下载和 32 MiB 上传，另有协议开销。
- **同步**　Android 打开「配置 → WebDAV」，桌面端打开「WebDAV 同步」。两端分别填写已有的私有 HTTPS 目录、用户名与应用密码。首次在源设备上传，另一端拉取，后续可智能合并独立改动。手动上传或拉取会替换目标端配置。拉取与合并前先停止核心。离线仍可正常启停。
- [同步文件](sync/README.md)在云端**明文保存节点凭据**。首次配置时「同步当前节点」和「同步源 DNS」默认开启，升级保留原设置。开关立即在本机保存，手动同步时才传输。桌面运行时继续采用受保护的 DoH，Android 优先采用源 DNS，缺失时使用加密 DNS。Android 应用名单另行备份。运行模式、端口、测速结果和日志留在本机。
- 桌面源码采用 [MIT](LICENSE)。[Android](android/NOTICE.md) 基于 AsteriskMETA v1.3.5，独立采用 [GPL-3.0](android/LICENSE)。双端仅通过 WebDAV 数据文件互通。

## 在桌面控制台选节点、测速和启动应用

1. **导入配置**　打开 [本机控制台](http://127.0.0.1:8879)，拖入 Mihomo YAML。已有配置时，导入区会自动收起。
2. **比较节点**　可单独查看延迟、下载和上传速度，也可按顺序批量测速，随时停止。测速使用独立的本机监听端口和策略组，当前会话继续使用原节点。测速会占用带宽并产生流量。
3. **选择范围**　按应用模式下，扫描已安装的程序或手动添加应用，再从面板启动。若需要遵循系统代理的程序一起切换，选择全局模式。
4. **给应用选节点**　默认「跟随主节点」。点卡片的节点行，选择一个固定节点。主节点切换时，固定的卡片保持原选择。点「跟随主节点」即可取消固定。运行中切换会先确认关闭并重新启动。若订阅中不再有这个节点，卡片会提示重新选择。
5. **分别启动 Web 应用**　同一个浏览器里的两个 Web 应用可以使用不同节点。请从启动台或 RuleProxy 快捷方式打开。固定节点的 Chromium 卡片使用各自的独立资料，首次可能需要登录。改回跟随后恢复原来的资料选择。新开窗口沿用该卡片的资料和节点。

两种接管模式都保留卡片选择。固定节点按名称保存在本机，不写回订阅，也不随 WebDAV 同步。

控制台把当前节点、启停按钮、本机代理地址和分流范围放在页面顶部。支持浅色、深色或跟随系统外观。Windows 还改进了休眠恢复、后台轮询，以及快捷方式启动的临时面板与常驻面板之间的交接。

## 分流方式与边界

| 模式 | 工作方式 | 注意事项 |
| --- | --- | --- |
| Windows 选中应用 | ProxiFyre 使用 WinpkFilter 驱动，按 EXE、安装目录或进程树转发。 | 原有连接需要重建。DNS 默认直连，IPv6 分片或引擎停止时可能直连。 |
| Linux 按应用 | `bubblewrap` 为应用创建网络和 PID 命名空间，`xdg-dbus-proxy` 提供受限桌面服务访问。 | 需要可用的用户命名空间。部分 Ubuntu 版本还需要 AppArmor 配置。 |
| 全局 | 临时调整当前用户的 WinINet 或 GNOME `gsettings` 代理，独立进程负责恢复。 | 普通应用遵循系统代理。Linux 固定节点的卡片仍在隔离网络中启动。Windows 固定的原生程序或手选范围还会启用路径规则。异常退出后如需手动恢复，可使用 `Recover-Windows-Network.cmd`。 |

### Windows 应用规则与边界

在首页切换「选中应用」和「全局系统代理」。卡片直接显示下列选项。共用同一 EXE 的卡片共享接管范围，Web 应用各自的节点选择独立。

| 范围 | 适用情况 |
| --- | --- |
| 智能 | 根据程序类型和安装位置自动选择范围。 |
| 仅主程序 | 按完整 EXE 路径匹配，覆盖同一路径的所有实例，名称只有前缀相同的其他 EXE 不会命中。 |
| 主程序及安装目录内辅助程序 | 使用安装目录下的 `**`，包含子目录及更新后的 `app-*` 目录。请只选择应用专用目录。 |
| 主程序及全部子进程 | 通过 ETW 跟随跨目录的启动链。父进程已退出时，服务重启后可能需要重新启动应用。 |

Gemini、Antigravity、ChatGPT、Claude 等程序在合适目录下默认同时使用子进程继承和目录覆盖。手选子进程只跟随启动链。已有的「相关程序」会单独保留。系统目录、用户根目录、常用 shell 和重解析点受到限制。

- **IPv6**　自动模式按节点检测本机路由和节点可达性。无法确认时仅用 IPv4。可以手选双栈或仅 IPv4。IPv6 分片仍可能直连。
- **浏览器联网**　启动台会为 Chromium 设置代理。对按 IP 转发的 Web 流量，Mihomo 尝试从请求中恢复域名。已打开的连接需要重新建立。DNS 保持直连，系统解析失败且应用未发起连接时，请从启动台重新打开。
- **旧版迁移**　Windows 不再启用实验性出站守卫或改写 Gemini 偏好。只清理可验证的旧规则和处理旧偏好回执。移除全机 DNS 代理、手动排除和深度采样。保留防止代理组件循环转发的内置排除。Windows 代理引擎停止时，应用可能直连。

### Windows 更新与卸载

先停止核心并退出旧面板，用原安装账户运行新版 `Setup-Windows.cmd`，等待控制服务与 ProxiFyre 一起升级。遇到 3010 请先重启，再运行同一入口。无需删除配置、重建应用或迁移 Android 和 WebDAV 数据。若提示服务协议过旧，重新运行新版安装入口修复。卸载时使用安装目录里的 `scripts/windows-uninstall.ps1`。详见 [应用代理与排障](docs/windows-application-routing.md)。

## 实现与验证

- **安装依赖**　Mihomo `1.19.35`，Windows 使用 ProxiFyre `2.11.0` 与嵌入式 Python `3.14.8`。Linux 使用系统 Python 3.10 或更高版本。参阅 [Windows 依赖清单](ruleproxy/windows_proxy_pins.py) 和 [Linux 安装脚本](setup-linux.sh)。
- **控制台**　[Python 后端](ruleproxy/server.py) 提供本机 HTTP 接口。[前端](web/index.html) 使用本地 HTML、CSS 和 JavaScript。配置文件可能含有登录信息，提交故障报告前请隐去节点地址、密码和浏览器资料。
- **测速**　[测速实现](ruleproxy/speedtest.py) 使用 `RuleProxySpeedtest`，与主策略组 `RuleProxySelected` 分开。服务端通过 `POST /api/node-speedtest` 启动测速，用 0.5 秒滑动窗口计算峰值。
- **记录**　[更新日志](CHANGELOG.md) · [Windows 历史验收记录](verification/windows-2026-10-16/proxifyre-product) · [历史验证资料](verification/) · [许可](LICENSE) · [第三方组件](THIRD-PARTY.md)
