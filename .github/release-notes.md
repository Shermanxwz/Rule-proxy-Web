## RuleProxy 0.5.11

### 中文

- **全平台丢包率与抖动检测**　Windows、Linux 与 Android 在单节点「测速」与「一键测速」中同步检测丢包率（%）与抖动（ms），原有「测试全部延迟」保持轻快不变。TCP 入口协议直接探测节点入口握手并识别超时与 SYN 首次重传尖峰（支持双栈多地址回退与 `ip-version`）；纯 UDP 协议（Hysteria2 / TUIC / WireGuard 等）自动经独立隔离测速通道探测并诚实标注「隧道」口径。
- **Android VPN 防回环探测**　VPN Service 模式下通过同 UID 私有 Binder 将 TCP 握手探测交由 `VpnHost` 执行并调用 `VpnService.protect()` 绕过虚拟网卡；Root TUN / TPROXY 与独立守护按本机旁路直连探测，支持「取消」即时中断。
- **稳定性排序与跨端 UI 升级**　桌面端与移动端同步新增「丢包 / 稳定性」排序并完整保留自定义排序与「保存顺序」；节点卡片统一等宽数字（`tabular-nums`）、语义色阶（`0%` 绿 / `≤5%` 琥珀 / `>5%` 红）与响应式排版。同时改善 Windows 分应用节点端口预留逻辑，优先避开系统保留 UDP 端口段。
- **升级**　Android 可直接覆盖安装（独立 Root 守护用户请停止并启动一次）；Windows 先停止核心并退出，解压后运行 `Setup-Windows.cmd` 原子升级；Linux 解压后运行 `sh setup-linux.sh` 即可。全部配置、节点顺序与 WebDAV 格式不变。

### English

- **Cross-platform packet loss & jitter telemetry**　Windows, Linux and Android now report packet loss (%) and jitter (ms) during per-node and batch speed tests while keeping quick latency testing lightweight. TCP-entry protocols probe the node endpoint directly (detecting timeouts, SYN retransmission spikes, and dual-stack target fallback); pure-UDP protocols (Hysteria2, TUIC, WireGuard) probe through the isolated speedtest selector and clearly mark results as Tunnel.
- **Loop-free Android probing**　In VPN Service mode, TCP entry probes run inside `VpnHost` with `VpnService.protect()` so packets bypass the tunnel; Root TUN/TPROXY modes probe directly with own-UID bypass and prompt cancel handling.
- **Stability sorting & UI polish**　Desktop and Android add Loss / Stability sorting alongside custom ordering and Save Order, with aligned tabular numerals, unified semantic loss tiers (`0%` green, `≤5%` amber, `>5%` red), and responsive card layouts. Windows per-app listener reservation now binds UDP first to avoid OS-excluded UDP port ranges.
- **Upgrade**　Install the APK over the previous release on Android (stop and start once for independent Root). On Windows, stop the core, exit, extract and run `Setup-Windows.cmd`. On Linux, extract and run `sh setup-linux.sh`. Profiles, node order and the WebDAV format are unchanged.

[Android routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.11/android/README.md#per-app-nodes)
