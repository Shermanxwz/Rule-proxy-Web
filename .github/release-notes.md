## RuleProxy 0.5.12

### 中文

- **全平台峰值下载 / 上传测速可靠性修复**　Windows、Linux 与 Android 统一修复高延迟、抖动或 Cloudflare 出口风控节点测速时下载/上传峰值偶发显示为空或「失败」的问题。下载侧在收到有效 HTTP 2xx 流量（≥ 64 KiB 或正常 EOF）后即便中途断流也会正常结算，不再整路丢弃，并识别 Python 提前截断连接避免误判；支持自动切换独立 HTTPS 备用测速源（`proof.ovh.net`、`cachefly.cachefly.net`），遇 `403` / `429` 立即切源不空耗重试。
- **自适应分块上传与连接复用**　双端上传由单次长连接 chunked 流改为自适应定长 `Content-Length` 分块（`128 KiB → 256 KiB → 512 KiB → 1 MiB → 2 MiB`），每块获服务器 HTTP 2xx 确认即计入峰值；双端复用 `keep-alive` 隧道（Android 单轮内启用独立 `ConnectionPool` 并在 `finally` 彻底释放，桌面端安全排空响应体）、排除首次冷 TCP+TLS 握手耗时，避免高 RTT 节点上传速度被严重低估或整段作废。
- **并发采样公平窗口与故障细分提示**　双路并发流各自拥有受总时长上限约束的公平采样窗口；测速前延迟探测失败自动轻量重试 1 次，并在桌面端与 Android 卡片上区分「不可达 / 节点不可达」与「峰值测速失败」，桌面端同时在悬浮提示中给出具体异常原因（超时、限流、被拒、连接中断等）。
- **升级**　Android 可直接覆盖安装（独立 Root 守护用户请停止并启动一次）；Windows 先停止核心并退出，解压后运行 `Setup-Windows.cmd` 原子升级；Linux 解压后运行 `sh setup-linux.sh` 即可。全部配置、节点顺序与 WebDAV 格式不变。

### English

- **Cross-platform peak download & upload reliability**　Fixes intermittent missing or failed peak download/upload readings on high-latency, lossy, or Cloudflare-throttled proxy nodes across Windows, Linux, and Android. Downloads now settle confirmed HTTP 2xx transfers (≥ 64 KiB or clean EOF) instead of discarding partial streams on mid-transfer resets, guard against premature Content-Length truncation on desktop, and automatically fall back to public HTTPS download mirrors (`proof.ovh.net`, `cachefly.cachefly.net`), skipping primary retries immediately on HTTP `403` / `429`.
- **Adaptive fixed-length upload & connection reuse**　Replaces single long-lived chunked uploads on both platforms with adaptive fixed `Content-Length` POST chunks (`128 KiB` scaling up to `2 MiB` on fast acknowledgements), recording each server-confirmed HTTP 2xx chunk immediately. Both platforms reuse `keep-alive` tunnels (scoped `ConnectionPool` evicted in `finally` on Android; bounded response draining on desktop) and exclude cold TCP+TLS handshake time from upload throughput baselines.
- **Fair stream sampling & clearer failure diagnostics**　Each concurrent stream gets a fair bounded sampling window. Pre-flight latency checks retry once before aborting, and both desktop and Android cards now distinguish unreachable nodes from speedtest endpoint failures, with compact error hints on desktop tooltips.
- **Upgrade**　Install the APK over the previous release on Android (stop and start once for independent Root). On Windows, stop the core, exit, extract and run `Setup-Windows.cmd`. On Linux, extract and run `sh setup-linux.sh`. Profiles, node order and the WebDAV format are unchanged.

[Android routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.12/android/README.md#per-app-nodes)
