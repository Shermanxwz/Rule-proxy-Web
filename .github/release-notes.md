## RuleProxy 0.5.3

### Android 后台运行

- 划掉最近任务后，VPN Service、TPROXY ROOT 和 TUN ROOT 继续在独立服务进程运行。Android 回收服务进程后可重建已启用的会话。系统决定重启时机。
- VPN 核心异常退出时保留原接口并重连。Root 在确认旧会话退出后再尝试恢复，仍需 Root 授权。恢复期间网络可能中断。
- 开启「开机自动连接」或「开机自启 · ROOT」后，重启解锁时使用原配置和接管范围。不开启自启也能保持当前连接。手动停止后，下次开机仍按开关状态处理。
- 「设置 → 后台运行」可打开系统 VPN 设置与应用信息。使用系统「始终开启 VPN」时，由系统设置管理连接。强行停止或撤销授权后请手动恢复。详见 [与 AsteriskMETA 的差异](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.3/android/COMPARISON.md)。
- 桌面端仅同步版本号和文档。下载后可使用同名 SHA-256 文件或 SHA256SUMS.txt 校验。

### English

- VPN Service and the two root engines run in separate foreground service processes independent of the dashboard. Swiping away the task keeps the service running. Android schedules recovery if the service is reclaimed.
- VPN retries a failed native core on the existing interface. Root waits for cleanup and requires permission. Existing connections can be interrupted.
- Startup after reboot and unlock is opt-in and independent of keeping the current connection. Background operation links to Android's always-on VPN and application settings. Force stop and revoked consent require manual recovery.
- Desktop changes are limited to versioning and documentation. Verify downloads against the supplied SHA-256 files. Desktop code is MIT. Android derives from AsteriskMETA 1.3.5 under GPL-3.0.
