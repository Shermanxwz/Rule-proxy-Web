## RuleProxy 0.5.3

### Android 后台连接

- 划掉最近任务后，VPN 和受控 Root 代理继续运行。Android 可以重建被回收的前台服务，恢复时机由系统决定。VPN 核心异常退出时保留接口，已有请求可能中断。
- VPN 无网启动时等待网络恢复，切网后更新底层网络并清理旧连接和 DNS 缓存。开机自动连接需要首次授权。锁屏期间只记录待解锁标记，解锁后读取配置并连接。
- 下拉快捷设置可添加 RuleProxy 磁贴。通过「设置 → 后台运行」管理始终开启的 VPN、申请忽略电池优化或查看厂商自启动指引。无实时通知且界面不可见时，采样间隔调整为亮屏 15 秒、息屏 60 秒。
- TPROXY 和 TUN 可单独授权「独立 Root 守护」，默认关闭。可选用 service.d 自启。活动配置和节点凭据会复制到仅 Root 可读的目录。强行停止应用后代理仍可能运行。用首页或磁贴停止可暂停后续自启，手动启动或重新开启自启即可恢复。**卸载前请停止并关闭独立守护，以删除脚本及配置副本。**
- [与 AsteriskMETA 的差异](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.3/android/COMPARISON.md) · 桌面端仅同步版本号和文档。请用附带的 SHA-256 清单校验下载文件。

### English

- Removing the dashboard from Recents leaves the VPN or controlled root service running. Android schedules recovery after service loss. VPN core recovery retains the interface. Existing connections can be interrupted.
- The VPN waits offline and updates its underlying network on changes, clearing old connections and DNS caches. Startup after reboot requires consent. The locked-boot receiver defers profile access until first unlock.
- Add the RuleProxy tile in Quick Settings. Background operation links to always-on VPN, battery exemption and OEM options. Without a visible dashboard or live notification, monitoring slows to 15 seconds while interactive and 60 seconds asleep.
- Independent Root is opt-in for TPROXY and TUN. Optional service.d startup uses a root-only copy of the profile and credentials. Force-stopping the app can leave this session running. Stop via Home or the tile to disarm automatic starts. Tap Start or re-enable startup to resume. **Stop and disable independent mode before uninstalling to remove its files.**
- Desktop changes are limited to versioning and documentation. Desktop code is MIT. Android derives from AsteriskMETA 1.3.5 under GPL-3.0.
