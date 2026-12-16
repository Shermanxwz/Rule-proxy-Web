**简体中文** | [English](README.en.md)

# RuleProxy Web

在 Windows 或 Linux 桌面上，用本地网页管理 Mihomo。导入自己的 YAML 配置后，可以只让选中的应用使用代理，也可以切换当前用户的系统代理。两种模式都无需 TUN。安装包不提供节点或订阅。

**[v0.4.11 发布说明](https://github.com/Shermanxwz/Rule-proxy-Web/releases/tag/v0.4.11)** · [最新版本](https://github.com/Shermanxwz/Rule-proxy-Web/releases/latest)

| 平台 | 下载 | 第一次启动 |
| --- | --- | --- |
| Windows x64 | [联网安装包](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.4.11/RuleProxy-Web-0.4.11-windows-x64-online-setup.zip) · [SHA-256](https://github.com/Shermanxwz/Rule-proxy-Web/releases/download/v0.4.11/SHA256SUMS.txt) | 校验并完整解压，运行 `Setup-Windows.cmd`，再运行 `Start-Windows.cmd`。首次安装需要联网下载依赖。 |
| Linux x86-64 桌面 | [本版源码 ZIP](https://github.com/Shermanxwz/Rule-proxy-Web/archive/refs/tags/v0.4.11.zip) | 解压后在项目目录用当前桌面用户运行 `sh setup-linux.sh` 和 `sh start-linux.sh`。 |

## 在同一页选节点、测速和启动应用

1. **导入配置**　打开 [本机控制台](http://127.0.0.1:8879)，拖入 Mihomo YAML。已有配置时，导入区会自动收起。
2. **比较节点**　可单独查看延迟、下载和上传速度，也可按顺序批量测速，随时停止。测速使用独立的本机监听端口和策略组，当前会话继续使用原节点。测速会占用带宽并产生流量。
3. **选择范围**　按应用模式下，扫描已安装的程序或手动添加应用，再从面板启动。若需要遵循系统代理的程序一起切换，选择全局模式。
4. **打开更多窗口**　对支持的 Chromium Web 应用，两端都可以从面板或桌面快捷方式打开新窗口。沿用已有浏览器资料时，同一资料中的登录状态也会沿用。

v0.4.11 把当前节点、启停按钮、本机代理地址和分流范围放在页面顶部。支持浅色、深色或跟随系统外观。Windows 还改进了休眠恢复、后台轮询，以及快捷方式启动的临时面板与常驻面板之间的交接。

## 分流方式与边界

| 模式 | 工作方式 | 注意事项 |
| --- | --- | --- |
| Windows 按应用 | ProxiFyre 根据可执行文件路径转发，使用 WinpkFilter 驱动。 | 子进程、DNS、IPv6 和异常中断时的行为取决于程序与系统。请勿假设与 Linux 网络命名空间具有相同隔离效果。 |
| Linux 按应用 | `bubblewrap` 为应用创建网络和 PID 命名空间，`xdg-dbus-proxy` 提供受限桌面服务访问。 | 需要可用的用户命名空间。部分 Ubuntu 版本还需要 AppArmor 配置。 |
| 全局 | 临时调整当前用户的 WinINet 或 GNOME `gsettings` 代理，独立进程负责恢复。 | 只影响遵循系统代理设置的程序。Windows 异常退出后如需手动恢复，可使用 `Recover-Windows-Network.cmd`。 |

Windows 的实验性 WFP 出站守卫默认关闭。它和 ProxiFyre 透明转发互斥，仅适合本身会使用本机 HTTP 或 SOCKS 代理的应用。对其他程序开启可能导致断网。

## 实现与验证

- **安装依赖**　Mihomo `1.19.32`，Windows 使用 ProxiFyre `2.6.4` 与嵌入式 Python `3.14.8`。Linux 使用系统 Python 3.10 或更高版本。参阅 [Windows 依赖清单](ruleproxy/windows_proxy_pins.py) 和 [Linux 安装脚本](setup-linux.sh)。
- **控制台**　[Python 后端](ruleproxy/server.py) 提供本机 HTTP 接口。[前端](web/index.html) 使用本地 HTML、CSS 和 JavaScript。配置文件可能含有登录信息，提交故障报告前请隐去节点地址、密码和浏览器资料。
- **测速**　[测速实现](ruleproxy/speedtest.py) 使用 `RuleProxySpeedtest`，与主策略组 `RuleProxySelected` 分开。服务端通过 `POST /api/node-speedtest` 启动测速，用 0.5 秒滑动窗口计算峰值。
- **记录**　[更新日志](CHANGELOG.md) · [Windows 验收记录](verification/windows-2026-10-16/proxifyre-product) · [历史验证资料](verification/) · [许可](LICENSE) · [第三方组件](THIRD-PARTY.md)
