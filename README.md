**简体中文** | [English](README.en.md)

# RuleProxy Web

**RuleProxy Web** 是一个面向 **Windows 与 Linux 桌面端**的本机 Web 代理控制面板与按应用分流运行环境。导入你自己的 Mihomo YAML 配置，即可在精简单页桌面控制台中完成节点选择、延迟测试、本机隔离测速与自定义应用启动——**全局与按应用模式均不安装 TUN**。

- **当前版本**：`0.4.11`（对应最新 Release [`v0.4.11`](https://github.com/Shermanxwz/Rule-proxy-Web/releases)）
- **核心组件版本**：Mihomo `1.19.32` + Windows 兼容模式 ProxiFyre `2.6.4`（WinpkFilter `3.6.2.1`）+ Linux `bubblewrap` 网络/PID 命名空间隔离
- **开源许可与组件说明**：见 [LICENSE](LICENSE) 与 [THIRD-PARTY.md](THIRD-PARTY.md)。安装包验收前请核对对应 Release 的 `SHA256SUMS.txt` 及[产品验收记录](https://github.com/Shermanxwz/Rule-proxy-Web/tree/main/verification/windows-2026-10-16/proxifyre-product)。

---

## 核心功能亮点

- **精简单页桌面控制台（0.4.10–0.4.11）**：
  - 顶部统一状态与启停控制舱（当前节点胶囊、本机代理地址一键复制、接管范围切换与可折叠后端能力详情），首屏聚焦三列平铺「代理节点与测速」和紧凑双列「应用启动台」。
  - 内置**浅色 / 深色 / 跟随系统**三态外观切换（纯本机 CSS 变量与 `localStorage`，严格本机 CSP，零外部资源依赖）。
  - 低频 YAML 导入（支持拖拽文件）与已安装应用扫描在配置就绪后自动折叠收纳。
- **不切换主节点的本机隔离峰值测速（0.4.9）**：
  - `POST /api/node-speedtest` 启动带单次随机认证口令的独立本机测速监听器与隐藏选择器（`RuleProxySpeedtest`），全程直连目标节点进行双流并发下载/上传峰值测速（0.5s 滑动窗口，纯 Python 标准库零外部依赖），**绝不切换或中断主业务节点（`RuleProxySelected`）**。
  - 支持单节点「延迟 / 测速」及全局「一键测速」（逐节点串行测速并支持随时一键停止）。
- **双接管模式（无 TUN）**：
  - **按应用模式（默认）**：Windows 兼容模式通过 **ProxiFyre** 按程序路径透明转发；Linux 通过 **bubblewrap 独立网络/PID 命名空间** + 受限本机代理通道实现强隔离。
  - **全局模式**：仅设置当前用户系统代理（Windows `WinINet` / Linux GNOME `gsettings`），不安装 TUN、不修改路由或 DNS，退出及异常崩溃后由独立看门狗进程自动恢复原系统代理。
- **跨平台 Web 应用多开与原资料共用（0.4.5–0.4.11）**：
  - Windows 与 Linux 均支持自动识别已安装的 Chromium 系 Web 应用，可选独立资料或**显式共用原所属 Profile**（精确核验原安装渠道、资料根与 Profile，不复制登录库）。
  - 双平台统一支持面板「**新开窗口 ↗**」及桌面快捷方式再次点击多开独立应用窗口；Linux 按应用沙箱通过 `namespace_helper.py` 受限控制通道在不破坏网络隔离和 Profile 锁的前提下派生新窗口。
- **桌面级稳定性与低开销（0.4.8）**：
  - Windows 休眠/唤醒抗断网保护（防睡眠跳变活跃计时、瞬时超时有限退避重试、连续 3 次超时才故障熔断）。
  - 常驻面板与快捷方式托管面板之间支持 `POST /api/promote` 无缝升级接管，解决 8879 端口开机竞态；WFP/TCP 刷新节流降低约 80% 后台占用。

---

## 架构与技术栈

| 模块 | 实现技术与说明 |
| --- | --- |
| **控制后端与 Web API** | Python 3.14（Windows 内嵌便携发行版 / Linux 系统 Python）+ PyYAML 6.0.3，纯标准库 HTTP 面板服务（`ruleproxy/server.py`、`manager.py`、`speedtest.py`） |
| **前端控制台** | 原生 HTML / CSS / Vanilla JS（`web/index.html`、`app.js`、`style.css`），严格本机 CSP，零 CDN/外部字体依赖 |
| **代理核心** | Mihomo `1.19.32`（关闭 TUN，自动隔离主选择器 `RuleProxySelected` 与测速选择器 `RuleProxySpeedtest`） |
| **Windows 按应用转发** | ProxiFyre `2.6.4` + WinpkFilter 驱动（兼容模式）+ 可选实验性 SYSTEM 服务 WFP「出站守卫」与自动本机通信路径组放行 |
| **Linux 按应用隔离** | `bubblewrap` 独立网络/PID 命名空间 + `namespace_helper.py` 控制通道 + `xdg-dbus-proxy` 密钥环桥接 + Ubuntu AppArmor 配置（`apparmor/`） |
| **系统代理恢复** | Windows `WinINet` / Linux `gsettings` 状态快照与独立同用户恢复看门狗（`system_proxy_watchdog.py`、`Recover-Windows-Network.cmd`） |
| **跨平台自动化验收** | GitHub Actions 真实 Ubuntu + Windows CI 冒烟验收（`.github/smoke_panel.py`、DOM 契约回归与单元测试） |

---

## 快速开始

### Windows
1. 下载对应 Release 离线包并核对 `SHA256SUMS.txt`（或克隆源码）。
2. 运行 **`Setup-Windows.cmd`** 完成运行环境与驱动初始化。
3. 运行 **`Start-Windows.cmd`**（或桌面快捷方式）启动本机 Web 面板（默认 `http://127.0.0.1:8879`），导入你自己的 Mihomo YAML、选择节点并添加应用。
4. 如遇异常退出需手动还原系统代理，可运行 **`Recover-Windows-Network.cmd`**。

### Linux（Ubuntu / 桌面发行版）
```bash
# 1. 安装运行时与隔离依赖（bubblewrap、xdg-dbus-proxy、可选 AppArmor 策略）
bash setup-linux.sh

# 2. 启动本机 Web 控制台
bash start-linux.sh
```

---

## 接管边界与工程说明

- **Windows 兼容模式边界**：Windows 的目标是让自定义应用走所选代理节点，但**不提供 Linux 同等的 DNS、子进程与故障隔离**。此前探索过的「独立网络（实验）」因存在系统 DNS 与 WMI 系统服务代办绕过且未通过浏览器兼容验收，已从 0.4.0 起移除。
- **Windows 出站守卫（实验，默认关闭）**：位于折叠的「高级网络设置」中，通过 WFP 持久规则阻断所选路径组的直连/UDP/IPv6，并自动放行同组同用户 `127.0.0.1` 合法本机通信。**注意：它与 ProxiFyre 透明转发互斥**，仅当所选应用本身显式使用本机 HTTP/SOCKS 代理时才适合开启。
- **零预置节点与零云端上传**：产品包内不含任何用户 YAML、订阅链接、节点密码或浏览器配置；所有配置仅存于本机。
- 完整变更历史与实测验收报告请见 [CHANGELOG.md](CHANGELOG.md)、[THIRD-PARTY.md](THIRD-PARTY.md) 及 `verification/` 目录。
