## RuleProxy 0.5.13

### 中文

- **Windows / Linux 开机自启双开关拆分**　在「后台与系统」保留原有「登录后在后台运行」开关，并在下方新增「同时自动启动核心」子开关（仅主开关开启时可用），Windows（`HKCU\...\Run`）与 Linux（XDG `.desktop`）行为与文案完全对齐，不写入 WebDAV 同步文档。
- **冷开机安全后台拉起核心**　新增独立 `--auto-start-core` 后台模式（保留原有 `--start-core` 严格同步语义不变）：登录后面板先正常启动常驻，仅在已导入有效配置时于后台守护线程自动拉起核心；针对冷开机瞬间系统服务或网络栈尚未就绪的场景提供有限次退避重试，期间若用户手动启动、停止或退出面板立即取消重试，且即使重试失败也不会退出或杀掉面板进程。
- **升级**　Windows 先停止核心并退出，解压后运行 `Setup-Windows.cmd` 原子升级；Linux 解压后运行 `sh setup-linux.sh` 即可。Android 功能与 `0.5.12` 一致，无须为此更新（也可直接覆盖安装）。全部配置、节点顺序与 WebDAV 格式不变。

### English

- **Dual login autostart switches on Windows & Linux**　Keeps the existing "Run in background at login" toggle under Background & System and adds a dedicated "Also auto-start core" sub-toggle directly below it (enabled only when panel autostart is on). Windows (`HKCU\...\Run`) and Linux (XDG `.desktop`) entries stay aligned and remain local-only (excluded from WebDAV sync).
- **Safe cold-boot background core startup**　Adds a dedicated `--auto-start-core` mode while keeping `--start-core` strict behavior unchanged. The panel starts immediately without blocking or exiting on missing YAML or startup errors; when a saved configuration exists, a background worker gently starts the core with bounded backoff retries for cold-boot service readiness and aborts immediately if you manually start, stop, or quit the panel.
- **Upgrade**　On Windows, stop the core, exit, extract and run `Setup-Windows.cmd`. On Linux, extract and run `sh setup-linux.sh`. Android behavior is unchanged from `0.5.12` and Android users can skip this release. Profiles, node order and the WebDAV format are unchanged.

[Android routing](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.13/android/README.md#per-app-nodes)
