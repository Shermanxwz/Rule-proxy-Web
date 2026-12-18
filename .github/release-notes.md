## RuleProxy 0.5.1

修复 Android 端在真机上的配置导入、分应用代理列表、首页引导与桌面图标问题，并与桌面端保持同一版本基线（Mihomo 1.19.35）。

- **Android 配置导入兼容**：对齐桌面端行为，允许空的 `proxy-providers` / `rule-providers`、YAML 空值字段与字符串端口，并在导入失败时显示具体原因。
- **Android 分应用代理**：改为先加载列表、按可见项异步解码图标，避免大量应用时长时间白屏；补充 `<queries>` Launcher 回退与系统“读取应用列表”权限引导。
- **Android 首页与图标**：去掉未导入配置时首页卡片内重复的“添加配置 / 导入配置”入口；将应用启动图标与自适应图标对齐 Web 端 `favicon.svg` 翡翠绿三竖条设计。
- **校验**：请使用同名 `.sha256` 或 `SHA256SUMS.txt`。桌面源码采用 MIT，Android 基于 AsteriskMETA v1.3.5，独立采用 GPL-3.0。

## English

Fixes real-device Android profile import, per-app proxy list loading, Home empty-state duplication, and launcher icon parity with the Web UI (Mihomo 1.19.35).

- **Android YAML import**: Matches desktop parsing by allowing empty `proxy-providers` / `rule-providers`, null YAML fields, and quoted string ports, while surfacing clear error reasons on failure.
- **Android per-app proxy list**: Loads app entries immediately with lazy per-row icon decoding, adds `<queries>` launcher fallback, and guides users to system app-list permissions if restricted.
- **Android Home & icon**: Removes the duplicate "Add a profile / Import profile" prompt on Home and aligns the launcher and adaptive icons with Web `favicon.svg`.
- **Integrity**: Check each package against its `.sha256` or `SHA256SUMS.txt`. Desktop source is MIT. Android derives from AsteriskMETA v1.3.5 under GPL-3.0.

[简体中文](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.1/README.md) · [English](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.1/README.en.md) · [Android source and credits](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.1/android/NOTICE.md) · [Sync format](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.1/sync/README.md)
