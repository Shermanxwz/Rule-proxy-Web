## RuleProxy 0.5.6

### Android 代理页和分应用修复

- 在「代理 → 调整顺序」拖动卡片右侧的手柄，取消或保存。保存后仍使用当前节点，重开应用保留顺序，手动 WebDAV 同步可带到桌面端。未测速时隐藏空白数据。
- 修复 TUN ROOT 分应用模式可能错误接管相邻 UID 的问题。TPROXY ROOT 按应用范围处理本机 TCP 和 UDP 端口 53 查询，避免未选应用的独立 DNS 请求依赖代理节点。系统解析器和缓存仍可能由多个应用共享。
- 本地 YAML 导入会等待代理状态确认，避免从系统文件选择器返回时小文件偶发导入失败。
- 可覆盖升级。桌面端同步版本号和文档。

### Android proxy cards and per-app routing

- In Proxies → Reorder, drag the handles and cancel or save. Saving keeps the active node and survives a restart. Sync manually over WebDAV to share the order with desktop. Unmeasured cards hide empty rates.
- TUN ROOT now keeps neighboring UIDs out of selected-app routes. TPROXY ROOT applies the app policy to local TCP and UDP port 53 traffic so independent queries from unselected apps can bypass the proxy. Android can still share its system resolver and cache.
- Small local YAML imports wait for the proxy service to report its state after returning from the document picker.
- Install over the previous release. Desktop changes are limited to documentation and versioning.

[Android and AsteriskMETA](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.6/android/COMPARISON.md) · Desktop MIT · Android GPL-3.0
