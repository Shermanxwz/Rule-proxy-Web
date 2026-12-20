## RuleProxy 0.5.6

### Android 代理页和分应用修复

- 在「代理 → 调整顺序」拖动卡片右侧的手柄，取消或保存。保存后仍使用当前节点，重开应用保留顺序，手动 WebDAV 同步可带到桌面端。未测速时隐藏空白数据。快速滑动遇到中间触控事件丢失时，避免误选起点的节点。可按延迟、下载或上传速度预览排序，点「保存顺序」后才会改写自定义顺序。
- 修复 TUN ROOT 分应用模式可能错误接管相邻 UID 的问题。TPROXY ROOT 按应用范围处理本机 TCP 和 UDP 端口 53 查询，避免未选应用的独立 DNS 请求依赖代理节点。系统解析器和缓存仍可能由多个应用共享。刷新缓存时不再调用可能清除 DNS 服务器配置的旧命令。
- 修复 Android 15 在强行停止应用后重新打开时可能误触发开机自启的问题。手动停止后保持停止，真正重启设备仍按设置自动连接。
- 本地 YAML 导入会等待代理状态确认，避免从系统文件选择器返回时小文件偶发导入失败。停止代理并关闭独立守护后，可移除本机配置，源文件和 WebDAV 不受影响。
- 可覆盖升级。独立 Root 守护会保留当前连接。若首页提示仍在运行旧版，点「停止」再点「启动」应用新规则。桌面端同步版本号和文档。

### Android proxy cards and per-app routing

- In Proxies → Reorder, drag the handles and cancel or save. Saving keeps the active node and survives a restart. Sync manually over WebDAV to share the order with desktop. Unmeasured cards hide empty rates. A swipe missing intermediate touch events no longer selects the card under the initial press. Preview latency, download or upload rankings and use Save order to replace your custom order.
- TUN ROOT now keeps neighboring UIDs out of selected-app routes. TPROXY ROOT applies the app policy to local TCP and UDP port 53 traffic so independent queries from unselected apps can bypass the proxy. Android can still share its system resolver and cache. Cache refresh no longer invokes a legacy command that can remove configured DNS servers.
- On Android 15, reopening a force-stopped app no longer treats a repeated boot broadcast as a device restart. An opted-in connection can still start after a real reboot.
- Small local YAML imports wait for the proxy service to report its state after returning from the document picker. With the proxy stopped and independent mode off, you can remove a local profile while keeping the source file and WebDAV intact.
- Install over the previous release. Independent Root keeps your connection active. If Home reports a previous version still running, tap Stop and then Start to apply the new rules. Desktop changes are limited to documentation and versioning.

[Android and AsteriskMETA](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.6/android/COMPARISON.md) · Desktop MIT · Android GPL-3.0
