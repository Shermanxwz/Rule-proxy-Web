## RuleProxy 0.5.0

Windows、Linux 和 Android 使用 Mihomo 1.19.35。默认统一延迟，最多并发 8 路，单次超时 5 秒。独立测速通道保持当前选中节点。可按延迟、下载或上传速率排序，并在两端保存顺序。

- **Windows x64** 下载联网安装 ZIP，解压运行 `Setup-Windows.cmd`。按应用接管依赖 ProxiFyre 和 WinpkFilter。请查看第三方许可。
- **Linux x86-64** 解压 Linux ZIP，以桌面用户运行 `sh setup-linux.sh` 和 `sh start-linux.sh`。
- **Android 8+** 安装正式签名 APK，支持 arm64-v8a 和 x86_64。导入 YAML 或 HTTPS 订阅。无 Root 设备选 VPN Service 并授权，Root 设备可用 TPROXY 或 TUN。
- **WebDAV** 在两端填写同一私有 HTTPS 目录。节点凭据以明文存放在同步文件中。首次先上传，再在另一端拉取。后续可合并独立修改。Android 选中应用名单独立备份。
- **测速流量** 每节点最多 50 MiB 下行、32 MiB 上行，另计协议开销。
- **校验** 请使用同名 `.sha256` 或 `SHA256SUMS.txt`。桌面源码采用 MIT，Android 基于 AsteriskMETA v1.3.5，独立采用 GPL-3.0。

## English

All clients use Mihomo 1.19.35. Unified latency probes run eight at a time with a five-second timeout. Speed tests use an independent authenticated listener. Save node order by latency, download or upload speed.

- **Windows x64** Extract the online installer ZIP and run `Setup-Windows.cmd`. Per-app routing uses ProxiFyre and WinpkFilter. Check the third-party terms.
- **Linux x86-64** Extract the Linux ZIP. Run `sh setup-linux.sh` and `sh start-linux.sh` from your desktop account.
- **Android 8+** Install the signed APK on arm64-v8a or x86_64. Import YAML or an HTTPS subscription. Choose VPN Service for non-root devices. TPROXY and TUN require root.
- **WebDAV** Configure the same private HTTPS directory. The sync file contains plaintext node credentials. Push once, pull on the other device, then merge independent edits. The selected Android app list has a separate backup.
- **Traffic** A speed test may use 50 MiB down and 32 MiB up per node, plus protocol overhead.
- **Integrity** Check each package against its `.sha256` or `SHA256SUMS.txt`. Desktop source is MIT. Android derives from AsteriskMETA v1.3.5 under GPL-3.0.

[简体中文](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.0/README.md) · [English](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.0/README.en.md) · [Android source and credits](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.0/android/NOTICE.md) · [Sync format](https://github.com/Shermanxwz/Rule-proxy-Web/blob/v0.5.0/sync/README.md)
