"""Build a deterministic Windows online-setup source ZIP without downloading assets."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location('ruleproxy_online_offline_builder', ROOT / '.github/build_windows_package.py')
offline = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(offline)

EXTRA_SOURCES = ('install_runtime.py', '.github/build_windows_package.py')
QUALIFICATION_SOURCE = 'ruleproxy/windows-global-qualification.json'
ALLOWED_SUFFIXES = {'.py', '.cmd', '.ps1', '.md', '.txt', '.html', '.css', '.js', '.xml'}
# First-party, fixed UI media; never admit arbitrary images or runtime binaries.
WEB_ASSETS = ('web/favicon.svg', 'web/favicon.ico', 'web/favicon-32.png', 'web/apple-touch-icon.png')


def project_files() -> list[str]:
    files = sorted(set(offline.project_files()) | set(EXTRA_SOURCES))
    if len({name.casefold() for name in files}) != len(files):
        raise ValueError('Online package source paths collide')
    for name in files:
        relative = PurePosixPath(name)
        if (relative.is_absolute() or '..' in relative.parts or '\\' in name or ':' in name
                or relative.name == 'package-manifest.json'
                or '__pycache__' in relative.parts
                or any(part.startswith('.') for part in relative.parts) and name != EXTRA_SOURCES[1]
                or relative.suffix.lower() not in ALLOWED_SUFFIXES
                and name not in ('LICENSE', QUALIFICATION_SOURCE, *offline.BUNDLED_LICENSE_SOURCES, *WEB_ASSETS)):
            raise ValueError('Ineligible online package source: ' + name)
        path = ROOT
        for part in relative.parts:
            path = path / part
            if path.is_symlink():
                raise ValueError('Online package source must not be a symlink: ' + name)
        if not path.is_file():
            raise ValueError('Required online package source is missing: ' + name)
    return files


def install_instructions() -> str:
    return (
        f'RuleProxy-Web {offline.__version__} · Windows 11 x64 联网安装\n\n'
        '请先完整解压到可写目录，再用日常普通账户双击 Setup-Windows.cmd。\n'
        '首次安装需要联网，会下载并校验官方固定 SHA 的 Python、Mihomo、ProxiFyre 和安装依赖；'
        '无需预装全局 Python。本包仅含源码和引导脚本，不是离线安装包。\n'
        '依赖准备完成后按需请求 UAC 管理员授权，支持以安装账户的管理员权限运行。'
        'Web 面板和所选应用沿用当前账户的启动权限；管理员运行会在面板显示提示。'
        '无需为启动本程序改动 UAC；高权限面板仅接受同一 Windows 账户的本机访问。\n'
        '安装窗口保留阶段和完成结果；详细安装日志位于 %ProgramData%\\RuleProxy-Web\\setup-logs。\n'
        '如果提示返回码 3010，请重启 Windows，再运行 Setup-Windows.cmd 继续安装。\n'
        '安装后默认在后台运行。需要操作时双击桌面 RuleProxy Web 快捷方式，或安装目录的 Start-Windows.lnk，'
        '即可打开 Web 面板，不弹命令行窗口。也可手动访问 http://127.0.0.1:8879，在 Web 面板中自行导入 YAML。'
        '登录自启动可在面板开启，与安装后的后台启动一样静默运行，不自动打开浏览器；'
        '后台错误见 %LOCALAPPDATA%\\RuleProxyWebSafe\\panel.log。\n'
        '浏览器默认使用独立资料；应用行“创建快捷方式”旁可开启“使用原应用数据”，直接共用原资料，修改会同步。'
        '切换前请先关闭本工具启动的实例，并等待清理或资料检查完成；选项下次启动生效，已创建快捷方式跟随保存设置。\n'
        'Windows 已安装 Web 应用默认仍以独立资料启动，首次需重新登录；0.4.6 起添加后可显式开启“使用原应用数据”，'
        '精确使用原所属 Profile 的登录资料和浏览器配置，修改互通，不复制 Cookie、密码或历史数据库。'
        '有应用 ID 时优先使用 --app-id=<id>，URL-only 入口使用 --app=<url>；已有选择不会批量开启。'
        '若本工具新建浏览器实例，关闭共享实例时，同实例的其他 PWA 或普通窗口会一起关闭。'
        '已有 Chrome 等浏览器进程可能接力打开，这些原有进程不纳入本工具关闭范围，也不会被强制结束。'
        '同一浏览器 exe 的其他窗口和 Web 应用也会受路径代理影响。\n'
        '默认按应用模式，按应用和全局模式均不启用 TUN。商店应用按当前账户的注册身份重新定位版本及包内辅助程序；'
        '兼容 CLI 与子进程同时继承本机 HTTP 代理设置。全局模式仅把当前用户的系统代理指向本机核心，'
        '不安装全局阻断规则、路由或 DNS 策略；不读取系统代理的程序会直连。'
        '停止、核心或面板退出时尝试恢复原系统代理；恢复失败保留记录供重试，'
        '恢复期间遵循系统代理的程序可能暂时无法联网。旧版 TUN 遗留的自有规则仅供恢复清理。\n'
        '系统代理统一使用全局模式，不再有重复兼容开关；开启出站守卫时，本机通信按应用组自动核验，无需单独勾选。\n'
        '临时下载故障会有界重试；失败后保留 .windows-cache，从同一目录重新运行 Setup-Windows.cmd 可复用校验过的依赖。'
        '固定许可证原文已随包附带，安装不为许可证访问 raw.githubusercontent.com。'
        '本包不含用户配置、节点凭据或第三方二进制。\n\n'
        '升级请停止核心并退出旧面板，用原账户运行新版 Setup-Windows.cmd，升级控制服务和 ProxiFyre 2.11.0。'
        '应用条目中可选主程序、安装目录或子进程。高级网络设置包含直连排除、全机 DNS、IPv6 和联网诊断。'
        'DNS 默认直连 TCP/UDP 53。开启全机 DNS 代理后会影响所有程序，代理异常时不会回退直连。'
        '深度采样会短暂重启服务并临时记录报文。实验性 WFP 出站守卫默认关闭。\n'
        'Windows 11 验收请核对同一提交和 ZIP SHA-256 的 GitHub Actions 报告。\n'
        '具体能力和限制请阅读随包 README.md。\n'
    )


def stage(target: Path) -> dict:
    target = Path(target)
    if target.exists() and (target.is_symlink() or not target.is_dir() or any(target.iterdir())):
        raise ValueError('Online package staging requires an empty directory')
    files = project_files()
    target.mkdir(parents=True, exist_ok=True)
    hashes = {}
    for name in files:
        data = (ROOT / name).read_bytes()
        if name.lower().endswith('.cmd'):
            data = data.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        destination = target / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    instructions = install_instructions().replace('\n', '\r\n').encode('utf-8')
    (target / 'INSTALL-WINDOWS.txt').write_bytes(instructions)
    metadata = {'schema_version': 1, 'version': offline.__version__, 'platform': 'windows-amd64',
                'kind': 'online-source-bootstrap', 'third_party_binaries_bundled': False,
                'offline_package_manifest_included': False,
                'hash_scope': 'Shipped source bytes; CMD line endings normalized to CRLF. Metadata excludes itself.',
                'files': hashes,
                'generated_files': {'INSTALL-WINDOWS.txt': hashlib.sha256(instructions).hexdigest()}}
    (target / 'release-source.json').write_bytes((json.dumps(metadata, sort_keys=True, indent=2) + '\n').encode('utf-8'))
    return metadata


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output_dir', type=Path)
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    name = f'RuleProxy-Web-{offline.__version__}-windows-x64-online-setup.zip'
    with tempfile.TemporaryDirectory(prefix='ruleproxy-online-') as directory:
        source = Path(directory) / offline.FOLDER
        stage(source)
        offline.write_zip(source, output / name)
    digest = offline.pins.digest(output / name)
    (output / 'SHA256SUMS.txt').write_bytes(f'{digest}  {name}\n'.encode('ascii'))
    print(f'Built {output / name}: SHA-256 {digest}', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
