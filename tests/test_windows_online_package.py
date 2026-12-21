"""Online releases carry the complete pinned bootstrap source, without binaries/state."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location('ruleproxy_online_package_test', ROOT / '.github/build_windows_online_package.py')
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class WindowsOnlinePackageTests(unittest.TestCase):
    def test_only_the_fixed_release_qualification_json_can_enter_the_online_source_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            receipt = root / builder.QUALIFICATION_SOURCE
            receipt.parent.mkdir(parents=True)
            receipt.write_text('{"accepted": false}', encoding='utf-8')
            private = root / 'ruleproxy/private.json'
            private.write_text('{"private": true}', encoding='utf-8')
            for name in builder.EXTRA_SOURCES:
                source = root / name
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text('# bootstrap fixture\n', encoding='utf-8')
            with mock.patch.object(builder, 'ROOT', root):
                with mock.patch.object(builder.offline, 'project_files', return_value=[builder.QUALIFICATION_SOURCE]):
                    self.assertEqual(builder.project_files(), sorted([builder.QUALIFICATION_SOURCE, *builder.EXTRA_SOURCES]))
                with mock.patch.object(builder.offline, 'project_files', return_value=['ruleproxy/private.json']), \
                        self.assertRaises(ValueError):
                    builder.project_files()

    def test_complete_bootstrap_layout_and_exact_source_bytes_without_downloads(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(builder.offline, 'download', side_effect=AssertionError('online packaging must not download')), \
                mock.patch.object(builder.offline, 'stage', side_effect=AssertionError('must not bundle offline assets')):
            target = Path(directory) / 'source'
            metadata = builder.stage(target)
            expected = set(builder.offline.project_files()) | set(builder.EXTRA_SOURCES)
            self.assertEqual(set(metadata['files']), expected)
            self.assertTrue({'ruleproxy/windows_app_family.py', 'ruleproxy/global_runtime.py',
                             'ruleproxy/windows_global_runtime.py', 'ruleproxy/windows_global_guard.py',
                             'ruleproxy/windows_global_dns.py', 'ruleproxy/windows_app_guard.py',
                             'ruleproxy/app_routes.py', 'ruleproxy/windows_gemini.py',
                             'ruleproxy/windows_gemini_native_proxy.py', 'ruleproxy/windows_gemini_preferences.py',
                             'ruleproxy/windows_web_apps.py',
                              'ruleproxy/web_app_leveldb.py',
                              'ruleproxy/launcher.py', 'ruleproxy/manager.py',
                             'ruleproxy/windows_proxy_runtime.py', 'ruleproxy/windows_proxy_policy.py',
                              'ruleproxy/windows_proxy_service.py'} <= expected)
            self.assertTrue(set(builder.WEB_ASSETS) <= expected)
            self.assertEqual({p.relative_to(target).as_posix() for p in target.rglob('*') if p.is_file()},
                             expected | {'INSTALL-WINDOWS.txt', 'release-source.json'})
            for name in expected:
                original = (ROOT / name).read_bytes()
                if name.endswith('.cmd'):
                    original = original.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
                    self.assertNotIn(b'\n', (target / name).read_bytes().replace(b'\r\n', b''))
                self.assertEqual((target / name).read_bytes(), original, name)
                self.assertEqual(hashlib.sha256(original).hexdigest(), metadata['files'][name])
            for name in ('ruleproxy/windows_proxy_burn_manifest.xml', 'ruleproxy/windows_proxy_pins.py',
                         'ruleproxy/windows_runtime_pins.py', 'Setup-Windows.cmd', 'Start-Windows.cmd'):
                self.assertIn(name, expected)
            for key, name in zip(builder.offline.LICENSE_KEYS, builder.offline.BUNDLED_LICENSE_SOURCES):
                self.assertIn(name, expected)
                self.assertEqual(hashlib.sha256((target / name).read_bytes()).hexdigest(),
                                 builder.offline.pins.ASSETS[key]['sha256'])
            # The shipped embedded interpreter runs this exact -I -S entrypoint;
            # verify its import closure without site packages or fetching assets.
            result = subprocess.run([sys.executable, '-I', '-S', '-B', str(target / '.github/build_windows_package.py'), '--help'],
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('--stage-only', result.stdout)

    def test_metadata_and_instructions_state_online_and_incomplete_native_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            metadata = builder.stage(target)
            self.assertEqual(metadata['kind'], 'online-source-bootstrap')
            self.assertIs(metadata['third_party_binaries_bundled'], False)
            self.assertIs(metadata['offline_package_manifest_included'], False)
            self.assertNotIn('commit', metadata)
            self.assertNotIn('timestamp', metadata)
            self.assertEqual(json.loads((target / 'release-source.json').read_text()), metadata)
            instructions = (target / 'INSTALL-WINDOWS.txt').read_bytes()
            self.assertEqual(hashlib.sha256(instructions).hexdigest(), metadata['generated_files']['INSTALL-WINDOWS.txt'])
            text = instructions.decode('utf-8')
            for marker in ('首次安装需要联网', '无需预装全局 Python', 'UAC', '3010', '重启', '自行导入 YAML', 'ProxiFyre 2.11.0', 'DNS 直连 TCP/UDP 53',
                           '固定节点时使用独立资料', '同一提交和 ZIP SHA-256'):
                self.assertIn(marker, text)
            self.assertNotIn("临时记录报文", text)
            self.assertNotIn("开启全机 DNS", text)

    def test_instructions_describe_opt_in_windows_pwa_original_profile_without_migration(self):
        text = builder.install_instructions()
        for marker in ('默认仍以独立资料启动', '添加后可显式开启“使用原应用数据”', '原所属 Profile',
                       '修改互通', '不复制 Cookie、密码或历史数据库', '--app-id=<id>', '--app=<url>',
                       '已有选择不会批量开启', '本工具启动的实例', '清理或资料检查完成', '下次启动生效',
                       '已创建快捷方式跟随保存设置', '已有 Chrome', '原有进程不纳入本工具关闭范围',
                       '关闭共享实例', '同实例的其他 PWA 或普通窗口会一起关闭', '同一浏览器 exe'):
            with self.subTest(marker=marker):
                self.assertIn(marker, text)
        self.assertNotIn('不共用原 PWA 安装', text)
        self.assertNotIn('不提供“使用原应用数据”开关', text)

    def test_source_provider_cannot_smuggle_binaries_yaml_manifest_or_state(self):
        for name in ('web/third-party.exe', 'ruleproxy/driver.dll', 'ruleproxy/driver.sys', 'web/installer.msi',
                     'ruleproxy/private.yaml', 'web/profile.yml', 'package-manifest.json', '.windows-cache/secrets.py',
                     'ruleproxy/licenses/UNREVIEWED-LICENSE', 'web/private.png', 'web/extra.ico',
                     'web/third-party.svg', 'ruleproxy/favicon.ico'):
            with self.subTest(name=name), mock.patch.object(builder.offline, 'project_files', return_value=[name]), \
                    self.assertRaises(ValueError):
                builder.project_files()
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / 'private.yaml').write_text('private configuration')
            with self.assertRaisesRegex(ValueError, 'empty directory'):
                builder.stage(target)
            self.assertEqual((target / 'private.yaml').read_text(), 'private configuration')

    def test_two_builds_have_identical_zip_hashes_and_fixed_archive_metadata(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch('builtins.print'):
            first, second = Path(directory) / 'first', Path(directory) / 'second'
            self.assertEqual(builder.main([str(first)]), 0)
            self.assertEqual(builder.main([str(second)]), 0)
            name = f'RuleProxy-Web-{builder.offline.__version__}-windows-x64-online-setup.zip'
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
            checksum, checksum_name = (first / 'SHA256SUMS.txt').read_text().split()
            self.assertEqual(checksum_name, name)
            self.assertEqual(hashlib.sha256((first / name).read_bytes()).hexdigest(), checksum)
            with zipfile.ZipFile(first / name) as archive:
                for entry in archive.infolist():
                    self.assertTrue(entry.filename.startswith('RuleProxy-Web/'))
                    self.assertEqual(entry.date_time, (1980, 1, 1, 0, 0, 0))
                    self.assertEqual(entry.external_attr >> 16, 0o100644)
                    self.assertNotIn('.windows-cache', entry.filename)
                    self.assertFalse(entry.filename.lower().endswith(('.exe', '.msi', '.dll', '.sys', '.pyd', '.yaml', '.yml')))
                    self.assertNotEqual(Path(entry.filename).name, 'package-manifest.json')


if __name__ == '__main__':
    unittest.main()
