"""Safety and discovery checks for movable Windows application installations."""
import os
from pathlib import Path, PureWindowsPath
import socket
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from ruleproxy import windows_proxy_selection as selection
from ruleproxy.windows_proxy_policy import ProxyError
from ruleproxy.windows_proxy_service import _verify_tree, verify_selected_paths


class SelectionTests(unittest.TestCase):
    def test_versioned_update_is_numeric_exact_stays_pinned_and_missing_fails(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd().parent) as path:
            root = Path(path)
            old = root / "app-1.9" / "Gemini.exe"
            current = root / "app-1.10" / "Gemini.exe"
            for file in (old, current, root / "app-misc" / "Gemini.exe"):
                file.parent.mkdir()
                file.touch()
            self.assertEqual(selection.current_image(str(old), None), str(current))
            old.unlink()
            self.assertEqual(selection.current_image(str(old), "exact"), str(old))
            for scope in ("directory", "children"):
                self.assertEqual(selection.current_image(str(old), scope), str(current))
            current.unlink()
            with self.assertRaises(ValueError):
                selection.current_image(str(old), None)

    def test_ordinary_selection_rejects_remote_names_before_reading_any_metadata(self):
        inputs = [PureWindowsPath(name) for name in (
            r"\\host.example.org\share\app.exe", r"\\?\C:\Tools\Program.exe",
            r"C:\Apps\..\Program.exe", r"D:\Apps\Other.exe:stream")]
        with patch.object(selection, "os", SimpleNamespace(name="nt")), patch.object(selection, "_plain") as read, \
                patch.object(selection.ctypes, "WinDLL", create=True) as library:
            for path in inputs:
                with self.subTest(path=path), self.assertRaisesRegex(ValueError, "本地磁盘"):
                    selection.check_image_path(path)
            library.assert_not_called()
            library.return_value.GetDriveTypeW.return_value = 4
            with self.assertRaisesRegex(ValueError, "固定本地磁盘"):
                selection.check_image_path(PureWindowsPath(r"Z:\Example\app.exe"))
            read.assert_not_called()

    def test_reject_unanchored_broad_or_custom_pattern_before_opening_files(self):
        for value in (r"C:\**", r"D:\Other\**", r"C:\Apps\Example\**\*.exe", r"C:\Apps\Example\..\**",
                      r"?:\Apps\Example\Main.exe", r"C:*\Apps\Example\*.exe", r"C:*\Apps\Example\Other.exe"):
            with self.subTest(pattern=value), self.assertRaisesRegex(ProxyError, "锚定"):
                verify_selected_paths([r"C:\Apps\Example\Main.exe"], {"proxies": [{"appNames": [value]}]})

    def test_custom_profile_or_ancestor_is_never_a_directory_or_inheritance_anchor(self):
        home = r"d:\relocated\profiles\sample"
        with patch("ruleproxy.windows_proxy_service._registered_profile_roots", return_value={home}):
            for folder in (r"D:\Relocated\Profiles", r"D:\Relocated\Profiles\Sample"):
                entry = folder + r"\Gemini.exe"
                for rule in ({"appNames": [folder + r"\**"]}, {"appNames": [entry], "includeChildren": True}):
                    with self.subTest(rule=rule), self.assertRaisesRegex(ProxyError, "用户根目录"):
                        verify_selected_paths([entry], {"proxies": [rule]})

    def test_service_cannot_bind_an_unselected_or_recursive_inheritance_entry(self):
        entry = r"C:\Apps\Example\Main.exe"
        for value in (r"C:\Apps\Example\Other.exe", r"C:\Apps\Example\**"):
            with self.subTest(value=value), self.assertRaisesRegex(ProxyError, "入口"):
                verify_selected_paths([entry], {"proxies": [{"appNames": [value], "includeChildren": True}]})

    def test_tree_budget_shell_and_reparse_escape(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            folder = root / "Application"
            folder.mkdir()
            shell = folder / "pwsh.exe"
            shell.touch()
            with self.assertRaisesRegex(ProxyError, "上限"):
                _verify_tree(folder, [0], time.monotonic() + 10)
            with self.assertRaisesRegex(ProxyError, "终端"):
                _verify_tree(folder, [100], time.monotonic() + 10)
            shell.unlink()
            other = root / "Other"
            other.mkdir()
            (other / "Main.exe").touch()
            alias = folder / "app-3"
            if os.name == "nt":
                subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(other)],
                               check=True, capture_output=True)
            else:
                alias.symlink_to(other, target_is_directory=True)
            with self.assertRaisesRegex(ProxyError, "重解析"):
                _verify_tree(folder, [100], time.monotonic() + 10)
            with self.assertRaisesRegex(ValueError, "重解析"):
                selection.check_image_path(alias / "Main.exe")

    def test_auto_family_requires_route_and_real_node_result(self):
        node = {"name": "A/B"}
        compiled = SimpleNamespace(config={"proxies": [node]}, selected_node=node["name"])
        route = MagicMock()
        route.return_value.__enter__.return_value.getsockname.return_value = ("2001:db8::1", 50000)
        controller = Mock(return_value={"delay": 55})
        with patch.object(socket, "has_ipv6", True), patch.object(socket, "socket", route):
            self.assertTrue(selection.ipv6_available(compiled, controller))
            self.assertIn("/proxies/A%2FB/delay?", controller.call_args.args[1])
            route.return_value.__enter__.return_value.connect.assert_called_once_with(("2606:4700:4700::1111", 443))
            self.assertIn("https%3A%2F%2F%5B2606%3A4700%3A4700%3A%3A1111%5D%2Fcdn-cgi%2Ftrace",
                          controller.call_args.args[1])
            for value in ({}, {"delay": False}, {"delay": 0}, None):
                controller.return_value = value
                self.assertFalse(selection.ipv6_available(compiled, controller))
            controller.reset_mock()
            route.side_effect = OSError()
            self.assertFalse(selection.ipv6_available(compiled, controller))
            controller.assert_not_called()
            node["ipv6"] = False
            route.reset_mock()
            self.assertFalse(selection.ipv6_available(compiled, controller))
            route.assert_not_called()

    def test_shared_image_scopes_cannot_be_silently_overridden_by_helpers_or_pwas(self):
        image = r"C:\Apps\Suite\Gemini.exe"
        editor = {"enabled": True, "path": r"C:\Apps\Editor\main.exe", "related_paths": [image]}
        first = {"enabled": True, "path": image}
        second = {"enabled": True, "path": image.lower(), "windows_scope": "children"}
        manager = SimpleNamespace(settings={"apps": [editor]})
        self.assertEqual(selection.routing_options(manager, live=False)["scopes"], {image: "exact"})
        for records in ([editor, first], [first, editor]):
            manager.settings["apps"] = records
            self.assertNotIn("scopes", selection.routing_options(manager, live=False))
        manager.settings["apps"] = [first, second]
        self.assertEqual(selection.routing_options(manager, live=False)["scopes"], {image.lower(): "children"})
        first["windows_scope"] = "exact"
        with self.assertRaisesRegex(ValueError, "同一程序"):
            selection.routing_options(manager, live=False)

    def test_auto_probe_per_node_and_process_manual_policy_never_probes(self):
        manager = SimpleNamespace(settings={"apps": []}, core=SimpleNamespace(pid=75),
                                  compiled=SimpleNamespace(selected_node="A"), _controller=Mock())
        with patch.object(selection, "ipv6_available", side_effect=[True, False, True]) as probe:
            self.assertEqual(selection.routing_options(manager, live=False), {})
            self.assertTrue(selection.routing_options(manager, live=True)["ipv6_available"])
            self.assertTrue(selection.routing_options(manager, live=True)["ipv6_available"])
            manager.compiled.selected_node = "B"
            self.assertFalse(selection.routing_options(manager, live=True)["ipv6_available"])
            manager.core.pid += 1
            self.assertTrue(selection.routing_options(manager, live=True)["ipv6_available"])
            for mode in ("dual", "ipv4"):
                manager.settings["windows_network"] = {"ipv6": mode}
                self.assertNotIn("ipv6_available", selection.routing_options(manager, live=True))
            self.assertEqual(probe.call_count, 3)
