"""Per-card routing without version, process or profile assumptions."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from ruleproxy.app_routes import launch_record, reserve_ports
from ruleproxy.config import compile_config
from ruleproxy.manager import Manager
from ruleproxy.windows_proxy_selection import routing_options

SOURCE = """proxies:
  - {name: Alpha, type: http, server: a.example.org, port: 443}
  - {name: 'B, Net', type: http, server: b.example.org, port: 443}
rules:
  - DOMAIN,deny.invalid,REJECT
  - MATCH,Alpha
"""


class CardRoutingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.m = Manager(self.root / "data", 18879)
        self.addCleanup(self.m.close)
        self.m.import_yaml(SOURCE)
        self.m.available_apps = Mock(return_value=([], False))
        self.m.protection = Mock(return_value={"supported": True})
        self.m.autostart_status = Mock(return_value="off")
        self.m.files_dir = Mock(return_value="")
        self.app = dict(id="demo", path=str(self.root / "Editor.exe"), label="Editor",
                        adapter="environment", enabled=True, args=[])
        self.m.settings["apps"] = [self.app]

    def test_pins_are_local_persisted_and_independent_of_primary(self):
        m = self.m
        for mode in ("applications", "global"):
            m.set_capture_mode(mode)
            m.set_app_node("demo", "B, Net")
            self.assertEqual(m.state()["apps"][0]["effective_node"], "B, Net")
            self.assertEqual(m.compiled.selected_node, "Alpha")
            self.assertEqual(m.source, SOURCE)
            m.select_node("B, Net")
            m.select_node("Alpha")
            m.settings["apps"] = []
            m._restore_settings()
            self.assertEqual(m.app("demo")["proxy_node"], "B, Net")
            m.set_app_node("demo", None)
            self.assertNotIn("proxy_node", m.app("demo"))
            self.assertEqual(m.state()["apps"][0]["effective_node"], "Alpha")

    def test_live_pin_rolls_back_listener_and_card_on_save_failure(self):
        m = self.m
        original = m.compiled
        m.core = Mock(pid=321, poll=Mock(return_value=None))
        self.addCleanup(setattr, m, "core", None)
        with m.lock, patch.object(m, "_validate_windows_policy"), patch.object(m, "_sync_windows_policy"), \
                patch.object(m, "_load_routes") as reload, patch.object(m, "_save", side_effect=OSError("storage")):
            with self.assertRaisesRegex(OSError, "storage"):
                m.set_app_node("demo", "B, Net")
            self.assertEqual(reload.call_count, 2)
            self.assertIn("B, Net", reload.call_args_list[0].args[1])
            reload.assert_called_with(original, {})
            self.assertEqual(m._node_ports, {})
            self.assertNotIn("proxy_node", m.app("demo"))

    def test_removed_node_never_silently_follows(self):
        self.m.set_app_node("demo", "B, Net")
        self.m.import_yaml(SOURCE.replace("B, Net", "changed"))
        self.assertTrue(self.m.state()["apps"][0]["node_missing"])
        for invalid in ("DIRECT", "", "old", "B, Net", 42, True, {}):
            with self.assertRaises(ValueError):
                self.m.set_app_node("demo", invalid)
        self.m.set_app_node("demo", None)
        self.assertFalse(self.m.state()["apps"][0]["node_missing"])

    def test_port_plan_shares_a_listener_only_for_equal_pins(self):
        cards = [dict(self.app, proxy_node=n) for n in ("Alpha", "Alpha", "B, Net")]
        ports = reserve_ports(cards, {"Alpha": 51000}, [10809, 19097])
        self.assertEqual(ports["Alpha"], 51000)
        self.assertNotIn(ports["B, Net"], [51000, 10809, 19097])
        cards[-1]["enabled"] = False
        self.assertEqual(reserve_ports(cards, ports, []), {"Alpha": 51000})

    def test_compilation_cannot_inject_rule_targets_or_drop_rejects(self):
        for mode in ("global", "applications"):
            cfg = compile_config(SOURCE, secret="test", capture_mode=mode,
                                 node_ports={"B, Net": 15001, "missing": 15002}).config
            route = cfg["listeners"][1]["rule"]
            self.assertEqual(cfg["sub-rules"][route], ["DOMAIN,deny.invalid,REJECT", "MATCH," + route])
            self.assertEqual(cfg["sub-rules"][cfg["listeners"][2]["rule"]], ["MATCH,REJECT"])
            self.assertEqual(next(g["proxies"] for g in cfg["proxy-groups"] if g["name"] == route), ["B, Net"])
            self.assertTrue(all(l["listen"] == "127.0.0.1" for l in cfg["listeners"]))
        for ports in ({"Alpha": 10809}, {"Alpha": 19097}, {"Alpha": True}, {"Alpha": 15000, "B, Net": 15000}):
            with self.assertRaises(ValueError):
                compile_config(SOURCE, secret="test", node_ports=ports)

    def test_distinct_card_profiles_for_a_shared_web_executable(self):
        entry = dict(self.app, adapter="chromium", web_app={"start_url": "https://example.org/"},
                     use_original_data=True)
        self.assertIs(launch_record(entry), entry)
        pinned = dict(entry, proxy_node="Alpha")
        self.assertFalse(launch_record(pinned)["use_original_data"])
        self.assertTrue(pinned["use_original_data"])
        self.assertFalse(entry.get("proxy_node"))

    def test_native_and_pwa_share_scope_but_never_choose_by_list_order(self):
        m = self.m
        path = r"C:\Programs\Example\browser.exe"
        main = dict(self.app, path=path, proxy_node="Alpha")
        web = dict(main, id="pwa", proxy_node="B, Net", web_app={"app_id": "example"})
        m._node_ports = {"Alpha": 13001, "B, Net": 13002}
        m.core = Mock(pid=321, poll=Mock(return_value=None))
        self.addCleanup(setattr, m, "core", None)
        m.settings["windows_network"] = {"ipv6": "ipv4"}
        with m.lock, patch("ruleproxy.manager.sys.platform", "win32"), patch.object(m, "_bind_store_app"), \
                patch.object(m, "_sync_windows_policy"):
            for mode in ("applications", "global"):
                m.settings["capture_mode"] = mode
                for cards in ([main, web], [web, main]):
                    m.settings["apps"] = cards
                    m._selected_windows_paths()
                    routing = routing_options(m, live=True)
                    self.assertEqual(routing["path_ports"], {path: 13001})
                with patch.object(m, "_plan_ports", return_value=m._node_ports), patch.object(m, "_load_routes"):
                    m.set_windows_scope("demo", "children")
                    m.set_windows_scope("pwa", "directory")
                self.assertEqual([a["effective_scope"] for a in m.state()["apps"]], ["directory"] * 2)
                m._selected_windows_paths()
                self.assertEqual(routing_options(m, live=True)["scopes"], {path: "directory"})
                web["enabled"] = False
                m._selected_windows_paths()
                self.assertEqual(routing_options(m, live=True)["scopes"], {path: "directory"})
                web["enabled"] = True
                self.assertEqual(m.app("demo")["proxy_node"], "Alpha")
                self.assertEqual(m.app("pwa")["proxy_node"], "B, Net")

    def test_directory_collision_rejected_before_saving_while_core_is_off(self):
        m = self.m
        m.settings["apps"] = [
            dict(self.app, id="one", path=r"C:\Apps\Suite\One.exe", windows_scope="directory"),
            dict(self.app, id="two", path=r"C:\Apps\Suite\Two.exe", windows_scope="directory"),
        ]
        with patch("ruleproxy.manager.sys.platform", "win32"), patch.object(m, "_bind_store_app"), \
                patch.object(m, "_plan_ports", side_effect=AssertionError("must not allocate live ports")):
            with self.assertRaisesRegex(RuntimeError, "相同路径|重叠"):
                m.set_app_node("two", "B, Net")
            self.assertNotIn("proxy_node", m.app("two"))
            m.set_windows_scope("two", "exact")
            m.set_app_node("two", "B, Net")
            self.assertEqual(m.app("two")["proxy_node"], "B, Net")
            self.assertEqual(m._node_ports, {})

    def test_settings_upgrade_keeps_ipv6_and_profiles_only(self):
        old = {"windows_app_guard": True, "windows_network": {"dns": {"mode": "Proxy"},
               "ipv6": "dual", "excludes": ["retired.exe"]}, "apps": [self.app]}
        (self.m.directory / "settings.json").write_text(json.dumps(old))
        self.m.settings["apps"] = []
        self.m._restore_settings()
        self.assertNotIn("windows_app_guard", self.m.settings)
        self.assertEqual(self.m.settings["windows_network"],
                         {"ipv6": "dual", "dns": {"mode": "Direct"}, "excludes": []})
        self.assertEqual(self.m.app("demo")["label"], "Editor")
