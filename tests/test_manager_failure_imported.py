"""An interrupted routing change must leave one coherent set of listeners and paths."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from ruleproxy.manager import Manager


class RoutingRollbackTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.m = m = Manager(Path(root.name), 18879)
        self.addCleanup(m.close)
        m.import_yaml("""proxies:
  - {name: A, type: http, server: a.example.org, port: 443}
  - {name: B, type: http, server: b.example.org, port: 443}
""")
        self.card = dict(id="demo", enabled=True, label="Demo", path="C:/Programs/Demo/app.exe", adapter="environment", args=[])
        m.settings["apps"] = [self.card]
        m._windows_backend = Mock()
        m._windows_backend.snapshot.return_value = {"state": "running"}
        m._controller = Mock()
        m.core = Mock(pid=105, poll=Mock(return_value=None))
        self.addCleanup(setattr, m, "core", None)
        for patcher in (patch("ruleproxy.manager.sys.platform", "win32"),
                        patch("ruleproxy.manager.check_listeners"),
                        patch("ruleproxy.windows_proxy_selection.ipv6_available", return_value=False),
                        patch.object(m, "_bind_store_app")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_failed_start_attempts_backend_cleanup_and_stops_failed_core(self):
        m = self.m
        core = m.core
        m.core = None
        m._windows_backend.apply.side_effect = OSError("driver")
        with patch.object(m, "core_path", return_value=Path("unused")), \
                patch.object(m, "_recover_global"), patch.object(m, "protection", return_value={"supported": True}), \
                patch("ruleproxy.manager.subprocess.run", return_value=Mock(returncode=0)), \
                patch("ruleproxy.manager.subprocess.Popen", return_value=core), \
                patch("ruleproxy.windows_core_process.CoreJob"), patch("ruleproxy.manager.stop_process") as stop, \
                patch("ruleproxy.system_proxy.restore"):
            with self.assertRaisesRegex(OSError, "driver"):
                m.start()
            stop.assert_called_once_with(core)
        m._windows_backend.stop.assert_called_once_with()
        self.assertIsNone(m.core)

    def test_deployment_and_save_failures_roll_back_routes_and_settings(self):
        m = self.m
        previous = m.compiled
        with patch.object(m, "_save", side_effect=OSError("storage")):
            with self.assertRaisesRegex(OSError, "storage"):
                m.set_app_node("demo", "B")
        self.assertEqual(m._node_ports, {})
        self.assertIs(m.compiled, previous)
        self.assertNotIn("proxy_node", m.app("demo"))
        payloads = [c.args[2]["payload"] for c in m._controller.call_args_list if c.args[1] == "/configs"]
        self.assertEqual(len(payloads), 2)
        self.assertIn("sub-rules:", payloads[0])
        self.assertEqual(payloads[-1], previous.text)
        last = m._windows_backend.apply.call_args.kwargs.get("routing", {})
        self.assertNotIn("path_ports", last)

    def test_controller_fault_retries_original_or_stops_core(self):
        m = self.m
        m._controller.side_effect = OSError("controller")
        with patch.object(m, "stop") as stop:
            with self.assertRaisesRegex(OSError, "controller"):
                m.set_app_node("demo", "B")
            stop.assert_called_once()
        self.assertNotIn("proxy_node", m.app("demo"))
        self.assertEqual(m._node_ports, {})
