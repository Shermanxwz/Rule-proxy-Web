"""Tests for dual autostart switches, /api/autostart validation, cold-boot --auto-start-core retries, and frontend DOM wiring."""
from __future__ import annotations

import io
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request

from ruleproxy.manager import Manager
from ruleproxy.panel_client import PanelError
from ruleproxy.server import PanelServer, _auto_start_core, _open_running_panel

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class AutostartAPITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.panel_port = free_port()
        self.manager = Manager(
            Path(self.temp.name),
            self.panel_port,
            mixed_port=free_port(),
            controller_port=free_port(),
        )
        self.addCleanup(self.manager.close)
        self.server = PanelServer(self.panel_port, self.manager)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.base = f"http://127.0.0.1:{self.panel_port}"

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def request(self, path: str, body=None, **headers):
        data = None if body is None else json.dumps(body).encode("utf-8")
        req_headers = {"Origin": self.base, **headers}
        if data is not None:
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(self.base + path, data=data, headers=req_headers)
        return urllib.request.urlopen(req, timeout=5)

    def test_autostart_dual_switch_state_and_validation(self):
        token = {"X-RuleProxy-Token": self.manager.token}

        with patch("ruleproxy.autostart.inspect", return_value={"status": "on", "start_core": True}), \
             patch("ruleproxy.autostart.status", return_value="on"):
            with self.request("/api/state") as response:
                payload = json.load(response)
                self.assertEqual(payload["autostart"], "on")
                self.assertTrue(payload["autostart_core"])

        with patch("ruleproxy.autostart.inspect", return_value={"status": "stale", "start_core": True}), \
             patch("ruleproxy.autostart.status", return_value="stale"):
            with self.request("/api/state") as response:
                payload = json.load(response)
                self.assertEqual(payload["autostart"], "stale")
                self.assertFalse(payload["autostart_core"])

        with patch("ruleproxy.autostart.enable") as enable, \
             patch("ruleproxy.autostart.inspect", return_value={"status": "on", "start_core": True}), \
             patch("ruleproxy.autostart.status", return_value="on"):
            with self.request("/api/autostart", {"enabled": True, "start_core": True}, **token) as response:
                payload = json.load(response)
                self.assertEqual(payload["autostart"], "on")
                self.assertTrue(payload["autostart_core"])
        enable.assert_called_once_with(self.manager.directory, self.manager.ports(), start_core=True)

        with patch("ruleproxy.autostart.enable") as enable, \
             patch("ruleproxy.autostart.inspect", return_value={"status": "on", "start_core": False}), \
             patch("ruleproxy.autostart.status", return_value="on"):
            with self.request("/api/autostart", {"enabled": True, "start_core": False}, **token) as response:
                payload = json.load(response)
                self.assertEqual(payload["autostart"], "on")
                self.assertFalse(payload["autostart_core"])
        enable.assert_called_once_with(self.manager.directory, self.manager.ports(), start_core=False)

        with patch("ruleproxy.autostart.disable") as disable, \
             patch("ruleproxy.autostart.inspect", return_value={"status": "off", "start_core": False}), \
             patch("ruleproxy.autostart.status", return_value="off"):
            with self.request("/api/autostart", {"enabled": False, "start_core": False}, **token) as response:
                payload = json.load(response)
                self.assertEqual(payload["autostart"], "off")
                self.assertFalse(payload["autostart_core"])
        disable.assert_called_once_with()

        invalid_payloads = [
            {},
            {"enabled": False, "start_core": True},
            {"enabled": True, "extra": True},
            {"enabled": "true"},
            {"enabled": True, "start_core": "true"},
            {"enabled": 1},
            {"enabled": True, "start_core": 1},
            {"start_core": True},
        ]
        for bad in invalid_payloads:
            with self.subTest(payload=bad), self.assertRaises(urllib.error.HTTPError) as error:
                self.request("/api/autostart", bad, **token)
            self.assertEqual(error.exception.code, 400)


class AutoStartCoreWorkerTests(unittest.TestCase):
    def make_manager(self, *, compiled=True):
        manager = SimpleNamespace(
            compiled=object() if compiled else None,
            core=None,
            quitting=False,
            closed=threading.Event(),
            _autostart_core_cancelled=threading.Event(),
            start=Mock(),
        )
        manager.stop = lambda: manager._autostart_core_cancelled.set()
        manager.begin_quit = lambda: (manager._autostart_core_cancelled.set(), setattr(manager, "quitting", True))
        return manager

    def test_skips_silently_when_no_yaml_imported(self):
        manager = self.make_manager(compiled=False)
        quit_event = threading.Event()
        result = _auto_start_core(manager, quit_event, retry_delays=(0.01, 0.01))
        self.assertFalse(result)
        manager.start.assert_not_called()

    def test_retries_with_backoff_and_succeeds_after_transient_cold_boot_failures(self):
        manager = self.make_manager(compiled=True)
        calls = {"n": 0}

        def flaky_start():
            calls["n"] += 1
            if calls["n"] < 3:
                raise RuntimeError("RuleProxyControl service not ready yet")

        manager.start.side_effect = flaky_start
        quit_event = threading.Event()
        result = _auto_start_core(manager, quit_event, retry_delays=(0.01, 0.01, 0.01))
        self.assertTrue(result)
        self.assertEqual(calls["n"], 3)

    def test_logs_error_and_keeps_panel_alive_when_all_retries_fail(self):
        manager = self.make_manager(compiled=True)
        manager.start.side_effect = ValueError("core unavailable")
        quit_event = threading.Event()
        stderr = io.StringIO()
        with patch("sys.stderr", stderr):
            result = _auto_start_core(manager, quit_event, retry_delays=(0.005, 0.005))
        self.assertFalse(result)
        self.assertEqual(manager.start.call_count, 3)
        self.assertIn("core unavailable", stderr.getvalue())

    def test_manual_stop_immediately_cancels_background_retry(self):
        manager = self.make_manager(compiled=True)
        first_attempt = threading.Event()

        def fail_once():
            first_attempt.set()
            raise OSError("network stack starting")

        manager.start.side_effect = fail_once
        quit_event = threading.Event()
        outcome = {}

        def run():
            outcome["result"] = _auto_start_core(manager, quit_event, retry_delays=(5.0, 5.0))

        worker = threading.Thread(target=run, daemon=True)
        start_time = time.monotonic()
        worker.start()
        self.assertTrue(first_attempt.wait(timeout=2.0))
        manager.stop()
        worker.join(timeout=2.0)
        elapsed = time.monotonic() - start_time
        self.assertFalse(worker.is_alive())
        self.assertLess(elapsed, 1.5)
        self.assertFalse(outcome["result"])
        self.assertEqual(manager.start.call_count, 1)

    def test_quit_immediately_cancels_background_retry(self):
        manager = self.make_manager(compiled=True)
        first_attempt = threading.Event()

        def fail_once():
            first_attempt.set()
            raise ValueError("transient error")

        manager.start.side_effect = fail_once
        quit_event = threading.Event()
        worker = threading.Thread(
            target=_auto_start_core,
            args=(manager, quit_event),
            kwargs={"retry_delays": (5.0, 5.0)},
            daemon=True,
        )
        start_time = time.monotonic()
        worker.start()
        self.assertTrue(first_attempt.wait(timeout=2.0))
        quit_event.set()
        worker.join(timeout=2.0)
        elapsed = time.monotonic() - start_time
        self.assertFalse(worker.is_alive())
        self.assertLess(elapsed, 1.5)
        self.assertEqual(manager.start.call_count, 1)

    def test_open_running_panel_auto_start_core_is_gentle_on_failure(self):
        args = SimpleNamespace(port=8879, start_core=False, auto_start_core=True, no_browser=True)
        state = {"hosted": False, "imported": True, "running": False, "token": "tok"}
        stderr = io.StringIO()
        with patch("ruleproxy.server.post", side_effect=PanelError("boom")) as post_mock, \
             patch("sys.stderr", stderr):
            opened = _open_running_panel(args, "http://127.0.0.1:8879", state)
        self.assertTrue(opened)
        post_mock.assert_called_once_with(8879, "tok", "/api/start")
        self.assertIn("boom", stderr.getvalue())


class FrontendAutostartDualSwitchTests(unittest.TestCase):
    def test_html_contains_dual_switches_and_js_forbids_inner_html(self):
        html = (ROOT / "web/index.html").read_text(encoding="utf-8")
        js = (ROOT / "web/app.js").read_text(encoding="utf-8")
        for marker in (
            'id="autostart-row"',
            'id="autostart-toggle"',
            'id="autostart-detail"',
            'id="autostart-core-row"',
            'id="autostart-core-toggle"',
            'id="autostart-core-detail"',
            "同时自动启动核心",
            "启动核心",
        ):
            self.assertIn(marker, html)
        self.assertNotIn("innerHTML", js)
        self.assertNotIn("insertAdjacentHTML", js)

    def test_node_vm_autostart_dual_switch_rendering_and_events(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js required for frontend VM contract test")
        js_text = (ROOT / "web/app.js").read_text(encoding="utf-8")
        script = r"""
const fs = require('fs');
const vm = require('vm');

function makeClassList() {
  const set = new Set();
  return {
    add: (...cls) => cls.forEach((c) => set.add(c)),
    remove: (...cls) => cls.forEach((c) => set.delete(c)),
    toggle: (c, force) => {
      if (force === undefined) {
        if (set.has(c)) { set.delete(c); return false; }
        set.add(c); return true;
      }
      if (force) set.add(c); else set.delete(c);
      return !!force;
    },
    contains: (c) => set.has(c),
  };
}

function makeEl(id) {
  const listeners = {};
  return {
    id,
    hidden: false,
    disabled: false,
    checked: false,
    open: false,
    value: '',
    textContent: '',
    className: '',
    title: '',
    dataset: {},
    style: {},
    files: [],
    classList: makeClassList(),
    listeners,
    addEventListener(event, fn) { (listeners[event] ||= []).push(fn); },
    setAttribute() {},
    getAttribute() { return ''; },
    removeAttribute() {},
    append() {},
    replaceChildren() {},
    focus() {},
    select() {},
    showModal() {},
    close() {},
    querySelector() { return null; },
    querySelectorAll() { return []; },
  };
}

const elements = new Map();
const getEl = (id) => {
  if (!elements.has(id)) elements.set(id, makeEl(id));
  return elements.get(id);
};

const fetchCalls = [];
let nextState = null;

const sandbox = {
  console,
  URLSearchParams,
  Map,
  Set,
  Promise,
  Date,
  Math,
  JSON,
  Error,
  TypeError,
  Object,
  Array,
  String,
  Number,
  Boolean,
  setTimeout: () => 1,
  clearTimeout: () => {},
  setInterval: () => 1,
  clearInterval: () => {},
  requestAnimationFrame: (fn) => fn(),
  localStorage: { getItem: () => null, setItem: () => {} },
  navigator: { clipboard: { writeText: async () => {} } },
  window: {
    confirm: () => true,
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    addEventListener: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout: () => 1,
    clearTimeout: () => {},
  },
  document: {
    documentElement: makeEl('html'),
    body: makeEl('body'),
    visibilityState: 'visible',
    getElementById: getEl,
    createElement: (tag) => makeEl(tag),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
  },
  fetch: async (url, init = {}) => {
    fetchCalls.push({ url, method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
    return {
      ok: true,
      status: 200,
      json: async () => nextState,
    };
  },
};

function baseState(overrides) {
  return Object.assign({
    token: 'tok',
    platform: 'Windows',
    version: '0.5.12',
    imported: true,
    running: false,
    capture_mode: 'applications',
    windows_network: { dns: { mode: 'Direct' }, ipv6: 'auto', excludes: [] },
    ipv6_available: null,
    uses_system_proxy: false,
    system_proxy_managed: false,
    system_proxy_scope: null,
    effective_capture_mode: null,
    global_fault: false,
    error: '',
    core_path: '',
    runtime_path: '',
    selected_node: 'NodeA',
    nodes: [{ name: 'NodeA', type: 'ss' }],
    node_order: ['NodeA'],
    measurement_id: 'm1',
    webdav: { configured: false },
    primary_group: 'Proxy',
    apps: [],
    available_apps: [],
    apps_scanning: false,
    files_dir: null,
    proxy_url: 'http://127.0.0.1:10809',
    ports: { mixed: 10809, panel: 8879 },
    protection: { supported: true, backend: 'ProxiFyre', detail: 'ok', limitations: [] },
    autostart: 'off',
    autostart_core: false,
    warnings: [],
    hosted: false,
    process_elevated: false,
  }, overrides);
}

nextState = baseState({ autostart: 'off', autostart_core: false });
vm.runInNewContext(process.env.APP_JS, sandbox, { filename: 'web/app.js' });

(async () => {
  await new Promise((r) => setImmediate(r));
  const out = {};

  // 1. off state
  out.off = {
    rowHidden: getEl('autostart-row').hidden,
    coreRowHidden: getEl('autostart-core-row').hidden,
    mainChecked: getEl('autostart-toggle').checked,
    coreChecked: getEl('autostart-core-toggle').checked,
    coreDisabled: getEl('autostart-core-toggle').disabled,
    coreRowDisabledClass: getEl('autostart-core-row').classList.contains('is-disabled'),
    coreDetail: getEl('autostart-core-detail').textContent,
  };

  // 2. toggle main switch ON
  nextState = baseState({ autostart: 'on', autostart_core: false });
  getEl('autostart-toggle').checked = true;
  await getEl('autostart-toggle').listeners.change[0]();
  out.mainOn = {
    lastCall: fetchCalls[fetchCalls.length - 1],
    mainChecked: getEl('autostart-toggle').checked,
    mainDetail: getEl('autostart-detail').textContent,
    coreChecked: getEl('autostart-core-toggle').checked,
    coreDisabled: getEl('autostart-core-toggle').disabled,
    coreDetail: getEl('autostart-core-detail').textContent,
  };

  // 3. toggle sub switch ON
  nextState = baseState({ autostart: 'on', autostart_core: true });
  getEl('autostart-core-toggle').checked = true;
  await getEl('autostart-core-toggle').listeners.change[0]();
  out.coreOn = {
    lastCall: fetchCalls[fetchCalls.length - 1],
    mainChecked: getEl('autostart-toggle').checked,
    mainDetail: getEl('autostart-detail').textContent,
    coreChecked: getEl('autostart-core-toggle').checked,
    coreDisabled: getEl('autostart-core-toggle').disabled,
  };

  // 4. stale state
  nextState = baseState({ autostart: 'stale', autostart_core: false });
  getEl('autostart-core-toggle').checked = false;
  await getEl('autostart-core-toggle').listeners.change[0]();
  out.stale = {
    lastCall: fetchCalls[fetchCalls.length - 1],
    mainChecked: getEl('autostart-toggle').checked,
    mainDetail: getEl('autostart-detail').textContent,
    coreChecked: getEl('autostart-core-toggle').checked,
    coreDisabled: getEl('autostart-core-toggle').disabled,
    coreDetail: getEl('autostart-core-detail').textContent,
  };

  // 5. unsupported state hides both rows
  nextState = baseState({ autostart: 'unsupported', autostart_core: false });
  getEl('autostart-toggle').checked = false;
  await getEl('autostart-toggle').listeners.change[0]();
  out.unsupported = {
    rowHidden: getEl('autostart-row').hidden,
    coreRowHidden: getEl('autostart-core-row').hidden,
  };

  console.log(JSON.stringify(out));
})();
"""
        proc = subprocess.run(
            [node, "-e", script],
            env={"PATH": "/usr/bin:/bin", "APP_JS": js_text},
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
        )
        if proc.returncode != 0:
            self.fail(f"Node.js VM check failed: {proc.stderr}")
        data = json.loads(proc.stdout)

        self.assertFalse(data["off"]["rowHidden"])
        self.assertFalse(data["off"]["coreRowHidden"])
        self.assertFalse(data["off"]["mainChecked"])
        self.assertFalse(data["off"]["coreChecked"])
        self.assertTrue(data["off"]["coreDisabled"])
        self.assertTrue(data["off"]["coreRowDisabledClass"])
        self.assertIn("登录后在后台运行", data["off"]["coreDetail"])

        self.assertEqual(data["mainOn"]["lastCall"]["url"], "/api/autostart")
        self.assertEqual(data["mainOn"]["lastCall"]["body"], {"enabled": True})
        self.assertTrue(data["mainOn"]["mainChecked"])
        self.assertFalse(data["mainOn"]["coreChecked"])
        self.assertFalse(data["mainOn"]["coreDisabled"])
        self.assertIn("也不启动核心", data["mainOn"]["mainDetail"])
        self.assertIn("核心启动失败不会退出面板", data["mainOn"]["coreDetail"])

        self.assertEqual(data["coreOn"]["lastCall"]["url"], "/api/autostart")
        self.assertEqual(data["coreOn"]["lastCall"]["body"], {"enabled": True, "start_core": True})
        self.assertTrue(data["coreOn"]["mainChecked"])
        self.assertTrue(data["coreOn"]["coreChecked"])
        self.assertFalse(data["coreOn"]["coreDisabled"])
        self.assertEqual(data["coreOn"]["mainDetail"], "登录系统后自动启动面板，并在后台自动启动核心（不打开窗口）。")

        self.assertEqual(data["stale"]["lastCall"]["body"], {"enabled": True, "start_core": False})
        self.assertFalse(data["stale"]["mainChecked"])
        self.assertFalse(data["stale"]["coreChecked"])
        self.assertTrue(data["stale"]["coreDisabled"])
        self.assertIn("指向别的位置或端口", data["stale"]["mainDetail"])
        self.assertIn("登录后在后台运行", data["stale"]["coreDetail"])

        self.assertTrue(data["unsupported"]["rowHidden"])
        self.assertTrue(data["unsupported"]["coreRowHidden"])


if __name__ == "__main__":
    unittest.main()
