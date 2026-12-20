"""Offline regressions for isolated node download/upload peak speedtest and panel UI."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import select
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request

from ruleproxy import config, server, speedtest
from ruleproxy.manager import Manager


ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")

SAMPLE_YAML = """proxies:
  - name: NodeA
    type: socks5
    server: 1.1.1.1
    port: 1080
  - name: NodeB
    type: socks5
    server: 8.8.8.8
    port: 1080
rules:
  - MATCH,NodeA
"""


class _TargetServer:
    """Local HTTP target mimicking Cloudflare /__down and /__up endpoints."""

    def __init__(self) -> None:
        self.head_count = 0
        self.uploaded_bytes = 0
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_):
                pass

            def do_HEAD(self):
                owner.head_count += 1
                time.sleep(.03)
                self.send_response(204 if self.path == "/generate_204" else 404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                if self.path.startswith("/__down"):
                    payload = b"x" * (65536 * 6)  # 384 KiB
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    for offset in range(0, len(payload), 32768):
                        self.wfile.write(payload[offset:offset + 32768])
                        self.wfile.flush()
                        time.sleep(0.02)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def do_POST(self):
                if self.path == "/__up":
                    total = 0
                    if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                        while True:
                            line = self.rfile.readline()
                            if not line:
                                break
                            size = int(line.strip().split(b";", 1)[0], 16)
                            if size == 0:
                                self.rfile.readline()
                                break
                            remaining = size
                            while remaining:
                                chunk = self.rfile.read(remaining)
                                if not chunk:
                                    break
                                total += len(chunk)
                                remaining -= len(chunk)
                            self.rfile.readline()
                    else:
                        length = int(self.headers.get("Content-Length", "0"))
                        total = len(self.rfile.read(length))
                    owner.uploaded_bytes += total
                    body = b"ok"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class _AuthConnectProxy:
    """Minimal HTTP CONNECT proxy enforcing Proxy-Authorization Basic auth."""

    def __init__(self, expected_auth: tuple[str, str]) -> None:
        user, pwd = expected_auth
        self.expected_header = "Basic " + base64.b64encode(f"{user}:{pwd}".encode()).decode("ascii")
        self.connect_count = 0
        self.captured = None
        self.requests = []
        self.rejected_count = 0
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_CONNECT(self):
                if self.headers.get("Proxy-Authorization") != proxy.expected_header:
                    proxy.rejected_count += 1
                    self.send_response(407)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                proxy.connect_count += 1
                if proxy.captured is not None:
                    # Record the actual destination; never dial fixture names.
                    proxy.captured.append(self.path)
                    self.send_response(200, "Connection Established")
                    self.end_headers()
                    self.connection.settimeout(2)
                    try:
                        packet = self.connection.recv(8192)
                        if self.path == "192.0.2.47:80" and packet.startswith(b"GET /card/"):
                            target = packet.split(b" ", 2)[1]
                            proxy.requests.append(target.decode("ascii"))
                            page = b"<title>Card</title><p>" + target + b"</p>"
                            self.connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                                b"Connection: close\r\nContent-Length: %d\r\n\r\n" % len(page) + page)
                    except OSError:
                        pass
                    return
                host, port_s = self.path.rsplit(":", 1)
                upstream = socket.create_connection((host, int(port_s)), timeout=5)
                self.send_response(200, "Connection Established")
                self.end_headers()
                client_sock = self.connection
                try:
                    while True:
                        readable, _, _ = select.select([client_sock, upstream], [], [], 5.0)
                        if not readable:
                            break
                        for src in readable:
                            dst = upstream if src is client_sock else client_sock
                            data = src.recv(65536)
                            if not data:
                                return
                            dst.sendall(data)
                except OSError:
                    pass
                finally:
                    upstream.close()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class SpeedtestConfigTests(unittest.TestCase):
    def test_compile_without_probe_keeps_single_listener_and_unchanged_groups(self):
        compiled = config.compile_config(SAMPLE_YAML, secret="sec")
        self.assertEqual(len(compiled.config["listeners"]), 1)
        self.assertEqual(compiled.config["listeners"][0]["name"], config.APP_LISTENER)
        self.assertEqual([g["name"] for g in compiled.config["proxy-groups"]], [config.APP_GROUP])

    def test_compile_with_probe_adds_isolated_authenticated_listener_and_hidden_group(self):
        compiled = config.compile_config(
            SAMPLE_YAML,
            secret="sec",
            mixed_port=10809,
            controller_port=19097,
            probe_port=24567,
            probe_auth=("rpprobe", "token123"),
        )
        listeners = compiled.config["listeners"]
        self.assertEqual(len(listeners), 2)
        self.assertEqual(listeners[0]["name"], config.APP_LISTENER)
        self.assertEqual(listeners[1], {
            "name": config.SPEEDTEST_LISTENER,
            "type": "http",
            "listen": "127.0.0.1",
            "port": 24567,
            "proxy": config.SPEEDTEST_GROUP,
            "users": [{"username": "rpprobe", "password": "token123"}],
        })
        groups = compiled.config["proxy-groups"]
        self.assertEqual(groups[-1]["name"], config.APP_GROUP)
        self.assertEqual(groups[-2]["name"], config.SPEEDTEST_GROUP)
        self.assertTrue(groups[-2]["hidden"])
        self.assertEqual(groups[-2]["proxies"], ["NodeA", "NodeB"])
        self.assertEqual(compiled.config["rules"], [f"MATCH,{config.APP_GROUP}"])

    def test_compile_rejects_invalid_probe_settings_and_reserved_name(self):
        with self.assertRaises(ValueError):
            config.compile_config(SAMPLE_YAML, secret="sec", probe_port=10809, probe_auth=("u", "p"))
        with self.assertRaises(ValueError):
            config.compile_config(SAMPLE_YAML, secret="sec", probe_port=24567, probe_auth=None)
        with self.assertRaises(ValueError):
            config.compile_config(SAMPLE_YAML, secret="sec", probe_port=24567, probe_auth=("u:bad", "p"))
        with self.assertRaises(ValueError):
            config.compile_config(SAMPLE_YAML, secret="sec", probe_auth=("u", "p"))
        colliding = SAMPLE_YAML.replace("NodeA", config.SPEEDTEST_GROUP)
        with self.assertRaises(ValueError):
            config.compile_config(colliding, secret="sec")


class PeakSpeedEngineTests(unittest.TestCase):
    def test_peak_meter_sliding_window_computes_accurate_peak(self):
        meter = speedtest._PeakMeter()
        meter.mark_start(10.0)
        # Warmup 0.0..0.25: 1 MB/s (8 Mbps)
        meter.record(250_000, 10.25)
        # Burst 0.25..0.75 (0.5s): 10 MB -> 160.0 Mbps peak!
        meter.record(5_000_000, 10.50)
        meter.record(5_000_000, 10.75)
        # Tail 0.75..1.25: 1 MB -> 16 Mbps
        meter.record(1_000_000, 11.25)
        self.assertEqual(meter.peak_mbps(window=0.5, warmup=0.25), 160.0)

    def test_download_and_upload_through_authenticated_local_proxy(self):
        auth = ("rpprobe", "secret-xyz")
        target = _TargetServer()
        self.addCleanup(target.close)
        proxy = _AuthConnectProxy(auth)
        self.addCleanup(proxy.close)

        result = speedtest.run_speedtest(
            proxy.port,
            auth,
            host="127.0.0.1",
            port=target.port,
            streams=2,
            duration=0.4,
            timeout=5.0,
            use_tls=False,
        )
        self.assertTrue(result["reachable"])
        self.assertIsNotNone(result["download_peak_mbps"])
        self.assertGreater(result["download_peak_mbps"], 0.0)
        self.assertIsNotNone(result["upload_peak_mbps"])
        self.assertGreater(result["upload_peak_mbps"], 0.0)
        self.assertGreater(result["download_bytes"], 0)
        self.assertGreater(result["upload_bytes"], 0)
        self.assertEqual(proxy.rejected_count, 0)
        self.assertEqual(proxy.connect_count, 4)  # 2 down + 2 up

    def test_wrong_proxy_auth_fails_cleanly_without_exception(self):
        target = _TargetServer()
        self.addCleanup(target.close)
        proxy = _AuthConnectProxy(("rpprobe", "right"))
        self.addCleanup(proxy.close)
        result = speedtest.run_speedtest(
            proxy.port,
            ("rpprobe", "wrong"),
            host="127.0.0.1",
            port=target.port,
            streams=1,
            duration=0.3,
            timeout=3.0,
            use_tls=False,
        )
        self.assertFalse(result["reachable"])
        self.assertIsNone(result["download_peak_mbps"])
        self.assertIsNone(result["upload_peak_mbps"])
        self.assertGreaterEqual(proxy.rejected_count, 2)


class ManagerAndServerSpeedtestTests(unittest.TestCase):
    def test_speedtest_node_switches_only_speedtest_group_not_primary(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mgr = Manager(Path(tmp.name), 18879, mixed_port=18809, controller_port=19897)
        self.addCleanup(mgr.close)
        mgr.import_yaml(SAMPLE_YAML)
        mgr.core = Mock(pid=777, poll=Mock(return_value=None))
        mgr._speedtest_port = 24567
        mgr._speedtest_auth = ("rpprobe", "tok")
        controller_calls = []

        def fake_controller(method, path, data=None, *, timeout=2):
            controller_calls.append((method, path, data))
            if method == "GET" and "/delay" in path:
                return {"delay": 64}
            return None

        fake_speed = {
            "reachable": True,
            "download_peak_mbps": 128.5,
            "upload_peak_mbps": 74.2,
            "download_avg_mbps": 102.0,
            "upload_avg_mbps": 61.5,
            "download_bytes": 10_000_000,
            "upload_bytes": 5_000_000,
        }
        with patch.object(mgr, "_controller", side_effect=fake_controller), \
                patch("ruleproxy.speedtest.run_speedtest", return_value=fake_speed) as runner:
            result = mgr.speedtest_node("NodeB")

        runner.assert_called_once_with(24567, ("rpprobe", "tok"))
        self.assertEqual(result["name"], "NodeB")
        self.assertTrue(result["reachable"])
        self.assertEqual(result["delay"], 64)
        self.assertEqual(result["download_peak_mbps"], 128.5)
        self.assertEqual(result["upload_peak_mbps"], 74.2)
        # Active selected node must NOT be touched!
        self.assertEqual(mgr.settings["selected_node"], "NodeA")
        put_paths = [p for m, p, _ in controller_calls if m == "PUT"]
        self.assertEqual(put_paths, [f"/proxies/{config.SPEEDTEST_GROUP}"])
        self.assertNotIn(f"/proxies/{config.APP_GROUP}", put_paths)

        # Unreachable node short-circuits without running bandwidth test.
        runner.reset_mock()
        with patch.object(mgr, "test_node", return_value={"name": "NodeB", "reachable": False, "delay": None}):
            failed = mgr.speedtest_node("NodeB")
        self.assertFalse(failed["reachable"])
        self.assertIsNone(failed["download_peak_mbps"])
        runner.assert_not_called()

        # Invalid node rejected cleanly.
        with self.assertRaises(ValueError):
            mgr.speedtest_node("DIRECT")
        mgr.core = None

    def test_server_speedtest_endpoint_requires_token_and_exact_name_field(self):
        stub = Mock()
        stub.token = "tok123"
        stub.speedtest_node.return_value = {
            "name": "NodeA", "reachable": True, "delay": 55,
            "download_peak_mbps": 99.5, "upload_peak_mbps": 44.1,
        }
        srv = server.PanelServer(0, stub)
        self.addCleanup(srv.server_close)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(srv.shutdown)

        def post(payload, with_token=True):
            headers = {"Content-Type": "application/json"}
            if with_token:
                headers["X-RuleProxy-Token"] = "tok123"
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/node-speedtest",
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers=headers,
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.load(resp)

        with self.assertRaises(urllib.error.HTTPError) as unauth:
            post({"name": "NodeA"}, with_token=False)
        self.assertEqual(unauth.exception.code, 403)

        with self.assertRaises(urllib.error.HTTPError) as extra:
            post({"name": "NodeA", "url": "http://127.0.0.1/"})
        self.assertEqual(extra.exception.code, 400)

        status, body = post({"name": "NodeA"})
        self.assertEqual(status, 200)
        self.assertEqual(body["download_peak_mbps"], 99.5)
        self.assertEqual(body["upload_peak_mbps"], 44.1)
        stub.speedtest_node.assert_called_once_with("NodeA")


@unittest.skipUnless(NODE, "Node.js is required for UI event execution")
class NodeSpeedtestUITests(unittest.TestCase):
    def test_node_speedtest_buttons_metrics_and_batch_run(self):
        source = (ROOT / "web/app.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", source)
        self.assertNotIn("insertAdjacentHTML", source)
        script = f"""
const assert = require('node:assert/strict');
const vm = require('node:vm');
const flush = () => new Promise(resolve => setImmediate(resolve));
const SOURCE = {json.dumps(source)};

class Element {{
  constructor(tag, document) {{
    this.tagName = tag; this.document = document; this.children = [];
    this.parentElement = null; this.dataset = {{}}; this.attributes = {{}};
    this.className = ''; this.value = ''; this.checked = false;
    this.disabled = false; this.hidden = false; this.title = ''; this.events = {{}};
    this.classList = {{
      contains: name => this.className.split(/\\s+/).includes(name),
      toggle: (name, enabled) => {{
        const names = new Set(this.className.split(/\\s+/).filter(Boolean));
        enabled ? names.add(name) : names.delete(name);
        this.className = [...names].join(' ');
      }},
    }};
  }}
  get textContent() {{ return (this.text || '') + this.children.map(c => c.textContent).join(''); }}
  set textContent(value) {{ this.replaceChildren(); this.text = String(value); }}
  append(...children) {{ for (const child of children) {{ child.parentElement = this; this.children.push(child); }} }}
  replaceChildren(...children) {{ this.children.forEach(c => {{ c.parentElement = null; }}); this.children = []; this.text = ''; this.append(...children); }}
  setAttribute(name, value) {{ this.attributes[name] = String(value); }}
  matches(selector) {{
    if (selector.startsWith('.')) return this.classList.contains(selector.slice(1));
    return selector === this.tagName;
  }}
  querySelectorAll(selector) {{
    const out = [];
    const visit = p => p.children.forEach(c => {{ out.push(c); visit(c); }});
    visit(this);
    return out.filter(n => selector.split(',').some(part => n.matches(part.trim())));
  }}
  querySelector(selector) {{ return this.querySelectorAll(selector)[0] || null; }}
  addEventListener(type, cb) {{ (this.events[type] ||= []).push(cb); }}
  dispatch(type) {{ for (const cb of this.events[type] || []) cb({{type, target: this}}); }}
}}

(async () => {{
  const document = {{ hidden: false, ids: new Map() }};
  document.body = new Element('body', document);
  document.activeElement = document.body;
  document.createElement = tag => new Element(tag, document);
  document.getElementById = id => {{
    if (!document.ids.has(id)) {{
      const el = document.createElement('div');
      document.ids.set(id, el); document.body.append(el);
    }}
    return document.ids.get(id);
  }};
  document.querySelectorAll = sel => document.body.querySelectorAll(sel);

  const calls = [];
  const state = {{
    platform: 'Windows', token: 'tok', running: true, imported: true,
    capture_mode: 'applications', protection: {{ supported: true }},
    selected_node: 'NodeA',
    nodes: [{{ name: 'NodeA', type: 'vless' }}, {{ name: 'NodeB', type: 'trojan' }}],
    apps: [], available_apps: [],
  }};
  const context = {{
    document,
    CSS: {{ escape: v => String(v) }},
    window: {{ setInterval: () => 1, setTimeout: () => 1 }},
    fetch: async (url, opts = {{}}) => {{
      const body = opts.body ? JSON.parse(opts.body) : undefined;
      calls.push({{ url, method: opts.method || 'GET', body }});
      if (url === '/api/state') return {{ ok: true, status: 200, json: async () => structuredClone(state) }};
      if (url === '/api/node-speedtest') {{
        const speed = body.name === 'NodeA'
          ? {{ name: 'NodeA', reachable: true, delay: 82, download_peak_mbps: 118.4, upload_peak_mbps: 64.2 }}
          : {{ name: 'NodeB', reachable: true, delay: 145, download_peak_mbps: 185.0, upload_peak_mbps: 31.7 }};
        return {{ ok: true, status: 200, json: async () => speed }};
      }}
      throw new Error('unexpected url: ' + url);
    }},
  }};

  vm.runInNewContext(SOURCE, context);
  await flush();

  const batchBtn = document.getElementById('speedtest-nodes-button');
  assert.equal(batchBtn.textContent, '一键测速');
  assert.equal(batchBtn.disabled, false);

  // Single-node speedtest button
  const cards = document.getElementById('node-cards').querySelectorAll('.node-card');
  assert.equal(cards.length, 2);
  const firstSpeedBtn = cards[0].querySelector('.node-card-speedtest');
  assert.equal(firstSpeedBtn.textContent, '测速');
  firstSpeedBtn.dispatch('click');
  await flush(); await flush();

  const updatedCards = document.getElementById('node-cards').querySelectorAll('.node-card');
  assert.equal(updatedCards[0].querySelector('.node-card-test').textContent, '82 ms');
  assert.equal(updatedCards[0].querySelector('.node-card-speedtest').textContent, '重测');
  assert.match(updatedCards[0].querySelector('.node-card-metrics').textContent, /↓ 118\\.4 Mbps · ↑ 64\\.2 Mbps/);

  // One-click speedtest tests all nodes sequentially
  batchBtn.dispatch('click');
  await flush(); await flush(); await flush(); await flush();

  const speedCalls = calls.filter(c => c.url === '/api/node-speedtest').map(c => c.body.name);
  assert.deepEqual(speedCalls, ['NodeA', 'NodeA', 'NodeB']);
  const finalCards = document.getElementById('node-cards').querySelectorAll('.node-card');
  assert.match(finalCards[1].querySelector('.node-card-metrics').textContent, /↓ 185\\.0 Mbps · ↑ 31\\.7 Mbps/);
  assert.equal(batchBtn.textContent, '一键测速');
  assert.equal(document.getElementById('node-progress-wrap').hidden, true);
  assert.equal(finalCards[0].querySelector('.node-card-test').classList.contains('is-fast'), true);

  const sort = document.getElementById('node-sort');
  for (const [key, first] of [['download', 'NodeB'], ['delay','NodeA'], ['upload','NodeA']]) {{
    sort.value = key;
    sort.dispatch('change');
    const list = document.getElementById('node-cards').querySelectorAll('.node-card');
    assert.equal(list[0].querySelector('.node-card-test').dataset.node, first);
  }}
  assert.equal(calls.some(c => c.url === '/api/node'), false);

  // Theme switcher cycles auto -> light -> dark -> auto safely
  const themeBtn = document.getElementById('theme-toggle');
  assert.equal(themeBtn.textContent, '外观：自动');
  themeBtn.dispatch('click');
  assert.equal(themeBtn.textContent, '外观：浅色');
  themeBtn.dispatch('click');
  assert.equal(themeBtn.textContent, '外观：深色');
  themeBtn.dispatch('click');
  assert.equal(themeBtn.textContent, '外观：自动');
}})().catch(err => {{ console.error(err); process.exitCode = 1; }});
"""
        cp = subprocess.run([NODE], input=script, capture_output=True, text=True, encoding="utf-8", timeout=20)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        html = (ROOT / "web/index.html").read_text(encoding="utf-8")
        self.assertIn('id="node-sort"', html)
        self.assertIn('id="speedtest-nodes-button"', html)


if __name__ == "__main__":
    unittest.main()
