"""Offline regressions for isolated node download/upload peak speedtest, packet loss/jitter, and panel UI."""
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
                time.sleep(.015)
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

    def test_upload_targets_exclude_echoing_httpbin(self):
        self.assertFalse(any("httpbin.org" in host for host, _, _ in speedtest.UPLOAD_TARGETS))

    def test_partial_http200_download_settles_above_floor_and_rejects_tiny_drop(self):
        auth = ("rpprobe", "secret-xyz")
        proxy = _AuthConnectProxy(auth)
        self.addCleanup(proxy.close)

        class DropHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *_):
                pass
            def do_GET(self):
                if self.path == "/partial-ok":
                    self.send_response(200)
                    self.send_header("Content-Length", str(4 * 1024 * 1024))
                    self.end_headers()
                    # Send 96 KiB (> 64 KiB floor) then abruptly drop socket
                    self.wfile.write(b"a" * (96 * 1024))
                    self.wfile.flush()
                    self.close_connection = True
                elif self.path == "/partial-tiny":
                    self.send_response(200)
                    self.send_header("Content-Length", str(4 * 1024 * 1024))
                    self.end_headers()
                    self.wfile.write(b"a" * (8 * 1024))
                    self.wfile.flush()
                    self.close_connection = True
                elif self.path == "/clean-eof":
                    payload = b"b" * (16 * 1024)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), DropHandler)
        srv.daemon_threads = True
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        ok_res = speedtest.measure_download(
            proxy.port, auth, host="127.0.0.1", port=port, path="/partial-ok",
            streams=1, duration=1.0, timeout=3.0, use_tls=False,
        )
        self.assertTrue(ok_res["ok"])
        self.assertGreaterEqual(ok_res["bytes"], 96 * 1024)
        self.assertGreater(ok_res["peak_mbps"], 0.0)

        tiny_res = speedtest.measure_download(
            proxy.port, auth, host="127.0.0.1", port=port, path="/partial-tiny",
            streams=1, duration=1.0, timeout=3.0, use_tls=False,
        )
        self.assertFalse(tiny_res["ok"])
        self.assertEqual(tiny_res["error"], "reset")

        eof_res = speedtest.measure_download(
            proxy.port, auth, host="127.0.0.1", port=port, path="/clean-eof",
            streams=1, duration=1.0, timeout=3.0, use_tls=False,
        )
        self.assertTrue(eof_res["ok"])
        self.assertEqual(eof_res["bytes"], 16 * 1024)

    def test_download_skips_primary_retry_on_403_429_but_retries_502(self):
        auth = ("rpprobe", "secret-xyz")
        proxy = _AuthConnectProxy(auth)
        self.addCleanup(proxy.close)
        hits = {"403": 0, "429": 0, "502": 0, "fallback": 0}
        hits_lock = threading.Lock()

        class StatusHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *_):
                pass
            def do_GET(self):
                if self.path == "/forbid":
                    with hits_lock:
                        hits["403"] += 1
                    self.send_response(403)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/limit":
                    with hits_lock:
                        hits["429"] += 1
                    self.send_response(429)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/flaky":
                    with hits_lock:
                        hits["502"] += 1
                        attempt = hits["502"]
                    if attempt == 1:
                        self.send_response(502)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    else:
                        body = b"x" * (128 * 1024)
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                elif self.path == "/fallback":
                    with hits_lock:
                        hits["fallback"] += 1
                    body = b"y" * (128 * 1024)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), StatusHandler)
        srv.daemon_threads = True
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        res403 = speedtest.measure_download(
            proxy.port, auth,
            targets=[("127.0.0.1", port, "/forbid"), ("127.0.0.1", port, "/fallback")],
            streams=1, duration=0.5, timeout=3.0, use_tls=False,
        )
        self.assertTrue(res403["ok"])
        self.assertEqual(hits["403"], 1)  # Must NOT retry primary on 403!
        self.assertEqual(hits["fallback"], 1)

        res429 = speedtest.measure_download(
            proxy.port, auth,
            targets=[("127.0.0.1", port, "/limit"), ("127.0.0.1", port, "/fallback")],
            streams=1, duration=0.5, timeout=3.0, use_tls=False,
        )
        self.assertTrue(res429["ok"])
        self.assertEqual(hits["429"], 1)  # Must NOT retry primary on 429!
        self.assertEqual(hits["fallback"], 2)

        res502 = speedtest.measure_download(
            proxy.port, auth,
            targets=[("127.0.0.1", port, "/flaky"), ("127.0.0.1", port, "/fallback")],
            streams=1, duration=0.5, timeout=3.0, use_tls=False,
        )
        self.assertTrue(res502["ok"])
        self.assertEqual(hits["502"], 2)  # Transient 502 IS retried once!
        self.assertEqual(hits["fallback"], 2)

    def test_adaptive_upload_chunks_keepalive_drain_and_cold_handshake_exclusion(self):
        auth = ("rpprobe", "secret-xyz")
        proxy = _AuthConnectProxy(auth)
        self.addCleanup(proxy.close)
        seen_lengths: list[int] = []
        seen_chunked = False
        large_reply_count = [0]
        lock = threading.Lock()

        class UploadHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *_):
                pass
            def do_POST(self):
                nonlocal seen_chunked
                if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                    seen_chunked = True
                length = int(self.headers.get("Content-Length", "0"))
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                with lock:
                    seen_lengths.append(length)
                if self.path == "/big-echo":
                    with lock:
                        large_reply_count[0] += 1
                    # Reply larger than 64 KiB drain cap to verify keep-alive socket gets closed safely.
                    body = b"z" * (96 * 1024)
                else:
                    body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                try:
                    self.wfile.write(body)
                    self.wfile.flush()
                except OSError:
                    pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), UploadHandler)
        srv.daemon_threads = True
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        res = speedtest.measure_upload(
            proxy.port, auth, host="127.0.0.1", port=port, path="/__up",
            streams=1, duration=0.35, max_bytes_per_stream=2 * 1024 * 1024,
            timeout=5.0, use_tls=False,
        )
        self.assertTrue(res["ok"])
        self.assertFalse(seen_chunked)
        self.assertGreaterEqual(len(seen_lengths), 2)
        self.assertEqual(seen_lengths[0], 128 * 1024)
        self.assertGreater(max(seen_lengths), 128 * 1024)  # Scaled up past 128 KiB
        # Reused keep-alive connection (1 CONNECT for multiple POST chunks!)
        self.assertEqual(proxy.connect_count, 1)

        # Oversized response (> 64 KiB) forces connection close & clean reconnect without ResponseNotReady.
        before_connects = proxy.connect_count
        big_res = speedtest.measure_upload(
            proxy.port, auth, host="127.0.0.1", port=port, path="/big-echo",
            streams=1, duration=0.35, max_bytes_per_stream=512 * 1024,
            timeout=5.0, use_tls=False,
        )
        self.assertTrue(big_res["ok"])
        self.assertGreaterEqual(large_reply_count[0], 2)
        self.assertGreaterEqual(proxy.connect_count - before_connects, 2)

        # Cold connect latency must not be charged to upload elapsed duration.
        real_open = speedtest._open_tunnel

        def slow_open(*args, **kwargs):
            conn = real_open(*args, **kwargs)
            real_connect = conn.connect
            def delayed_connect():
                time.sleep(0.45)
                return real_connect()
            conn.connect = delayed_connect
            return conn

        with patch.object(speedtest, "_open_tunnel", side_effect=slow_open):
            cold_res = speedtest.measure_upload(
                proxy.port, auth, host="127.0.0.1", port=port, path="/__up",
                streams=1, duration=0.25, max_bytes_per_stream=256 * 1024,
                timeout=5.0, use_tls=False,
            )
        self.assertTrue(cold_res["ok"])
        self.assertLess(cold_res["elapsed"], 0.35)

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


class LossAndJitterEngineTests(unittest.TestCase):
    def test_compute_loss_jitter_clean_timeouts_and_syn_retransmit_spikes(self):
        clean = speedtest.compute_loss_jitter_stats([20.0, 24.0, 22.0, 26.0])
        self.assertEqual(clean["loss_pct"], 0.0)
        self.assertEqual(clean["jitter_ms"], 3.3)  # mean(|4|, |-2|, |4|) = 3.333...
        self.assertEqual(clean["retransmit_spikes"], 0)

        with_timeout = speedtest.compute_loss_jitter_stats([20.0, None, 26.0, 22.0])
        self.assertEqual(with_timeout["loss_pct"], 25.0)
        self.assertEqual(with_timeout["jitter_ms"], 5.0)  # mean(|26-20|, |22-26|) = 5.0

        with_syn_spike = speedtest.compute_loss_jitter_stats([18.0, 20.0, 1050.0, 19.0])
        self.assertEqual(with_syn_spike["loss_pct"], 25.0)
        self.assertEqual(with_syn_spike["retransmit_spikes"], 1)
        # Spike excluded from clean jitter: [18.0, 20.0, 19.0] -> mean(2.0, 1.0) = 1.5
        self.assertEqual(with_syn_spike["jitter_ms"], 1.5)

        single = speedtest.compute_loss_jitter_stats([45.0, None, None])
        self.assertEqual(single["loss_pct"], 66.7)
        self.assertIsNone(single["jitter_ms"])

        two_sample_spike = speedtest.compute_loss_jitter_stats([20.0, 1050.0])
        self.assertEqual(two_sample_spike["loss_pct"], 50.0)
        self.assertEqual(two_sample_spike["retransmit_spikes"], 1)
        self.assertIsNone(two_sample_spike["jitter_ms"])

    def test_tcp_probe_loopback_and_refused_port(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(32)
        port = listener.getsockname()[1]
        stop = threading.Event()

        def accept_loop():
            listener.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                    conn.close()
                except OSError:
                    continue

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        self.addCleanup(lambda: (stop.set(), listener.close(), t.join(timeout=1)))

        ok = speedtest.measure_tcp_loss_jitter("127.0.0.1", port, count=6, concurrency=2, stagger=0.0)
        self.assertEqual(ok["probe_kind"], "tcp")
        self.assertEqual(ok["loss_pct"], 0.0)
        self.assertIsNotNone(ok["jitter_ms"])
        self.assertEqual(ok["received"], 6)

        closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_sock.bind(("127.0.0.1", 0))
        closed_port = closed_sock.getsockname()[1]
        closed_sock.close()

        down = speedtest.measure_tcp_loss_jitter("127.0.0.1", closed_port, count=4, concurrency=2, timeout=0.4, stagger=0.0)
        self.assertEqual(down["probe_kind"], "tcp")
        self.assertEqual(down["loss_pct"], 100.0)
        self.assertIsNone(down["jitter_ms"])

    def test_probe_node_stability_routes_tcp_vs_pure_udp_correctly(self):
        auth = ("rpprobe", "secret-xyz")
        target = _TargetServer()
        self.addCleanup(target.close)
        proxy = _AuthConnectProxy(auth)
        self.addCleanup(proxy.close)

        # Pure UDP node uses tunnel HEAD probes through authenticated proxy.
        udp_res = speedtest.probe_node_stability(
            {"name": "HY2", "type": "hysteria2", "server": "127.0.0.1", "port": target.port},
            proxy.port,
            auth,
            host="127.0.0.1",
            port=target.port,
            use_tls=False,
            count=4,
            stagger=0.0,
        )
        self.assertEqual(udp_res["probe_kind"], "tunnel")
        self.assertEqual(udp_res["loss_pct"], 0.0)
        self.assertIsNotNone(udp_res["jitter_ms"])
        self.assertEqual(target.head_count, 4)

        # TCP-entry node dials server:port directly without using the proxy.
        before_connects = proxy.connect_count
        tcp_res = speedtest.probe_node_stability(
            {"name": "VL", "type": "vless", "server": "127.0.0.1", "port": target.port},
            proxy.port,
            auth,
            count=4,
            stagger=0.0,
        )
        self.assertEqual(tcp_res["probe_kind"], "tcp")
        self.assertEqual(tcp_res["loss_pct"], 0.0)
        self.assertIsNotNone(tcp_res["jitter_ms"])
        self.assertEqual(proxy.connect_count, before_connects)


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

        fake_stability = {
            "loss_pct": 0.0,
            "jitter_ms": 2.4,
            "probe_kind": "tcp",
            "sent": 12,
            "received": 12,
            "lost": 0,
            "retransmit_spikes": 0,
        }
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
                patch("ruleproxy.speedtest.probe_node_stability", return_value=fake_stability) as stability_runner, \
                patch("ruleproxy.speedtest.run_speedtest", return_value=fake_speed) as runner:
            result = mgr.speedtest_node("NodeB")

        stability_runner.assert_called_once()
        self.assertEqual(stability_runner.call_args.args[0]["name"], "NodeB")
        self.assertEqual(stability_runner.call_args.args[1:], (24567, ("rpprobe", "tok")))
        runner.assert_called_once_with(24567, ("rpprobe", "tok"))
        self.assertEqual(result["name"], "NodeB")
        self.assertTrue(result["reachable"])
        self.assertEqual(result["delay"], 64)
        self.assertEqual(result["loss_pct"], 0.0)
        self.assertEqual(result["jitter_ms"], 2.4)
        self.assertEqual(result["probe_kind"], "tcp")
        self.assertEqual(result["download_peak_mbps"], 128.5)
        self.assertEqual(result["upload_peak_mbps"], 74.2)
        # Active selected node must NOT be touched!
        self.assertEqual(mgr.settings["selected_node"], "NodeA")
        put_paths = [p for m, p, _ in controller_calls if m == "PUT"]
        self.assertEqual(put_paths, [f"/proxies/{config.SPEEDTEST_GROUP}"])
        self.assertNotIn(f"/proxies/{config.APP_GROUP}", put_paths)

        # Unreachable node retries delay once, then short-circuits with error_kind=node_unreachable.
        runner.reset_mock()
        stability_runner.reset_mock()
        with patch.object(mgr, "test_node", return_value={"name": "NodeB", "reachable": False, "delay": None}) as delay_mock, \
                patch("ruleproxy.manager.time.sleep"):
            failed = mgr.speedtest_node("NodeB")
        self.assertEqual(delay_mock.call_count, 2)
        self.assertFalse(failed["reachable"])
        self.assertEqual(failed["error_kind"], "node_unreachable")
        self.assertIsNone(failed["loss_pct"])
        self.assertIsNone(failed["jitter_ms"])
        self.assertIsNone(failed["probe_kind"])
        self.assertIsNone(failed["download_peak_mbps"])
        stability_runner.assert_not_called()
        runner.assert_not_called()

        # Transient delay failure recovers on retry and proceeds to speedtest.
        with patch.object(
            mgr,
            "test_node",
            side_effect=[
                {"name": "NodeB", "reachable": False, "delay": None},
                {"name": "NodeB", "reachable": True, "delay": 78},
            ],
        ) as retry_mock, \
                patch("ruleproxy.manager.time.sleep"), \
                patch.object(mgr, "_controller", side_effect=fake_controller), \
                patch("ruleproxy.speedtest.probe_node_stability", return_value=fake_stability), \
                patch("ruleproxy.speedtest.run_speedtest", return_value={
                    "reachable": False,
                    "download_peak_mbps": None,
                    "upload_peak_mbps": None,
                    "download_avg_mbps": None,
                    "upload_avg_mbps": None,
                    "download_source": "speed.cloudflare.com",
                    "upload_source": "speed.cloudflare.com",
                    "download_error": "timeout",
                    "upload_error": "rate_limited",
                }):
            st_failed = mgr.speedtest_node("NodeB")
        self.assertEqual(retry_mock.call_count, 2)
        self.assertEqual(st_failed["delay"], 78)
        self.assertFalse(st_failed["reachable"])
        self.assertEqual(st_failed["error_kind"], "speedtest_failed")
        self.assertEqual(st_failed["download_error"], "timeout")
        self.assertEqual(st_failed["upload_error"], "rate_limited")

        # Invalid node rejected cleanly.
        with self.assertRaises(ValueError):
            mgr.speedtest_node("DIRECT")
        mgr.core = None

    def test_server_speedtest_endpoint_requires_token_and_exact_name_field(self):
        stub = Mock()
        stub.token = "tok123"
        stub.speedtest_node.return_value = {
            "name": "NodeA", "reachable": True, "delay": 55,
            "loss_pct": 0.0, "jitter_ms": 1.8, "probe_kind": "tcp",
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
        self.assertEqual(body["loss_pct"], 0.0)
        self.assertEqual(body["jitter_ms"], 1.8)
        self.assertEqual(body["probe_kind"], "tcp")
        self.assertEqual(body["download_peak_mbps"], 99.5)
        self.assertEqual(body["upload_peak_mbps"], 44.1)
        stub.speedtest_node.assert_called_once_with("NodeA")


@unittest.skipUnless(NODE, "Node.js is required for UI event execution")
class NodeSpeedtestUITests(unittest.TestCase):
    def test_node_speedtest_buttons_metrics_stability_and_batch_run(self):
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
    nodes: [{{ name: 'NodeA', type: 'vless' }}, {{ name: 'NodeB', type: 'hysteria2' }}],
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
          ? {{ name: 'NodeA', reachable: true, delay: 82, loss_pct: 8.3, jitter_ms: 14.2, probe_kind: 'tcp', download_peak_mbps: 118.4, upload_peak_mbps: 64.2 }}
          : {{ name: 'NodeB', reachable: true, delay: 145, loss_pct: 0.0, jitter_ms: 1.8, probe_kind: 'tunnel', download_peak_mbps: 185.0, upload_peak_mbps: 31.7 }};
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
  const pillA = updatedCards[0].querySelector('.metric-pill');
  assert.ok(pillA, 'expected loss pill on NodeA');
  assert.equal(pillA.classList.contains('is-bad'), true);
  assert.match(pillA.textContent, /丢包 8\\.3%/);
  assert.match(updatedCards[0].querySelector('.metric-chip').textContent, /抖动 14\\.2 ms/);
  assert.equal(updatedCards[0].querySelector('.metric-kind').textContent, 'TCP');

  // One-click speedtest tests all nodes sequentially
  batchBtn.dispatch('click');
  await flush(); await flush(); await flush(); await flush();

  const speedCalls = calls.filter(c => c.url === '/api/node-speedtest').map(c => c.body.name);
  assert.deepEqual(speedCalls, ['NodeA', 'NodeA', 'NodeB']);
  const finalCards = document.getElementById('node-cards').querySelectorAll('.node-card');
  assert.match(finalCards[1].querySelector('.node-card-metrics').textContent, /↓ 185\\.0 Mbps · ↑ 31\\.7 Mbps/);
  const pillB = finalCards[1].querySelector('.metric-pill');
  assert.equal(pillB.classList.contains('is-good'), true);
  assert.match(pillB.textContent, /丢包 0%/);
  assert.equal(finalCards[1].querySelector('.metric-kind').textContent, '隧道');
  assert.equal(batchBtn.textContent, '一键测速');
  assert.equal(document.getElementById('node-progress-wrap').hidden, true);
  assert.equal(finalCards[0].querySelector('.node-card-test').classList.contains('is-fast'), true);

  const sort = document.getElementById('node-sort');
  for (const [key, first] of [['stability', 'NodeB'], ['download', 'NodeB'], ['delay','NodeA'], ['upload','NodeA']]) {{
    sort.value = key;
    sort.dispatch('change');
    const list = document.getElementById('node-cards').querySelectorAll('.node-card');
    assert.equal(list[0].querySelector('.node-card-test').dataset.node, first);
  }}
  assert.equal(calls.some(c => c.url === '/api/node'), false);

  // Error diagnostics distinguish node_unreachable vs speedtest_failed cleanly
  let diagMode = 'unreachable';
  context.fetch = async (url, opts = {{}}) => {{
    const body = opts.body ? JSON.parse(opts.body) : undefined;
    if (url === '/api/node-speedtest') {{
      if (diagMode === 'unreachable') {{
        return {{ ok: true, status: 200, json: async () => ({{
          name: body.name, reachable: false, delay: null,
          loss_pct: null, jitter_ms: null, probe_kind: null,
          download_peak_mbps: null, upload_peak_mbps: null,
          error_kind: 'node_unreachable',
        }}) }};
      }}
      return {{ ok: true, status: 200, json: async () => ({{
        name: body.name, reachable: false, delay: 95,
        loss_pct: 0.0, jitter_ms: 4.1, probe_kind: 'tcp',
        download_peak_mbps: null, upload_peak_mbps: null,
        download_error: 'timeout', upload_error: 'rate_limited',
        error_kind: 'speedtest_failed',
      }}) }};
    }}
    throw new Error('unexpected url: ' + url);
  }};
  const diagCards1 = document.getElementById('node-cards').querySelectorAll('.node-card');
  diagCards1[0].querySelector('.node-card-speedtest').dispatch('click');
  await flush(); await flush();
  const afterUnreach = document.getElementById('node-cards').querySelectorAll('.node-card');
  const unreachCard = afterUnreach.find(c => c.querySelector('.node-card-test').dataset.node === diagCards1[0].querySelector('.node-card-test').dataset.node);
  assert.equal(unreachCard.querySelector('.node-card-metrics').textContent, '节点不可达');
  assert.equal(unreachCard.querySelector('.node-card-test').textContent, '不可达');

  diagMode = 'speedtest_failed';
  unreachCard.querySelector('.node-card-speedtest').dispatch('click');
  await flush(); await flush();
  const afterStFail = document.getElementById('node-cards').querySelectorAll('.node-card');
  const failCard = afterStFail.find(c => c.querySelector('.node-card-test').dataset.node === diagCards1[0].querySelector('.node-card-test').dataset.node);
  assert.equal(failCard.querySelector('.node-card-metrics').textContent, '峰值测速失败');
  assert.equal(failCard.querySelector('.node-card-test').textContent, '95 ms');
  assert.match(failCard.querySelector('.node-card-metrics').title, /下载异常：超时/);
  assert.match(failCard.querySelector('.node-card-metrics').title, /上传异常：限流/);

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
        self.assertIn('value="stability"', html)
        self.assertIn('id="speedtest-nodes-button"', html)


if __name__ == "__main__":
    unittest.main()
