"""Hosted Windows/Linux. Exercise the two actual Mihomo selectors against loopback-only fixtures."""
from contextlib import ExitStack
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

import yaml
from smoke_panel import free_ports, port_open, wait_for

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/"tests")]
from ruleproxy.config import compile_config, APP_GROUP, SPEEDTEST_GROUP
from ruleproxy.speedtest import measure_tunnel_loss_jitter, probe_node_stability, run_speedtest
from ruleproxy.app_routes import check_listeners, launch_record
from ruleproxy.launcher import prepare_app
from test_node_speedtest import _AuthConnectProxy, _TargetServer


def web_cards(mode, folder, gateways, mixed, pinned):
    """Drive the same Chromium executable twice with real per-card profile and proxy arguments."""
    if os.name == "nt":
        candidates = [Path(os.environ[key]) / rel for key in ("ProgramFiles", "ProgramFiles(x86)")
                      if key in os.environ for rel in ("Google/Chrome/Application/chrome.exe",
                                                       "Microsoft/Edge/Application/msedge.exe")]
    else:
        candidates = [Path("/opt/google/chrome/chrome")]
    browser = next(p for p in candidates if p.is_file())
    profiles = folder / ("profiles-" + mode)
    commands = []
    for name, port in (("A", mixed), ("B", pinned)):
        target = "/card/" + name + "/" + secrets.token_hex(12)
        url = "http://192.0.2.47" + target
        app = dict(label="Browser card", adapter="chromium", id="card-" + name, path=str(browser),
                   use_original_data=name == "B", args=[], enabled=True, web_app={
                       "start_url": url, "app_id": "", "launch_mode": "isolated_url",
                       "profile_directory": "Default", "browser": "edge" if browser.name == "msedge.exe" else "chrome"})
        if name == "B":
            app.update(proxy_node=name)
        record = launch_record(app)
        transparent = os.name == "nt" or (mode == "global" and name == "A")
        command, env, _ = prepare_app(record, port, profiles, transparent=transparent,
                                      native_proxy=transparent, system_proxy=mode == "global")
        assert "--app=" + url in command and "--disable-quic" in command
        assert "--proxy-server=http://127.0.0.1:" + str(port) in command
        assert "--user-data-dir=" + str(profiles / app["id"]) in command
        # A headless tab needs a positional URL to emit the loaded document.
        # Keep the exact private directory, network flags and destination.
        command.remove("--app=" + url)
        command.extend(["--headless=new", "--disable-gpu", "--no-default-browser-check", "--dump-dom", url])
        commands.append((name, target, command, env))
    with ExitStack() as stack:
        processes = []
        for name, target, command, env in commands:
            proc = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            stack.callback(proc.wait, 10)
            stack.callback(proc.kill)
            processes.append((name, target, proc))
        for name, target, proc in processes:
            html, _ = proc.communicate(timeout=45)
            assert proc.returncode == 0 and target.encode() in html, (name, proc.returncode, len(html))
            assert target in gateways[name].requests
            assert all(target not in other.requests for k, other in gateways.items() if k != name)
    print("PASS concurrent browser card documents", mode, browser.name, "A and B via independent receiver tokens")


def exercise():
    binary = ROOT/("bin/windows-amd64/mihomo.exe" if sys.platform=="win32" else "bin/linux-amd64/mihomo")
    with ExitStack() as resources:
        origin = _TargetServer()
        resources.callback(origin.close)
        gateways = {k: _AuthConnectProxy(("node", k)) for k in ("A","B")}
        for gateway in gateways.values():
            resources.callback(gateway.close)
        data = yaml.safe_load(json.loads((ROOT/"sync/ruleproxy.json").read_text(encoding="utf-8"))["yaml"])
        for node in data["proxies"]:
            name = node["name"]
            node.update(type="http", port=gateways[name].port, username="node", password=name)
        data["rules"].insert(0, "DOMAIN,blocked.invalid,REJECT")
        mixed, api, probe, pinned, missing = free_ports(5)
        auth = ("probe",secrets.token_urlsafe(24))
        secret = secrets.token_urlsafe(32)
        compiled = compile_config(yaml.safe_dump(data), secret=secret, controller_port=api, mixed_port=mixed,
                                  probe_port=probe, probe_auth=auth, allow_udp=True,
                                  node_ports={"B": pinned, "deleted": missing})
        config = yaml.safe_load(compiled.text)
        assert config["unified-delay"] is True
        # Resolve only the synthetic upstream proxies inside the disposable test process.
        for proxy in config["proxies"]:
            proxy["server"] = "127.0.0.1"
        folder = Path(resources.enter_context(tempfile.TemporaryDirectory()))
        file = folder/"config.yaml"
        file.write_text(yaml.safe_dump(config),encoding="utf-8")
        core = subprocess.Popen([str(binary),"-d",str(folder),"-f",str(file)])
        resources.callback(core.wait, 15)
        resources.callback(core.terminate)
        wait_for(lambda: port_open(api), 20,"Mihomo API",core)
        def call(path, body=None):
            url = f"http://127.0.0.1:{api}/proxies/{path}"
            req = urllib.request.Request(url,method="PUT" if body else "GET",
                data=json.dumps(body).encode() if body else None,
                headers={"Authorization":"Bearer "+secret,"Content-Type":"application/json"})
            with urllib.request.urlopen(req,timeout=8) as res:
                return json.loads(res.read() or b"{}")
        assert call(APP_GROUP)["now"]=="A"
        query = urllib.parse.urlencode({"url":f"http://127.0.0.1:{origin.port}/generate_204",
                                         "timeout":5000,"expected":"204"})
        ms = call("B/delay?"+query)["delay"]
        assert ms>0 and origin.head_count>=2, (ms,origin.head_count)
        call(SPEEDTEST_GROUP,{"name":"B"})
        bad = http.client.HTTPConnection("127.0.0.1",probe,timeout=4)
        bad.request("CONNECT",f"127.0.0.1:{origin.port}")
        assert bad.getresponse().status==407
        bad.close()
        before = gateways["B"].connect_count
        tcp_stab = probe_node_stability(
            {"name": "B", "type": "vless", "server": "127.0.0.1", "port": gateways["B"].port},
            probe, auth, count=6, stagger=0.0,
        )
        assert tcp_stab["probe_kind"] == "tcp" and tcp_stab["loss_pct"] == 0.0 and tcp_stab["jitter_ms"] is not None, tcp_stab
        before_udp = gateways["B"].connect_count
        udp_stab = probe_node_stability(
            {"name": "B", "type": "hysteria2", "server": "127.0.0.1", "port": gateways["B"].port},
            probe, auth, host="127.0.0.1", port=origin.port, use_tls=False, count=6, stagger=0.0,
        )
        assert udp_stab["probe_kind"] == "tunnel" and udp_stab["loss_pct"] == 0.0 and udp_stab["jitter_ms"] is not None, udp_stab
        assert gateways["B"].connect_count >= before_udp + 6 and gateways["A"].connect_count == 0

        # Simulate real intermittent packet loss (2/8 dropped -> 25%) + variable jitter through live Mihomo.
        lossy_lock = threading.Lock()
        lossy_seq = [0]
        class LossyHandler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_HEAD(self):
                with lossy_lock:
                    idx = lossy_seq[0]
                    lossy_seq[0] += 1
                if idx in (2, 5):
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                time.sleep(0.06 if idx % 2 == 1 else 0.01)
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
        lossy_srv = ThreadingHTTPServer(("127.0.0.1", 0), LossyHandler)
        lossy_thread = threading.Thread(target=lossy_srv.serve_forever, daemon=True)
        lossy_thread.start()
        resources.callback(lambda: (lossy_srv.shutdown(), lossy_srv.server_close(), lossy_thread.join(timeout=2)))
        degraded = measure_tunnel_loss_jitter(
            probe, auth, host="127.0.0.1", port=lossy_srv.server_address[1],
            use_tls=False, count=8, concurrency=1, stagger=0.0, timeout=3.0,
        )
        assert degraded["probe_kind"] == "tunnel", degraded
        assert degraded["loss_pct"] == 25.0, degraded
        assert degraded["jitter_ms"] is not None and degraded["jitter_ms"] >= 10.0, degraded
        assert call(APP_GROUP)["now"] == "A" and call(SPEEDTEST_GROUP)["now"] == "B"
        print("PASS live Mihomo stability (TCP 0%, UDP tunnel 0%, simulated 25% loss + jitter)", degraded)

        before = gateways["B"].connect_count
        result = run_speedtest(probe,auth,host="127.0.0.1",port=origin.port,streams=2,duration=.5,timeout=5,use_tls=False)
        assert result["download_peak_mbps"]>0 and result["upload_peak_mbps"]>0
        assert gateways["B"].connect_count>=before+4 and gateways["A"].connect_count==0
        assert call(APP_GROUP)["now"]=="A" and call(SPEEDTEST_GROUP)["now"]=="B"
        check_listeners({"B": pinned, "deleted": missing}, core)
        for gateway in gateways.values():
            gateway.captured = []

        def connect(port, address, server_name=None):
            with socket.create_connection(("127.0.0.1", port), timeout=4) as conn:
                conn.sendall(f"CONNECT {address}:443 HTTP/1.1\r\nHost: {address}:443\r\n\r\n".encode())
                response = http.client.HTTPResponse(conn, method="CONNECT")
                response.begin()
                assert response.status == 200
                if server_name:
                    sent = ssl.MemoryBIO()
                    client = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), sent, server_hostname=server_name)
                    try:
                        client.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
                    packet = sent.read()
                else:
                    packet = b"GET / HTTP/1.0\r\n\r\n"
                try:
                    conn.sendall(packet)
                    conn.recv(2048)
                except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                    pass

        connect(mixed, "192.0.2.8", "recovered.invalid")
        connect(pinned, "192.0.2.9", "second.invalid")
        connect(pinned, "blocked.invalid")
        connect(missing, "stale.invalid")
        assert gateways["A"].captured == ["recovered.invalid:443"], gateways["A"].captured
        assert gateways["B"].captured == ["second.invalid:443"], gateways["B"].captured
        call(APP_GROUP, {"name":"B"})
        connect(mixed, "switched.invalid")
        call(APP_GROUP, {"name":"A"})
        connect(pinned, "still-pinned.invalid")
        assert gateways["B"].captured[-2:] == ["switched.invalid:443", "still-pinned.invalid:443"]
        assert gateways["A"].captured == ["recovered.invalid:443"]
        print("PASS transparent TLS hostname recovery, independent exits, REJECT and missing pins")
        web_cards("applications", folder, gateways, mixed, pinned)
        # Global mode. Simulate a program choosing the system proxy despite
        # the environment. On Windows the caller is this Python executable.
        image = str(Path(sys.executable).resolve()) if sys.platform == "win32" else r"C:\Apps (x86)\Sample, Inc\app.exe"
        updated = compile_config(yaml.safe_dump(data), secret=secret, controller_port=api, mixed_port=mixed,
                                 capture_mode="global", allow_udp=True, node_ports={"B": pinned},
                                 system_routes={image: "B"}).config
        for proxy in updated["proxies"]:
            proxy["server"] = "127.0.0.1"
        req = urllib.request.Request(f"http://127.0.0.1:{api}/configs", method="PUT",
            data=json.dumps({"payload": yaml.safe_dump(updated)}).encode(),
            headers={"Authorization":"Bearer "+secret,"Content-Type":"application/json"})
        with urllib.request.urlopen(req, timeout=12) as response:
            assert response.status == 204
        check_listeners({"B": pinned}, core)
        assert call(APP_GROUP)["now"] == "A"
        connect(pinned, "global-pin.invalid")
        connect(mixed, "system-client.invalid")
        via = "B" if sys.platform == "win32" else "A"
        assert "global-pin.invalid:443" in gateways["B"].captured
        assert gateways[via].captured[-1] == "system-client.invalid:443", {k:g.captured for k,g in gateways.items()}
        web_cards("global", folder, gateways, mixed, pinned)
        print("PASS global mode, controller reload and selected system client", via)
        print("PASS unified delay",ms,"ms",origin.head_count,"HEADs, 407 without auth, A stable, B measured",result)


if __name__ == "__main__":
    exercise()
