"""Hosted Windows/Linux. Exercise the two actual Mihomo selectors against loopback-only fixtures."""
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

import yaml
from smoke_panel import free_ports, port_open, wait_for

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/"tests")]
from ruleproxy.config import compile_config, APP_GROUP, SPEEDTEST_GROUP
from ruleproxy.speedtest import run_speedtest
from ruleproxy.app_routes import check_listeners
from test_node_speedtest import _AuthConnectProxy, _TargetServer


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
        print("PASS global mode, controller reload and selected system client", via)
        print("PASS unified delay",ms,"ms",origin.head_count,"HEADs, 407 without auth, A stable, B measured",result)


if __name__ == "__main__":
    exercise()
