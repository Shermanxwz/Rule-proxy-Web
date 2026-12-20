"""Android-only regression fixture. All CONNECT requests terminate on the hosted runner."""
import base64
import contextlib
import os
import re
import ssl
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PKG = "org.ruleproxy.netcheck"
TEMP = Path(os.environ["RUNNER_TEMP"])
ADDRESS = "192.0.2.53"
PORT = 18889


def response(packet):
    assert len(packet) > 16 and packet[4:6] == b"\0\1"
    labels, end = [], 12
    while packet[end]:
        size = packet[end]
        assert 0 < size <= 63
        labels.append(packet[end+1:end+1+size].lower())
        end += size + 1
    # Background lookups must never get the test address or crash a worker.
    controlled = bool(re.fullmatch(rb"scope[a-z0-9-]{0,32}\.example\.com", b".".join(labels)))
    answer = controlled and packet[end+1:end+5] == b"\0\1\0\1"
    header = packet[:2] + struct.pack("!5H", 0x8180 if controlled else 0x8183, 1, int(answer), 0, 0)
    record = struct.pack("!HHHIH4B", 0xc00c, 1, 1, 90, 4, 198, 18, 13, 10)
    return header + packet[12:end+5] + (record if answer else b""), (labels[0].decode() if controlled else "-", "A" if answer else "other")


class Peer(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rbufsize = 0

    def log_message(self, *_):
        pass

    def do_CONNECT(self):
        server = self.server
        addr, _, port = self.path.rpartition(":")
        if port == "8080" and (addr == "198.18.13.10" or
                               re.fullmatch(r"scope[a-z0-9-]{0,32}\.example\.com", addr)):
            self.send_response(200)
            self.end_headers()
            return
        if addr != ADDRESS or port not in ("853", "443"):
            self.send_error(403)
            return
        server.attempts.append((port, "blocked" if port in server.blocked else "open"))
        self.close_connection = True
        stall = server.stall
        if stall is not None and port == "853":
            # No reply, even at the CONNECT layer. The test opens the gate
            # only after Android has received a real HTTP response via DoH.
            started, done, expired = stall
            started.set()
            if not done.wait(12):
                expired.set()
            return
        if port in server.blocked:
            self.send_response(503)
            self.send_header("Connection", "close")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.connection.settimeout(5)
        try:
            with server.local_tls.wrap_socket(self.connection, server_side=True) as stream:
                with stream.makefile("rb") as source:
                    if port == "853":
                        length, = struct.unpack("!H", source.read(2))
                        data, question = response(source.read(length))
                        stream.sendall(struct.pack("!H", len(data)) + data)
                    else:
                        method, path, _ = source.readline(8192).decode("ascii").split()
                        headers = {}
                        while line := source.readline(8192).strip():
                            k, _, v = line.partition(b":")
                            headers[k.lower()] = v.strip()
                        url = urlsplit(path)
                        assert url.path == "/dns-query"
                        if method == "POST":
                            assert headers[b"content-type"].startswith(b"application/dns-message")
                            packet = source.read(int(headers[b"content-length"]))
                        else:
                            assert method == "GET"
                            packet = base64.urlsafe_b64decode(parse_qs(url.query)["dns"][0] + "===")
                        data, question = response(packet)
                        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
                                       b"Connection: close\r\nContent-Length: %d\r\n\r\n" % len(data) + data)
                    server.answers.append((port, *question))
        except (OSError, ValueError, struct.error) as error:
            server.errors.append((port, type(error).__name__, str(error)[:80]))

    def do_GET(self):
        assert self.path == "/rpcheck"
        self.server.requests += 1
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Length", "10")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(b"online-058")


@contextlib.contextmanager
def peer():
    cert, key = TEMP / "resolver.crt", TEMP / "resolver.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=resolver.test", "-addext", f"subjectAltName=IP:{ADDRESS},DNS:edge.example.test",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    with ThreadingHTTPServer(("127.0.0.1", PORT), Peer) as server:
        server.local_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.local_tls.load_cert_chain(cert, key)
        server.local_tls.set_alpn_protocols(["http/1.1"])
        server.blocked = {"853"}
        server.stall = None
        server.attempts, server.answers, server.errors, server.requests = [], [], [], 0
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()


def configure(shell, config, daemon):
    # Change the address only after checking the real compiled transports and
    # explicit detour. No public DNS server or distribution trust store is used.
    # Keep the emulator's own network validation on its normal DNS path.
    # No test name matches these policies. The primary for the controlled
    # names still points at NetCheck so even a silent direct fallback fails.
    config["dns"]["nameserver-policy"] = {
        "+." + zone: "udp://10.0.2.3#DIRECT"
        for zone in ("google.com", "gstatic.com", "googleapis.com", "android.com", "google.cn")
    }
    config["log-level"] = "debug"
    paths = config["dns"]["fallback"]
    assert paths == ["tls://8.8.8.8#RuleProxySelected", "https://8.8.8.8/dns-query#RuleProxySelected"], paths
    config["dns"]["fallback"] = [s.replace("8.8.8.8", ADDRESS) for s in paths]
    # Spelling in the pinned core's config.RawTLS.
    config["tls"] = {"custom-certifactes": [(TEMP / "resolver.crt").read_text()]}
    for node in config["proxies"]:
        if node["name"] in ("A", "B"):
            node.update(type="http", server="10.0.2.2", port=PORT)
    if any(node["name"] == "Edge" for node in config["proxies"]):
        # A real VLESS/Vision TLS hop inside the emulator. Both sides use
        # disposable test credentials. The second hop is the loopback HTTP
        # fixture. No Internet proxy server, subscription or account is used.
        node = next(p for p in config["proxies"] if p["name"] == "Edge")
        assert node["server"] == node["servername"] == "edge.example.test"
        assert node["flow"] == "xtls-rprx-vision" and node["tls"]
        node["server"] = "127.0.0.1"
        config["proxies"].append(dict(name="Harness", type="http", server="10.0.2.2", port=PORT))
        config["listeners"].append({
            "name": "VisionFixture", "type": "vless", "listen": "127.0.0.1", "port": node["port"],
            "users": [{"username": "fixture", "uuid": node["uuid"], "flow": node["flow"]}],
            "certificate": (TEMP/"resolver.crt").read_text(), "private-key": (TEMP/"resolver.key").read_text(),
            "proxy": "Harness"
        })
        # Preserve the emulator's control plane, independent of injected outages.
        assert config["rules"][-2] == "MATCH,RuleProxySelected"
        config["rules"][-2:-2] = [
            f"DOMAIN-SUFFIX,{zone[2:]},DIRECT" for zone in config["dns"]["nameserver-policy"]
        ]
    policy = daemon["network"]["appPolicy"]
    if "include-uid" in config.get("tun", {}):
        uid = int(shell(f"stat -c %u /data/user/0/{PKG}"))
        assert 10000 <= uid < 20000
        config["tun"]["include-uid"] = [uid if old == 10324 else old for old in config["tun"]["include-uid"]]
        assert uid in config["tun"]["include-uid"] and 2000 in config["tun"]["include-uid"]
    if policy["mode"] == "whitelist":
        uid = int(shell(f"stat -c %u /data/user/0/{PKG}"))
        assert 10000 <= uid < 20000 and uid not in policy["bypassUids"]
        policy["uids"] = sorted(uid if u == 10324 else u for u in policy["uids"])
        assert uid in policy["uids"] and 2000 in policy["uids"]


def exercise(shell, server, fixture):
    before = server.requests

    def query(label, expected, cold, op="check"):
        index, attempts, errors = len(server.answers), len(server.attempts), len(server.errors)
        host = f"scope{label}"
        started = time.monotonic()
        output = shell(f"am instrument -w -e op {op} -e name {host}.example.com {PKG}/.Check")
        evidence = (fixture, host, expected, output, server.attempts[attempts:],
                    server.answers[index:], server.errors[errors:])
        print("Probe", fixture, host, round(time.monotonic() - started, 2),
              *evidence[4:], flush=True)
        assert "resolver=fixture" in output and "http=fixture" in output, evidence
        assert "queries=0" in output and "INSTRUMENTATION_CODE: -1" in output, evidence
        if cold:
            assert (expected, host, "A") in server.answers[index:], evidence

    # Repeat an identical cached name across full restarts and app UID changes.
    # Every new engine must fetch it again. A new app process in the same
    # session must also work with a warm Android resolver.
    server.attempts.clear()
    server.answers.clear()
    server.errors.clear()
    server.blocked = {"853"}
    query("repeat", "443", True)
    query("repeat", "443", False)
    assert ("853", "blocked") in server.attempts
    server.blocked = {"443"}
    query("alternate", "853", True)
    server.blocked = {"853"}
    query("return", "443", True)
    # Clients that explicitly scope both DNS and a socket to Android's
    # current Network must still traverse the selected proxy.
    query("bound", "443", True, "bound")
    assert server.requests - before == 5, server.requests
    if fixture.endswith("VISION"):
        gate = threading.Event(), threading.Event(), threading.Event()
        server.stall = gate
        try:
            query("wait", "443", True)
            assert gate[0].is_set() and not gate[2].is_set(), "DoH must complete during the blocked DoT connection"
        finally:
            server.stall = None
            gate[1].set()
        print("PASS DNS and HTTP finished while DoT was still waiting", flush=True)
        # Fail closed when both secure paths are unavailable. Recovery must
        # work for the identical name without restarting the proxy/engine.
        server.blocked = {"443", "853"}
        pos = len(server.attempts)
        failed = shell(f"am instrument -w -e name scopesilent.example.com {PKG}/.Check")
        assert "resolver=negative" in failed and "queries=0" in failed, failed
        assert server.requests == before + 6 and set(server.attempts[pos:]) == {
            ("443", "blocked"), ("853", "blocked")
        }, server.attempts[pos:]
        server.blocked = {"853"}
        query("silent", "443", True)
        assert server.requests == before + 7, server.requests
        print("PASS secure DNS outage and same-name recovery without engine restart", flush=True)
    print("PASS", fixture, "real application UID, explicitly bound network, cold and warm Android resolver, DoT and DoH fault reversal, HTTP through selected node", flush=True)


def run(adb, check_engine):
    adb("install", "--no-incremental", "-r", TEMP / "netcheck/netcheck.apk")
    try:
        with peer() as server:
            for scope in ("SELECTED", "ALL", "SELECTED", "VISION"):
                check_engine("TPROXY", "RESOLVER-" + scope, resolver=server)
            for scope in ("TUN", "TUN-ALL"):
                check_engine("TUN", "RESOLVER-" + scope, resolver=server)
    finally:
        adb("uninstall", PKG)
