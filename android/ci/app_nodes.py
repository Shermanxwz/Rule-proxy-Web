"""Isolated SOCKS peers. Never forward a connection to another host."""
import base64
import contextlib
import os
from pathlib import Path
import re
import ssl
import time
import socketserver
import struct
import threading

from contextlib import ExitStack

PORTS = (19880, 19881, 19882)
WEB = "org.chromium.webapk.ruleproxytest"
# Both origins and the later raw UDP probe deliberately share one IP.
HOSTS = {b"webapp.example.net": 17, b"browser.example.net": 17}
web_hits = []
web_dns = []


class Resolver(socketserver.BaseRequestHandler):
    """Only the fixture names have answers. No network forwarding."""
    cache_octet = 18

    def handle(self):
        data, sock = self.request
        if len(data) < 17 or data[4:6] != b"\0\1":
            return
        off, names = 12, []
        while off < len(data) and 0 < data[off] <= 63:
            names.append(data[off + 1: off + 1 + data[off]])
            off += 1 + data[off]
        if off + 5 > len(data) or data[off]:
            return
        name = b".".join(names).lower()
        cache_probe = name == b"refresh.example.net"
        last = self.cache_octet if cache_probe else HOSTS.get(name)
        if last:
            web_dns.append((b".".join(names), data[off+1:off+3].hex()))
        answer = b""
        if last and data[off+1:off+5] == b"\0\1\0\1":
            ttl = 300 if cache_probe else 6
            answer = struct.pack("!HHHIH4B", 0xc00c, 1, 1, ttl, 4, 198, 18, 10, last)
        header = data[:2] + b"\x81\x80\0\1" + struct.pack("!H", int(bool(answer))) + b"\0\0\0\0"
        sock.sendto(header + data[12:off+5] + answer, self.client_address)


class Stream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        head = self.rfile.read(2)
        if len(head) != 2 or head[0] != 5 or 0 not in self.rfile.read(head[1]):
            return
        self.wfile.write(b"\x05\x00")
        data = self.rfile.read(4)
        if len(data) != 4 or data[0] != 5:
            return
        if data[3] == 3:
            size = self.rfile.read(1)[0]
        elif data[3] in (1, 4):
            size = 4 if data[3] == 1 else 16
        else:
            return
        self.rfile.read(size)
        target = struct.unpack("!H", self.rfile.read(2))[0]
        if data[1] == 3:
            self.wfile.write(b"\x05\x00\x00\x01\x0a\x00\x02\x02" + struct.pack("!H", self.server.server_address[1]))
            with contextlib.suppress(OSError):
                self.rfile.read(1)
        elif data[1] == 1 and target == 443:
            self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            with contextlib.suppress(OSError), self.server.tls.wrap_socket(self.connection, server_side=True) as stream:
                with stream.makefile("rb") as request:
                    if request.readline(256) != b"GET /pinned HTTP/1.1\r\n":
                        return
                    host = None
                    for line in request:
                        if not line.strip():
                            break
                        if line.lower().startswith(b"host:"):
                            host = line.partition(b":")[2].strip().lower()
                    if host not in HOSTS:
                        return
                    body = b"<!doctype html><title>RuleProxy</title>exit-" + self.server.tag
                    stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
                                   b"Cache-Control: no-store\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
                    web_hits.append((host, self.server.tag))
        elif data[1] == 1 and target == 8080:
            self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            if self.rfile.readline(256) != b"GET /pinned HTTP/1.1\r\n":
                return
            while self.rfile.readline(1024).strip():
                pass
            self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 6\r\n\r\nexit-" + self.server.tag)


class Datagram(socketserver.DatagramRequestHandler):
    def handle(self):
        data = self.packet
        if data[:4] == b"\0\0\0\1" and data[8:10] == struct.pack("!H", 18888) and data[10:] == b"rp-route":
            self.wfile.write(data[:10] + b"exit-" + self.server.tag)


class LocalTCP(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


@contextlib.contextmanager
def peers():
    temp = Path(os.environ["RUNNER_TEMP"]) / "netcheck"
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(temp / "res/raw/web.crt", temp / "web.key")
    with ExitStack() as resources:
        dns = resources.enter_context(socketserver.UDPServer(("127.0.0.1", 19883), Resolver))
        threading.Thread(target=dns.serve_forever, args=(0.1,), daemon=True).start()
        resources.callback(dns.shutdown)
        for port, tag in zip(PORTS, (b"A", b"B", b"C")):
            for cls, handler in [(LocalTCP, Stream), (socketserver.UDPServer, Datagram)]:
                srv = resources.enter_context(cls(("127.0.0.1", port), handler))
                srv.tag = tag
                srv.tls = tls
                threading.Thread(target=srv.serve_forever, args=(0.1,), daemon=True).start()
                resources.callback(srv.shutdown)
        yield


def bind_apps(shell, mode, cfg, daemon, *, global_scope=False):
    packages = {10324: "org.ruleproxy.netcheck", 10328: "org.ruleproxy.second"}
    uids = {stub: int(shell("stat -c %u /data/user/0/" + name)) for stub, name in packages.items()}
    assert len(set(uids.values())) == 2 and all(10000 <= uid < 20000 for uid in uids.values())
    if mode == "TUN":
        policy, field = cfg["tun"], "include-uid"
    else:
        policy, field = daemon["network"]["appPolicy"], "uids"
    if global_scope:
        if mode == "TUN":
            assert field not in policy and policy["exclude-uid"] == [10321]
        else:
            assert policy["mode"] == "global" and not policy[field] and policy["bypassUids"] == [10321]
    else:
        policy[field] = sorted(uids.get(uid, uid) for uid in policy[field])
        assert len(set(policy[field])) == len(policy[field])
        assert set(uids.values()).issubset(policy[field])
    path = cfg["sub-rules"]["RuleProxyApp"]
    for i, rule in enumerate(path):
        path[i] = re.sub(r"UID,(\d+)", lambda m: "UID," + str(uids[int(m[1])]), rule)
    return uids


def dns_input(wire):
    # Toybox base64 may write a byte at a time. Buffer the entire question
    # so nc cannot split a single UDP request into several datagrams.
    assert 0 < len(wire) < 512
    packet = base64.b64encode(wire).decode()
    return f"(printf %s {packet} | base64 -d | toybox dd ibs=1 obs=512 2>/dev/null; sleep 1)"


def check_lan_dns(shell, as_uid, selected, outside):
    # A direct outgoing DNS packet from a selected UID must follow the same
    # resolver as getaddrinfo. Never send test traffic to an external resolver.
    query = b"\x51\x49\x01\x00\x00\x01" + b"\x00"*6 + b"\x06webapp\x07example\x03net\x00\x00\x01\x00\x01"
    app = shell("am instrument -w -e op landns org.ruleproxy.netcheck/.Check")
    assert "tcp=fixture" in app and "INSTRUMENTATION_CODE: -1" in app, app[:240]
    print("PASS TUN installed app, two DNS queries on one TCP connection", flush=True)
    for transport in ("udp", "tcp"):
        udp = transport == "udp"
        wire = query if udp else struct.pack("!H", len(query)) + query
        # nc half-closes its TCP socket at EOF on stdin. A DNS client waits
        # for the length-prefixed answer before closing the connection.
        cmd = (f"{dns_input(wire)} | timeout 5 toybox nc -4 "
               f"{'-u ' if udp else ''}-w 2 -W 2 -q 2 10.0.2.2 53 2>/dev/null | base64")
        for uid in (selected, outside):
            answer = base64.b64decode(as_uid(uid, cmd))
            body = answer if udp else answer[2:]
            matched = (len(body) >= 12 and body[:2] == query[:2] and body[2] & 128 != 0
                       and body[3] & 15 == 0 and b"\xc6\x12\x0a\x11" in body
                       and (udp or answer[:2] == struct.pack("!H", len(body))))
            assert matched == (uid == selected), (uid, transport, len(answer), matched)
        print("PASS TUN local", transport, "DNS, selected UID only", flush=True)


def check_web(shell, mode, web=b"C", browser=b"B"):
    # The shell has no INTERNET grant. Chromium WebView belongs to the same
    # real browser UID for both pages. The two HTTPS hosts must differ.
    for host, component, tag in [
        (b"webapp.example.net", WEB + "/org.ruleproxy.netcheck.WebShell", web),
        (b"browser.example.net", "org.ruleproxy.netcheck/.WebHost -d https://browser.example.net/pinned", browser),
        (b"webapp.example.net", "org.ruleproxy.netcheck/.WebHost -d https://webapp.example.net/pinned", web)
    ]:
        before = len(web_hits)
        queries = len(web_dns)
        launched = shell("am start -W -S -n " + component)
        assert "Error:" not in launched, launched[:220]
        until = time.monotonic() + 22
        while len(web_hits) == before and time.monotonic() < until:
            time.sleep(.15)
        if len(web_hits) == before:
            print("Test origin", launched[:330], "DNS", web_dns[queries:][:8], flush=True)
            print(shell("logcat -d -t 1400 -s RouteWeb:I WebViewFactory:I AndroidRuntime:E chromium:E | tail -22 || true"))
            print(shell("dumpsys dnsresolver | head -24"), flush=True)
        assert web_hits[before:] == [(host,tag)], (mode, host, tag, web_hits[before:])
        rendered = False
        for _ in range(16):
            pid = shell("pidof org.ruleproxy.netcheck || true").strip()
            if pid.isdigit() and "Loaded RuleProxy" in shell("logcat -d -t 1000 --pid=" + pid + " -s RouteWeb:I"):
                rendered = True
                break
            time.sleep(.2)
        assert rendered, (mode, host, "page not loaded", shell("logcat -d -t 1000 -s RouteWeb:I")[-240:])
        print("PASS", mode, "browser HTTPS", host.decode(), "through", tag.decode(), "rendered", flush=True)
        shell("am force-stop org.ruleproxy.netcheck")


def check_app(shell, mode, package, expected):
    result = shell(f"am instrument -w -e op route {package}/org.ruleproxy.netcheck.Check")
    assert "INSTRUMENTATION_CODE: -1" in result, (mode, package, result[:350])
    for key in ("tcp", "udp"):
        assert key + "=exit-" + expected in result, (mode, package, result[:350])
    print("PASS", mode, package, "installed UID, TCP and unconnected UDP through", expected, flush=True)


def check_exit(run, label, expected):
    for method, command in [
        ("TCP", r"printf 'GET /pinned HTTP/1.1\r\nHost: app.example.net\r\nConnection: close\r\n\r\n' | timeout 6 toybox nc -w 4 -W 3 -q 3 198.18.10.17 8080"),
        ("UDP", "printf rp-route | timeout 5 toybox nc -4 -u -w 4 -W 3 -q 2 198.18.10.17 18888")
    ]:
        result = run(command + " || true")
        assert result.endswith("exit-" + expected), (label, method, result[:120], expected)
    print("PASS", label, "TCP and UDP through", expected, flush=True)
