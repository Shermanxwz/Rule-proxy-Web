"""Drive a fresh, loopback-only Edge profile against the installed dashboard.

No Python dependencies are added to the shipped runtime or the Windows guest.
The DevTools port is ephemeral. Only the expected dashboard page is attached.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import urllib.parse


class Dashboard:
    def __init__(self, stream, path):
        self.stream = stream
        self.reader = stream.makefile("rb")
        self.counter = 0
        key = base64.b64encode(secrets.token_bytes(16))
        stream.sendall(b"GET " + path.encode("ascii") + b" HTTP/1.1\r\nHost: 127.0.0.1:" +
                       str(stream.getpeername()[1]).encode("ascii") +
                       b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                       b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
        status = self.reader.readline(256)
        headers = http.client.parse_headers(self.reader)
        expected = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        if b" 101 " not in status or headers.get("Sec-WebSocket-Accept") != expected.decode("ascii"):
            raise RuntimeError("Edge DevTools handshake failed")

    def send(self, method, params):
        self.counter += 1
        data = json.dumps({"id": self.counter, "method": method, "params": params}).encode("ascii")
        if len(data) > 65535:
            raise ValueError("Unexpected DevTools command size")
        mask = secrets.token_bytes(4)
        length = bytes([128 + len(data)]) if len(data) < 126 else b"\xfe" + struct.pack("!H", len(data))
        self.stream.sendall(b"\x81" + length + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        return self.counter

    def receive(self):
        message = bytearray()
        while True:
            flags, size = struct.unpack("!BB", self.reader.read(2))
            if size >= 128 or flags & 15 not in (0, 1):
                raise RuntimeError("Unexpected frame from disposable Edge")
            if size in (126, 127):
                size = int.from_bytes(self.reader.read(2 if size == 126 else 8), "big")
            if len(message) + size > 2 * 1024**2:
                raise RuntimeError("Unexpected Edge response size")
            message.extend(self.reader.read(size))
            if flags & 128:
                return json.loads(message)

    def call(self, method, params=None):
        ident = self.send(method, params or {})
        while True:
            event = self.receive()
            if event.get("method") == "Page.javascriptDialogOpening":
                self.send("Page.handleJavaScriptDialog", {"accept": False})
                raise RuntimeError("Unexpected prompt during dashboard qualification")
            if event.get("id") == ident:
                if "error" in event or "exceptionDetails" in event.get("result", {}):
                    error = event.get("error", {})
                    details = event.get("result", {}).get("exceptionDetails", {})
                    reason = error.get("message") or details.get("exception", {}).get("description", "")
                    # Initial navigation may swap out the empty document.
                    if method == "Runtime.evaluate" and "context" in reason.lower():
                        raise ValueError("Dashboard navigation in progress")
                    raise RuntimeError("Edge dashboard action failed: " + method + " " + reason.split("\n")[0][:130])
                return event["result"]

    def evaluate(self, expression, **kwargs):
        result = self.call("Runtime.evaluate", {"expression": expression, "returnByValue": True, "userGesture": True}, **kwargs)
        return result["result"].get("value")


def verify(url, root, check, wait_for, status, config, phase, main, external, newer):
    executable = next(Path(os.environ[name]) / "Microsoft/Edge/Application/msedge.exe"
                      for name in ("ProgramFiles(x86)", "ProgramFiles") if name in os.environ and
                      (Path(os.environ[name]) / "Microsoft/Edge/Application/msedge.exe").is_file())
    profile = root / "DashboardProfile"
    with contextlib.ExitStack() as stack:
        process = subprocess.Popen([str(executable), "--headless=new", "--disable-gpu", "--no-first-run",
            "--no-default-browser-check", "--disable-background-networking", "--disable-sync",
            "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
            "--user-data-dir=" + str(profile), url + "/"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        def stop():
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=15)
        stack.callback(stop)
        port = wait_for(lambda: int((profile / "DevToolsActivePort").read_text().splitlines()[0]))
        def tab():
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                client.request("GET", "/json/list")
                tabs = json.loads(client.getresponse().read(512 * 1024))
                return next((t["webSocketDebuggerUrl"] for t in tabs
                             if t.get("url") == url + "/" and t.get("type") == "page"), None)
            finally:
                client.close()
        address = urllib.parse.urlsplit(wait_for(tab))
        if (address.hostname != "127.0.0.1" or address.port != port or address.scheme != "ws"
                or not address.path.startswith("/devtools/page/")):
            raise RuntimeError("Unexpected dashboard debugger target")
        stream = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=15))
        page = Dashboard(stream, address.path)
        stack.callback(page.reader.close)
        page.call("Page.enable")
        def js(expression, **kwargs):
            return page.evaluate("(() => {const el=s=>document.querySelector(s); return " +
                                 expression + ";})()", **kwargs)
        def expect(label, expression):
            try:
                check(label, wait_for(lambda: js(expression), timeout=40))
            except TimeoutError as exc:
                raise RuntimeError("Edge UI timeout at " + label) from exc
        expect("edge_document_ready",
               "document.readyState==='complete' && !!el('#capture-mode') && !!el('#ipv6-policy') && !!el('.app-node')")
        expect("edge_live_two_modes",
               "el('#capture-mode').querySelectorAll('input').length===2 && "
               "el('#ipv6-policy').querySelectorAll('input').length===3 && "
               "!el('#app-guard-toggle') && !el('#advanced-network-settings') && !el('#dns-proxy-toggle')")
        selector = "el('.route-scope[aria-label^=\"Orbit \"]')"
        node = "el('.app-node[aria-label^=\"Orbit \"]')"
        expect("edge_visible_scopes", selector + ".querySelectorAll('input').length===4 && "
               + selector + ".getBoundingClientRect().width>0 && !" + node + ".disabled")

        def scope(value):
            previous = status()
            radio = selector + ".querySelector('input[value=" + value + "]')"
            js(radio + ".click()")
            expect("edge_scope_control_" + value, radio + ".checked && !" + radio + ".disabled")
            current = status()
            check("edge_scope_engine_" + value, current["running"] and previous["engine_pid"] != current["engine_pid"]
                  and previous["generation"] + 1 == current["generation"])

        scope("exact")
        phase("edge_exact_outside_child_direct", external, None, parent=main)
        scope("directory")
        phase("edge_directory_updated_helper", newer, "B")
        scope("children")
        phase("edge_children_outside_child", external, "B", parent=main)

        def pin(label, active):
            js(node + ".click()")
            choice = "Array.from(document.querySelectorAll('.picker-option')).find(b=>b.querySelector('.picker-name').textContent===" + json.dumps(label) + ")"
            expect("edge_pick_" + str(active), "el('#node-picker').open && !!" + choice)
            js(choice + ".click()")
            expect("edge_saved_" + str(active), "!el('#node-picker').open && !" + node + ".disabled && "
                   + node + ".classList.contains('pinned')===" + json.dumps(active))
            endpoints = {r["socks5ProxyEndpoint"] for r in config()["proxies"]}
            check("edge_pin_routes_" + str(active), status()["running"] and len(endpoints) == (2 if active else 1))

        pin("A", True)
        phase("edge_pinned_child", external, "A", parent=main)
        phase("edge_unchanged_main", "selected", "B")
        pin("跟随主节点", False)
        phase("edge_follow_child", external, "B", parent=main)

        def save_network(desired):
            previous = status()
            radio = "el('#ipv6-policy input[value=" + desired + "]')"
            js(radio + ".click()")
            expect("edge_network_saved_" + desired,
                   "!el('#ipv6-policy').disabled && " + radio + ".checked")
            after = status()
            data = config()
            check("edge_network_applied_" + desired, after["running"] and after["engine_pid"] != previous["engine_pid"]
                  and after["generation"] == previous["generation"] + 1 and data["logLevel"] == "Info"
                  and data["dns"] == {"mode": "Direct"}
                  and all(("IPv6" in item["supportedAddressFamilies"]) == (desired == "dual")
                          for item in data["proxies"]))
        save_network("dual")
        phase("edge_activated_ipv6", main, "B", family="ipv6")
        save_network("auto")
        phase("edge_reenabled_child", external, "B", parent=main)
        page.send("Browser.close", {})
        process.wait(timeout=20)
