"""Use the public desktop UI over HTTP and a temporary private TLS collection."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import base64
import hashlib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading

from playwright.sync_api import sync_playwright, expect
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ruleproxy.manager import Manager
from ruleproxy.server import PanelServer

profile = json.loads((ROOT/"sync/profile.json").read_text(encoding="utf8"))
docs = {}
events = []


class Collection(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def authenticate(self):
        assert self.headers.get("Authorization") == "Basic " + base64.b64encode(b"ci:fixture").decode()
        assert self.path == "/collection/ruleproxy.json"
        events.append(self.command)

    def do_GET(self):
        self.authenticate()
        body = docs.get(self.path)
        if not body:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("ETag", '"' + hashlib.sha256(body).hexdigest() + '"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        self.authenticate()
        old = docs.get(self.path, b"")
        if old:
            assert self.headers.get("If-Match") == '"' + hashlib.sha256(old).hexdigest() + '"'
        else:
            assert self.headers.get("If-None-Match") == "*"
        data = self.rfile.read(int(self.headers["Content-Length"]))
        docs[self.path] = data + old[len(data):]
        self.send_response(204)
        self.end_headers()


def main():
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert, key = temp/"dav.crt", temp/"dav.key"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=loopback",
                        "-addext","subjectAltName=IP:127.0.0.1","-keyout",key,"-out",cert], check=True, stderr=subprocess.DEVNULL)
        os.environ["SSL_CERT_FILE"] = str(cert)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        remote = stack.enter_context(ThreadingHTTPServer(("127.0.0.1",0),Collection))
        remote.socket = ctx.wrap_socket(remote.socket,server_side=True)
        panel = stack.enter_context(PanelServer(0))
        manager = panel.manager = Manager(temp/"panel",panel.server_port)
        stack.callback(manager.close)
        manager.import_yaml(profile["yaml"])
        for server in (remote,panel):
            threading.Thread(target=server.serve_forever,daemon=True).start()
            stack.callback(server.shutdown)
        pw = stack.enter_context(sync_playwright())
        browser = pw.chromium.launch(channel="chrome",headless=True)
        stack.callback(browser.close)
        page = browser.new_page(viewport={"width":1440,"height":1024})
        page.set_default_timeout(12000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(f"http://127.0.0.1:{panel.server_port}/")
        names = page.locator(".node-card-select strong")
        expect(names).to_have_text(["A","B"])
        page.locator(".node-card-select").nth(1).press("Alt+ArrowUp")
        expect(names).to_have_text(["B","A"])
        for sort in ("delay","download","upload","custom"):
            page.select_option("#node-sort",sort)
        page.reload()
        expect(names).to_have_text(["B","A"])
        page.locator("summary",has_text="WebDAV").click()
        page.fill("#dav-url",f"https://127.0.0.1:{remote.server_port}/collection")
        page.fill("#dav-user","ci")
        page.fill("#dav-password","fixture")
        page.check("#dav-selection")
        page.check("#dav-dns")
        status = page.locator("#dav-status")

        def sync(action, result):
            page.click("#dav-"+action)
            expect(status).to_have_text(result,timeout=10000)

        sync("save","连接设置已保存")
        expect(page.locator("#dav-password")).to_have_value("")
        sync("push","上传并回读校验成功")
        key = "/collection/ruleproxy.json"
        doc = json.loads(docs[key])
        assert doc["order"] == ["B","A"] and doc["selected"] == "A"
        assert yaml.safe_load(doc["yaml"])["dns"]["enable"]
        doc["selected"] = "B"
        docs[key] = json.dumps(doc).encode().ljust(16384)
        sync("merge","合并并校验成功")
        assert len(docs[key]) == 16384 and events[-2:] == ["PUT","GET"]
        expect(page.locator(".is-selected .node-card-select strong")).to_have_text("B")
        sync("pull","已拉取并验证")
        page.locator("details",has=page.locator("#dav-status")).screenshot(path="desktop-sync.png")
        page.locator(".nodes-panel").screenshot(path="desktop-nodes.png")
        sync("forget","已清除本机同步设置")
        assert not errors,errors
        print("PASS Chrome reorder, reload, all sort modes, HTTPS save / push / merge / pull / forget", events)


if __name__ == "__main__":
    main()
