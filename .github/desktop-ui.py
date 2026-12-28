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

profile = json.loads((ROOT/"sync/ruleproxy.json").read_text(encoding="utf8"))
docs = {}
events = []
blocked = None


class Collection(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def authenticate(self):
        assert self.headers.get("Authorization") == "Basic " + base64.b64encode(b"ci:fixture").decode()
        assert self.path == ("/collection/" if self.command == "PROPFIND" else "/collection/ruleproxy.json")
        events.append(self.command)

    def do_PROPFIND(self):
        self.authenticate()
        assert self.headers["Depth"] == "0"
        self.send_response(207)
        self.end_headers()

    def do_GET(self):
        self.authenticate()
        if blocked:
            return self.send_error(blocked)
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
    global blocked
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
        for server in (remote,panel):
            threading.Thread(target=server.serve_forever,daemon=True).start()
            stack.callback(server.shutdown)
        pw = stack.enter_context(sync_playwright())
        channel = "msedge" if os.name == "nt" else "chrome"
        browser = pw.chromium.launch(channel=channel, headless=True)
        stack.callback(browser.close)
        page = browser.new_page(viewport={"width":1440,"height":1024})
        page.set_default_timeout(12000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(f"http://127.0.0.1:{panel.server_port}/")
        status = page.locator("#dav-status")
        expect(page.locator("#status-title")).to_have_text("等待导入配置")
        page.click("#open-sync")
        expect(page.locator("#dav-connected")).to_be_hidden()
        page.locator("#sync-drawer").screenshot(path="desktop-setup.png")
        page.fill("#dav-url",f"https://127.0.0.1:{remote.server_port}/collection")
        page.fill("#dav-user","ci")
        page.fill("#dav-password","fixture")


        def sync(action, result):
            page.click("#dav-"+action)
            expect(status).to_have_text(result,timeout=10000)

        sync("save","连接设置已保存")
        expect(page.locator("#dav-password")).to_have_value("")
        expect(page.locator("#dav-selection")).to_be_checked()
        expect(page.locator("#dav-dns")).to_be_checked()
        expect(page.locator("#dav-push")).to_be_disabled()
        expect(page.locator("#dav-hint")).to_contain_text("导入配置")
        assert not events
        sync("check","连接成功 · 目录中暂无配置")
        assert events == ["GET","PROPFIND"] and not docs
        blocked = 401
        sync("check","WebDAV 401 · 请检查用户名和应用密码")
        blocked = None
        page.click("#dav-edit")
        for field in ("user","password","url"):
            expect(page.locator("#dav-"+field)).to_have_value("")
        page.click("#dav-cancel")
        page.click("#open-config")
        page.fill("#yaml-input",profile["yaml"])
        page.click("#import-button")
        names = page.locator(".node-card-select strong")
        expect(names).to_have_text(["A","B"])
        page.locator(".node-card-select").nth(1).press("Alt+ArrowUp")
        expect(names).to_have_text(["B","A"])
        for sort in ("delay","stability","download","upload","custom"):
            page.select_option("#node-sort",sort)
        page.reload()
        expect(names).to_have_text(["B","A"])
        page.click("#open-sync")
        sync("push","上传并回读校验成功")
        key = "/collection/ruleproxy.json"
        doc = json.loads(docs[key])
        assert doc["order"] == ["B","A"] and doc["selected"] == "A"
        assert yaml.safe_load(doc["yaml"])["dns"]["enable"]
        sync("check","连接成功 · 云端配置有效")
        other = dict(doc, selected="B", yaml=doc["yaml"].replace("1.1.1.1", "8.8.8.8"))
        for field, selection, dns in (("selection",False,True), ("dns",False,False),
                                      ("selection",True,False), ("dns",True,True)):
            docs[key] = json.dumps(other).encode().ljust(16384)
            before = list(events)
            page.locator("label", has=page.locator("#dav-"+field)).click()
            expect(status).to_have_text("同步范围已保存")
            assert events == before, "toggling scope must not contact the server"
            page.reload()
            page.click("#open-sync")
            expect(page.locator("#dav-selection")).to_be_checked(checked=selection)
            expect(page.locator("#dav-dns")).to_be_checked(checked=dns)
            sync("push","上传并回读校验成功")
            result = json.loads(docs[key])
            assert result["selected"] == ("A" if selection else "B")
            assert ("1.1.1.1" if dns else "8.8.8.8") in result["yaml"]
            assert len(docs[key]) == 16384 and events[-3:] == ["GET","PUT","GET"]
            print("PASS",channel,"persisted DAV scope",selection,dns)
        doc["selected"] = "B"
        docs[key] = json.dumps(doc).encode().ljust(16384)
        sync("merge","合并并校验成功")
        assert len(docs[key]) == 16384 and events[-2:] == ["PUT","GET"]
        expect(page.locator(".is-selected .node-card-select strong")).to_have_text("B")
        sync("pull","已拉取并验证")
        page.locator("#sync-drawer").screenshot(path="desktop-sync.png")
        page.locator(".nodes-panel").screenshot(path="desktop-nodes.png")
        def capture(name, width, height, scheme, anchor):
            page.emulate_media(color_scheme=scheme, reduced_motion="reduce")
            page.set_viewport_size({"width":width,"height":height})
            page.evaluate("window.scrollTo({top:0,behavior:'instant'})")
            if anchor:
                page.locator(anchor).evaluate("el=>el.scrollIntoView({behavior:'instant',block:'start'})")
            page.screenshot(path=f"desktop-{name}.png",animations="disabled")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), (name,width)
            for selector in ("#capture-mode","#dav-connected",".node-card-select","#dav-check","#dav-merge"):
                box = page.locator(selector).first.bounding_box()
                assert box and box["x"] >= 0 and box["x"] + box["width"] <= width, (name,selector,box)

        capture("home",1440,1024,"light",None)
        capture("narrow",390,844,"light","#sync-drawer")
        capture("night",960,860,"dark","#sync-drawer")
        if os.name == "nt":
            from ruleproxy.system_proxy import _win_read
            before_proxy = _win_read()
            page.check('#capture-mode input[value="global"]')
            expect(page.locator("#capture-mode-detail")).to_contain_text("遵循系统代理")
            expect(page.locator("#stop-button")).to_be_hidden()
            expect(page.locator("#start-button")).to_be_enabled()
            expect(page.locator("#protection-drawer")).not_to_have_attribute("open","")
            expect(page.locator("#discovery-drawer")).not_to_have_attribute("open","")
            def change_core(action):
                with page.expect_response(lambda r: r.url.endswith("/api/" + action), timeout=55000) as reply:
                    page.click("#" + action + "-button")
                if not reply.value.ok:
                    # The error payload is the same structured error as the
                    # panel exposes. Never print successful state or its token.
                    reason = reply.value.json().get("error", "")[:300]
                    raise RuntimeError(f"Desktop {action} returned {reply.value.status}: {reason}")
            change_core("start")
            expect(page.locator("#status-title")).to_have_text("核心正在运行",timeout=30000)
            expect(page.locator("#start-button")).to_be_hidden()
            expect(page.locator("#stop-button")).to_be_enabled()
            expect(page.locator('#capture-mode input[value="applications"]')).to_be_disabled()
            expect(page.locator("#dav-pull")).to_be_disabled()
            expect(page.locator("#dav-merge")).to_be_disabled()
            assert _win_read()["ProxyEnable"][0] == 1
            assert str(manager.mixed_port) in _win_read()["ProxyServer"][0]
            capture("running",1440,1024,"dark",None)
            change_core("stop")
            expect(page.locator("#status-title")).to_have_text("配置已就绪",timeout=30000)
            assert _win_read() == before_proxy
            expect(page.locator("#stop-button")).to_be_hidden()
            expect(page.locator("#start-button")).to_be_enabled()
            page.check('#capture-mode input[value="applications"]')
            expect(page.locator("#capture-mode-detail")).to_contain_text("辅助路径")
            print("PASS Edge global start / lock / stop / exact WinINet restoration")
        sync("forget","已清除本机同步设置")
        expect(page.locator("#dav-account")).to_be_visible()
        expect(page.locator("#capture-mode input")).to_have_count(2)
        expect(page.locator("#app-guard-toggle, #advanced-network-settings, #local-ipc-row")).to_have_count(0)
        if os.name == "nt":
            expect(page.locator('#ipv6-policy input[value="auto"]')).to_be_checked()
            for choice in ("dual", "ipv4", "auto"):
                with page.expect_response(lambda r: r.url.endswith("/windows/network")) as reply:
                    page.check(f'#ipv6-policy input[value="{choice}"]')
                assert reply.value.ok and manager.settings["windows_network"]["ipv6"] == choice
            page.locator(".background-panel").screenshot(path="desktop-network.png", animations="disabled")
        else:
            expect(page.locator("#ipv6-row")).to_be_hidden()
        # No real user program is run. Persist card choices through the live panel API.
        with tempfile.TemporaryDirectory(dir=ROOT.parent) as app_home:
            image = Path(app_home) / ("Editor.exe" if os.name == "nt" else "editor")
            image.write_bytes(b"selection only")
            image.chmod(0o755)
            manager.add_app({"label": "Editor", "path": str(image), "adapter": "environment"})
            page.reload()
            expect(page.locator(".app-node")).to_contain_text("跟随主节点")
            if os.name == "nt":
                scope = page.locator(".route-scope")
                expect(scope.locator("input")).to_have_count(4)
                for choice in ("directory", "children", "exact", "auto"):
                    with page.expect_response(lambda response: response.url.endswith("/scope")) as reply:
                        scope.locator(f'input[value="{choice}"]').check()
                    assert reply.value.ok and manager.settings["apps"][0].get("windows_scope", "auto") == choice
                    expect(scope.locator(f'input[value="{choice}"]')).to_be_checked()
            for mode in ("applications", "global"):
                page.check(f'#capture-mode input[value="{mode}"]')
                expect(page.locator('#capture-mode input:checked')).to_have_value(mode)
                expect(page.locator(".app-node")).to_be_enabled()
                page.locator(".app-node").click()
                expect(page.locator(".picker-option")).to_have_count(3)
                page.locator(".node-picker").screenshot(path=f"desktop-node-picker-{mode}.png",animations="disabled")
                page.locator(".picker-name", has_text="A").first.click()
                expect(page.locator(".app-node")).to_contain_text("固定节点")
                assert manager.settings["apps"][0]["proxy_node"] == "A"
                assert manager.compiled.selected_node == "B"
                page.reload()
                expect(page.locator(".node-choice")).to_have_text("A")
                page.locator(".app-node").click()
                page.locator(".picker-option").first.click()
                expect(page.locator(".app-node")).to_contain_text("跟随主节点")
                assert "proxy_node" not in manager.settings["apps"][0]
            page.check('#capture-mode input[value="applications"]')
            expect(page.locator(".app-node")).to_be_enabled()
            manager.change_app(manager.settings["apps"][0]["id"], delete=True)
            print("PASS",channel,"all capture modes, per-card node, persisted pins and scopes")
        # Visual fixture only. Do not install or launch a real browser profile here.
        def with_apps(route):
            original=route.fetch()
            data=original.json()
            data["nodes"]=[dict(name=city,type="socks5") for city in (
                "东京 · 01", "新加坡 · 02", "洛杉矶 · 03", "伦敦 · 04", "法兰克福 · 05", "首尔 · 06",
                "香港 · 07", "悉尼 · 08", "Singapore · "+"Long name · "*9)]
            data["selected_node"]="东京 · 01"
            data["apps"]=[dict(
                id="view-"+str(index), label=label, path=r"C:\Browser\browser.exe" if os.name=="nt" else "/opt/browser/browser",
                adapter="chromium", enabled=True, active=False, cleanup_pending=False, profile_preparing=False,
                recommended_scope="exact", effective_scope="children", windows_scope="children",
                proxy_node="新加坡 · 02" if index else None,
                use_original_data=index==0, web_app=dict(browser="chrome",profile_directory="Profile 1",
                    app_id=char*32,start_url="https://example.org/app"))
                for index,(label,char) in enumerate((("文档空间 · 同步与协作","a"),("工作日历","b")))]
            route.fulfill(response=original,json=data)
        page.route("**/api/state*",with_apps)
        page.reload()
        expect(page.locator("#apps-list .app-row")).to_have_count(2)
        for width in (390,1024):
            page.emulate_media(color_scheme="light")
            page.set_viewport_size({"width":width,"height":940})
            note=page.locator("#apps-list .app-web-note").first
            summary=page.locator(".app-data-details > summary").first
            expect(note).to_be_hidden()
            summary.focus()
            summary.press("Enter")
            expect(note).to_be_visible()
            expect(note).to_contain_text("原所属 Profile")
            assert note.evaluate("el => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight + 1")
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.locator("#apps-list").screenshot(path=f"desktop-apps-{width}.png",animations="disabled")
            summary.press("Space")
            expect(note).to_be_hidden()
        page.evaluate("document.activeElement.blur()")
        for width, scheme in ((1440, "light"), (960, "dark"), (390, "light"), (320, "dark")):
            page.emulate_media(color_scheme=scheme)
            page.set_viewport_size({"width":width,"height":950})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert page.locator(".app-row").evaluate_all("cards => cards.every(el=>el.scrollWidth <= el.clientWidth + 1)")
            assert page.locator(".route-scope span").evaluate_all("options => options.every(el=>el.scrollWidth <= el.clientWidth + 1)")
            page.locator("#apps").screenshot(path=f"desktop-cards-{width}.png",animations="disabled")
        page.locator(".app-node").last.click()
        search=page.locator("#node-picker-query")
        expect(search).to_be_focused()
        expect(page.locator('.picker-option[aria-pressed="true"]')).to_contain_text("新加坡")
        search.fill("SINGAPORE")
        expect(page.locator(".picker-option")).to_have_count(2)
        assert page.locator("#node-picker").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        search.fill("no match for this")
        expect(page.locator(".picker-option")).to_have_count(1)
        expect(page.locator(".picker-empty")).to_be_visible()
        search.fill("")
        page.set_viewport_size({"width":1440,"height":960})
        page.emulate_media(color_scheme="light")
        assert page.locator(".picker-detail").evaluate_all("items => items.every(el => el.scrollWidth <= el.clientWidth + 1)")
        page.locator(".node-picker").screenshot(path="desktop-node-search.png", animations="disabled")
        page.keyboard.press("Escape")
        expect(page.locator("#node-picker")).not_to_be_visible()
        expect(page.locator(".app-node").last).to_be_focused()
        print("PASS",channel,"node search, narrow layouts and keyboard focus return")

        # Visual fixture for packet loss / jitter / throughput telemetry cards & stability sort.
        page.unroute("**/api/state*", with_apps)
        telemetry_nodes = [
            {"name": "东京 · 01", "type": "vless"},
            {"name": "新加坡 · 02", "type": "hysteria2"},
            {"name": "洛杉矶 · 03", "type": "trojan"},
            {"name": "香港 · 04", "type": "wireguard"},
        ]
        telemetry_map = {
            "东京 · 01": {"name": "东京 · 01", "reachable": True, "delay": 42, "loss_pct": 0.0, "jitter_ms": 1.4, "probe_kind": "tcp", "download_peak_mbps": 248.6, "upload_peak_mbps": 92.3},
            "新加坡 · 02": {"name": "新加坡 · 02", "reachable": True, "delay": 78, "loss_pct": 2.5, "jitter_ms": 6.8, "probe_kind": "tunnel", "download_peak_mbps": 184.2, "upload_peak_mbps": 68.5},
            "洛杉矶 · 03": {"name": "洛杉矶 · 03", "reachable": True, "delay": 168, "loss_pct": 12.5, "jitter_ms": 24.3, "probe_kind": "tcp", "download_peak_mbps": 62.4, "upload_peak_mbps": 18.9},
            "香港 · 04": {"name": "香港 · 04", "reachable": True, "delay": 28, "loss_pct": 0.0, "jitter_ms": 0.9, "probe_kind": "tunnel", "download_peak_mbps": 312.0, "upload_peak_mbps": 118.4},
        }
        def with_telemetry(route):
            original = route.fetch()
            data = original.json()
            data["running"] = True
            data["nodes"] = telemetry_nodes
            data["node_order"] = [n["name"] for n in telemetry_nodes]
            data["selected_node"] = "东京 · 01"
            data["apps"] = []
            route.fulfill(response=original, json=data)

        def mock_speedtest(route):
            body = json.loads(route.request.post_data or "{}")
            payload = telemetry_map.get(body.get("name"), {"name": body.get("name"), "reachable": False, "delay": None})
            route.fulfill(status=200, content_type="application/json", body=json.dumps(payload))

        page.route("**/api/state*", with_telemetry)
        page.route("**/api/node-speedtest", mock_speedtest)
        page.reload()
        expect(page.locator("#speedtest-nodes-button")).to_be_enabled()
        page.click("#speedtest-nodes-button")
        expect(page.locator(".node-stability-row")).to_have_count(4, timeout=10000)
        page.select_option("#node-sort", "stability")
        expect(page.locator(".node-card-select strong").first).to_have_text("香港 · 04")
        expect(page.locator(".node-card-select strong").last).to_have_text("洛杉矶 · 03")
        for width, scheme in ((1440, "light"), (960, "dark"), (390, "light"), (320, "dark")):
            page.emulate_media(color_scheme=scheme, reduced_motion="reduce")
            page.set_viewport_size({"width": width, "height": 950})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), ("telemetry", width, scheme)
            assert page.locator(".node-card").evaluate_all("cards => cards.every(el => el.scrollWidth <= el.clientWidth + 1)"), ("telemetry-card", width, scheme)
            page.locator(".nodes-panel").screenshot(path=f"desktop-nodes-telemetry-{width}-{scheme}.png", animations="disabled")
        print("PASS", channel, "packet loss / jitter telemetry cards, stability sort and responsive screenshots")
        assert not errors,errors
        print("PASS",channel,"reorder, reload, all sort modes, HTTPS save / push / merge / pull / forget", events)


if __name__ == "__main__":
    main()
