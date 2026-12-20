"""Drive an unprivileged VPN with two distinct HTTP gateways and a real TLS WebDAV collection."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from ruleproxy.manager import Manager
from ruleproxy.webdav import decode
import yaml

PKG = "org.ruleproxy.android.debug"
OUT = Path("ci/screens")
dav = {}
events = []
traffic = []
snap = {}
errors = []
fault = None
stop = threading.Event()


def tag(data):
    return '"' + hashlib.sha256(data).hexdigest() + '"'


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, code, data=b"", etag=None):
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        if etag:
            self.send_header("ETag", etag)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def check(self):
        assert self.path in ("/ruleproxy.json", "/ruleproxy_android_apps.json")
        assert self.headers.get("Authorization") == "Basic " + base64.b64encode(b"ci:fixture").decode()
        events.append((self.command, self.path))

    def do_PROPFIND(self):
        assert self.path == "/" and self.headers["Depth"]=="0"
        assert self.headers["Authorization"] == "Basic " + base64.b64encode(b"ci:fixture").decode()
        events.append((self.command,self.path))
        self.reply(207,b'<D:multistatus xmlns:D="DAV:"/>')

    def do_PUT(self):
        self.check()
        old = dav.get(self.path, b"")
        assert self.headers.get("If-Match" if old else "If-None-Match") == (tag(old) if old else "*")
        data = self.rfile.read(int(self.headers["Content-Length"]))
        json.loads(data)
        if fault=="conflict":
            return self.reply(412)
        if fault=="corrupt":
            data=data.rstrip()+b"!"
        # Deliberately reproduce a storage provider that leaves the old tail in place.
        dav[self.path] = data + old[len(data):]
        self.reply(204)

    def do_CONNECT(self):
        # No external forwarding. Read the tunneled HTTP request on this connection.
        assert self.server.server_port in (18880, 18881)
        self.reply(200)
        self.close_connection = False

    def proxy(self):
        port = self.server.server_port
        method = self.command
        path = self.path
        traffic.append((port, method, path))
        print("gateway",port,method,path,flush=True)
        if path.endswith("/generate_204"):
            time.sleep(.06)
            self.reply(204)
        elif path.endswith("/down"):
            time.sleep(.45)
            self.reply(200,b"r" * 8388608)
        elif path.endswith("/up"):
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                count=0
                while True:
                    n=int(self.rfile.readline(80).split(b";")[0],16)
                    if not n:
                        assert self.rfile.readline(80)==b"\r\n"
                        break
                    assert len(self.rfile.read(n))==n and self.rfile.read(2)==b"\r\n"
                    count+=n
            else:
                count=len(self.rfile.read(int(self.headers["Content-Length"])))
            assert 0 < count <= 16 * 1024 * 1024
            self.reply(200,b"ok")
        elif path.endswith("/live"):
            self.reply(200, b"online-A" if port == 18880 else b"wrong-node")
        else:
            self.reply(404)

    do_HEAD = do_POST = proxy

    def do_GET(self):
        if self.server.server_port != 18443:
            return self.proxy()
        self.check()
        if fault=="unauthorized":
            return self.reply(401)
        if self.path not in dav:
            return self.reply(404)
        data=dav[self.path]
        self.reply(200,data,tag(data))


def start_hosts():
    for port in (18880,18881,18443):
        server = ThreadingHTTPServer(("127.0.0.1",port),Handler)
        if port==18443:
            temp=Path(os.environ["RUNNER_TEMP"])
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(temp/"dav.crt",temp/"dav.key")
            server.socket=ctx.wrap_socket(server.socket,server_side=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()


def adb(*args):
    return subprocess.check_output(["adb",*map(str,args)],timeout=25).decode(errors="replace").strip()


def screenshot(name):
    (OUT/(name+".png")).write_bytes(subprocess.check_output(["adb","exec-out","screencap","-p"],timeout=20))


def tree():
    xml=adb("exec-out","uiautomator","dump","/dev/tty")
    if "<hierarchy" not in xml or "</hierarchy>" not in xml:
        return []
    root=ET.fromstring(xml[xml.index("<hierarchy"):xml.index("</hierarchy>")+12])
    # Some API 33 accessibility trees expose a label with an
    # empty rectangle but keep its real touch target on the parent.
    for parent in root.iter("node"):
        if parent.get("clickable")!="true" or parent.get("bounds")=="[0,0][0,0]":
            continue
        for child in parent:
            if (child.get("package")==PKG and child.get("text")
                    and child.get("bounds")=="[0,0][0,0]"):
                child.set("bounds",parent.get("bounds"))
    nodes=[x.attrib for x in root.iter("node")]
    snap["ui"]=[x["text"] for x in nodes if x["text"] and x.get("password")!="true"]
    return nodes


def wait(predicate, label, timeout=32):
    end=time.time()+timeout
    while time.time()<end:
        nodes=tree()
        if any(n.get("text") == "Pixel Launcher isn't responding" for n in nodes):
            print("System launcher stalled during boot, dismissing its dialog")
            press(next(n for n in nodes if n["text"] == "Close app"))
            continue
        found=predicate(nodes)
        if found:
            return found
        time.sleep(.4)
    raise AssertionError((label,snap.get("ui")))


def find(label, index=0):
    def match(nodes):
        choices=[n for n in nodes if n["text"]==label or n["content-desc"]==label]
        return choices[index] if choices and -len(choices)<=index<len(choices) else None
    return wait(match,label)


def press(node):
    x,y,a,b=map(int,re.findall(r'\d+',node["bounds"]))
    adb("shell","input","tap",(x+a)//2,(y+b)//2)
    time.sleep(.35)


def tap(label,index=0):
    print("tap",label,index)
    press(find(label,index))


def enter(index,value):
    def fields(nodes):
        return [n for n in nodes if n["class"].endswith("EditText")]
    for attempt in range(3):
        node=wait(fields,"input")[index]
        if node.get("text")==value:
            return
        press(node)
        node=wait(fields,"focused input")[index]
        if node.get("focused")!="true":
            continue
        adb("shell","input","text",value)
        time.sleep(.4)
        if "mInputShown=true" in adb("shell","dumpsys","input_method"):
            adb("shell","input","keyevent","BACK")
            time.sleep(.4)
        node=wait(fields,"filled input")[index]
        if node.get("password")=="true" or node.get("text")==value:
            return
        if node.get("text"):
            raise AssertionError("Unexpected field contents")
    raise AssertionError("Could not focus input")


def live():
    while not stop.is_set():
        try:
            value=adb("shell",r"""printf 'GET /live HTTP/1.1\r\nHost: check.example.net\r\nConnection: close\r\n\r\n' | toybox nc -w 4 192.0.2.10 8080""")
            assert "online-A" in value, value[:120]
        except BaseException as exc:
            errors.append(str(exc))
            break
        stop.wait(.55)


def vpn_consent(positive):
    button = "android:id/button1" if positive else "android:id/button2"
    labels = ("OK","Allow","允许","确定") if positive else ("Cancel","取消")
    press(wait(lambda ns: next((n for n in ns if n["resource-id"]==button or n["text"] in labels),None),"VPN permission"))


def marker():
    return adb("shell",f"run-as {PKG} sh -c 'if test -f no_backup/vpn-session; then echo yes; else echo no; fi'")=="yes"


def unlock_test_profile(pin):
    # The one PIN just enrolled by test_resume on this ephemeral API 35 AVD.
    # SystemUI may still be changing windows at sys.boot_completed. Wait
    # for its number pad instead of racing it with a synthetic text event.
    assert pin=="5832" and os.environ.get("GITHUB_ACTIONS")=="true"
    assert adb("shell","getprop","ro.kernel.qemu")=="1"
    adb("shell","input","keyevent","KEYCODE_WAKEUP")
    time.sleep(3)
    adb("shell","input","swipe",540,1750,540,180,350)
    def keypad(nodes):
        keys={}
        for node in nodes:
            if node.get("package")!="com.android.systemui":
                continue
            name=node.get("resource-id","").rsplit("/",1)[-1]
            for digit in set(pin):
                if name=="key"+digit or node.get("text")==digit or node.get("content-desc")==digit:
                    keys[digit]=node
            if name in ("key_enter","key_enter_btn") or node.get("content-desc") in ("Enter","OK"):
                keys["submit"]=node
        if set(pin)<=keys.keys():
            return keys
    try:
        keys=wait(keypad,"SystemUI test PIN keypad",10)
    except AssertionError:
        adb("shell","wm","dismiss-keyguard")
        keys=wait(keypad,"SystemUI test PIN keypad",25)
    screenshot("18-locked-boot")
    for digit in pin:
        press(keys[digit])
    if "submit" in keys:
        press(keys["submit"])
    else:
        adb("shell","input","keyevent","KEYCODE_ENTER")
    end=time.monotonic()+40
    while "RUNNING_UNLOCKED" not in adb("shell","dumpsys","user"):
        if time.monotonic()>=end:
            raise AssertionError("AOSP test profile did not unlock")
        time.sleep(1)
    print("PASS first unlock completed via the system PIN keypad")


def reboot(pin=None):
    assert os.environ.get("GITHUB_ACTIONS")=="true" and adb("shell","getprop","ro.kernel.qemu")=="1"
    count=int(adb("shell","settings","get","global","boot_count"))
    adb("reboot")
    subprocess.run(["adb","wait-for-device"],timeout=180,check=True)
    end=time.monotonic()+180
    while time.monotonic()<end:
        try:
            if (adb("shell","getprop","sys.boot_completed")=="1"
                    and int(adb("shell","settings","get","global","boot_count"))>count):
                adb("shell","input","keyevent","KEYCODE_WAKEUP")
                if pin is not None:
                    events_since(0,"Deferred until unlock",40)
                    assert "RUNNING_LOCKED" in adb("shell","dumpsys","user")
                    assert not child_core() and not process(PKG+":vpn")
                    assert "isForeground=true" not in adb("shell","dumpsys","activity","services",PKG)
                    print("PASS locked boot defers profile access and starts no tunnel until first unlock")
                    unlock_test_profile(pin)
                adb("shell","wm","dismiss-keyguard")
                assert adb("shell","id","-u")=="2000"
                return
        except (subprocess.CalledProcessError,ValueError):
            pass
        time.sleep(2)
    raise AssertionError("AOSP did not reboot")


def foreground():
    state=adb("shell","dumpsys","activity","activities")
    return [line for line in state.splitlines() if "ResumedActivity" in line and PKG in line]


def background_tunnel(name):
    end=time.monotonic()+80
    while time.monotonic()<end:
        if marker() and "isForeground=true" in adb("shell","dumpsys","activity","services",PKG):
            break
        time.sleep(1)
    else:
        raise AssertionError(name+" did not restore the VPN")
    assert not foreground(), "auto connect must not open the app"
    assert "isForeground=true" in adb("shell","dumpsys","activity","services",PKG)
    response=adb("shell",r"""printf 'GET /live HTTP/1.1\r\nHost: check.example.net\r\nConnection: close\r\n\r\n' | toybox nc -w 5 192.0.2.10 8080""")
    assert "wrong-node" in response and traffic[-1][0]==18881
    print("PASS",name,"background VPN, no foreground activity, shell UID via selected node B")


def process(name):
    value=adb("shell",f"pidof {name} || true")
    assert not value or value.isdecimal(),(name,value)
    return int(value) if value else None


def child_core():
    procs=adb("shell","ps -A -o PID,PPID,NAME")
    found=[(int(parts[0]),int(parts[1])) for line in procs.splitlines()
           if len(parts:=line.split())==3 and parts[2].endswith("libmihomo.so")]
    assert len(found)<=1,("duplicate or orphaned cores",found)
    if found:
        assert found[0][1]==process(PKG+":vpn"),found
        return found[0][0]


def kill_own_debug(pid):
    # Only the instrumented app's own UID in the disposable hosted emulator.
    assert PKG.endswith(".debug") and os.environ.get("GITHUB_ACTIONS")=="true"
    assert adb("shell","getprop","ro.kernel.qemu")=="1"
    assert isinstance(pid,int) and pid>1
    adb("shell","run-as",PKG,"/system/bin/kill","-9",pid)


def vpn_interface():
    # Unprivileged shell cannot issue netlink dumps on recent Android.
    state=adb("shell","dumpsys","connectivity")
    names=set(re.findall(r"InterfaceName:\s*(tun\d+)",state))
    assert len(names)==1, names
    return names.pop()


def wait_traffic(port,timeout=65):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        before=len(traffic)
        try:
            value=adb("shell",r"""printf 'GET /live HTTP/1.1\r\nHost: check.example.net\r\nConnection: close\r\n\r\n' | toybox nc -w 3 192.0.2.10 8080""")
        except subprocess.CalledProcessError:
            value=""
        if value:
            assert ("online-A" if port==18880 else "wrong-node") in value,value[:80]
            assert any(p==port and path.endswith("/live") for p,_,path in traffic[before:])
            return
        time.sleep(.6)
    raise AssertionError("No selected-node traffic after recovery")


def recent_task():
    return [line for line in adb("shell","dumpsys","activity","recents").splitlines()
            if "Recent #" in line and PKG in line]


def swipe_away():
    assert recent_task(),"No task to swipe"
    # Quickstep needs its animator to finish transferring the live task to
    # the launcher before it can accept a dismiss gesture on some API 35 builds.
    scale = adb("shell","settings get global animator_duration_scale")
    try:
        adb("shell","settings put global animator_duration_scale 1")
        swipe_card()
    finally:
        if scale and scale != "null":
            adb("shell","settings put global animator_duration_scale",scale)
        else:
            adb("shell","settings delete global animator_duration_scale")


def swipe_card():
    # AOSP Quickstep can leave a non-interactive snapshot while transitioning
    # from the lockscreen. Re-enter overview if necessary. Only a real swipe
    # is valid here, never kill the app or remove the task via a shell command.
    width,height=map(int,re.findall(r"(\d+)x(\d+)",adb("shell","wm","size"))[-1])
    for attempt in range(3):
        if attempt:
            print("Overview retry",attempt,recent_task())
            adb("shell","input","keyevent","HOME")
            time.sleep(1)
            adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
            find("运行中")
        # From Home, recents uses a static snapshot instead of the live
        # app window. Exercise both transitions with real touch input.
        if attempt!=1:
            adb("shell","input","keyevent","HOME")
            time.sleep(1.25)
        adb("shell","input","keyevent","KEYCODE_APP_SWITCH")
        time.sleep(2)
        nodes=tree()
        if not attempt:
            screenshot("14-recents")
        bounds=next((x["bounds"] for x in nodes
                     if x.get("resource-id","").endswith((":id/snapshot",":id/task_view"))
                     and "RuleProxy" in x.get("content-desc","")),None)
        x,start=width//2,int(height*.61)
        if bounds:
            l,t,r,b=map(int,re.findall(r"\d+",bounds))
            if b-t>height//3:
                x,start=(l+r)//2,t+(b-t)*2//3
        for duration in (320,180,500):
            adb("shell","input","touchscreen","swipe",x,start,x,height//22,duration)
            time.sleep(2)
            if not recent_task():
                break
        if not recent_task():
            break
    assert not recent_task(),("RuleProxy still in recents",recent_task())
    adb("shell","input","keyevent","HOME")
    assert not foreground()


def events_since(offset,pattern,timeout=32):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        output=logs()[offset:]
        found=re.search(pattern,output)
        if found:
            return found
        time.sleep(.5)
    raise AssertionError((pattern,output[-1800:]))


def logs():
    return adb("shell","logcat -d -v raw -s RuleProxy:I '*:S'")


def test_network():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and adb("shell","getprop","ro.kernel.qemu")=="1"
    def offline():
        adb("shell","cmd connectivity airplane-mode enable")
        adb("shell","svc wifi disable")
        adb("shell","svc data disable")
        time.sleep(4)
        print("Offline connectivity", [line.strip()[:170] for line in
            adb("shell","dumpsys connectivity").splitlines() if "Active default network" in line or "NetworkAgentInfo{" in line][:6])
    def online():
        adb("shell","cmd connectivity airplane-mode disable")
        adb("shell","svc data enable")
        adb("shell","svc wifi enable")
    try:
        offline()
        tap("启动")
        find("等待网络")
        screenshot("16-offline-start")
        time.sleep(10)
        assert not child_core() and not marker()
        assert "isForeground=true" in adb("shell","dumpsys","activity","services",PKG)
        start=len(logs())
    finally:
        online()
    find("运行中")
    wait_traffic(18881)
    before=events_since(start,r"Underlying network=(\d+) ok=true").group(1)
    print("PASS offline cold start waits for a real callback and connects without another tap")
    vpn,core,tun=process(PKG+":vpn"),child_core(),vpn_interface()
    start=len(logs())
    try:
        offline()
        find("等待网络")
        events_since(start,"Underlying network=null ok=true")
        start=len(logs())
    finally:
        online()
    after=events_since(start,r"Underlying network=(\d+) ok=true").group(1)
    assert before!=after, ("Expected a different underlying network",before,after)
    events_since(start,"Network reset ok=true")
    find("运行中")
    wait_traffic(18881)
    assert (process(PKG+":vpn"),child_core(),vpn_interface())==(vpn,core,tun)
    print("PASS setUnderlyingNetworks on loss and recovery, DNS and connection reset, same live VPN and core",before,"->",after)
    tap("停止")
    find("启动")
    # Stop while suspended on the cold-start network callback. A later
    # network must not resurrect the request or open the app.
    try:
        offline()
        tap("启动")
        find("等待网络")
        tap("停止")
        find("启动")
        adb("shell","input keyevent HOME")
    finally:
        online()
    end=time.monotonic()+35
    while time.monotonic()<end:
        if re.search(r"Active default network:\s*\d+",adb("shell","dumpsys connectivity")):
            break
        time.sleep(.5)
    else:
        raise AssertionError("Test uplink did not recover")
    time.sleep(5)
    assert not marker() and not child_core() and not foreground()
    assert adb("shell",f"run-as {PKG} sh -c 'test ! -f no_backup/vpn-requested && echo cancelled'")=="cancelled"
    assert "isForeground=true" not in adb("shell","dumpsys","activity","services",PKG)
    print("PASS explicit Stop during offline startup cancels the request across a real network return")
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("启动")


def test_tile():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and adb("shell","getprop","ro.kernel.qemu")=="1"
    component=PKG+"/org.ruleproxy.ProxyTile"
    spec=f"custom({component})"
    def tiles():
        return adb("shell","settings get secure sysui_qs_tiles").split(",")
    def verify_added(expected):
        end=time.monotonic()+10
        while time.monotonic()<end:
            current=tiles()
            if (spec in current)==expected:
                return current
            time.sleep(.3)
        raise AssertionError(("SystemUI tile registration",expected,current))
    original=tiles()
    assert spec not in original
    adb("shell","input keyevent HOME")
    time.sleep(1)
    try:
        # SystemUI on Android 15 reverts direct writes to sysui_qs_tiles.
        # Register through StatusBarManagerService and check the user-visible
        # tile list before interacting with the actual Quick Settings panel.
        start=len(logs())
        adb("shell","cmd statusbar add-tile",component)
        current=verify_added(True)
        print("SystemUI tile position",current.index(spec))
        adb("shell","cmd statusbar expand-settings")
        time.sleep(1)
        screenshot("17-inactive-tile")
        events_since(start,"Tile state=1")
        start=len(logs())
        adb("shell","cmd statusbar click-tile",component)
        events_since(start,"Tile state=2")
        # ACTIVE also represents "waiting for network". During a fresh
        # uplink callback this can precede the ready marker by one event.
        # Require working traffic and the actual foreground VPN service.
        assert not foreground()
        wait_traffic(18881)
        assert marker() and child_core() and not foreground()
        assert "isForeground=true" in adb("shell","dumpsys","activity","services",PKG)
        screenshot("17-active-tile")
        start=len(logs())
        adb("shell","cmd statusbar click-tile",component)
        events_since(start,"Tile state=1")
        assert not foreground() and not marker() and not child_core()
        print("PASS SystemUI listens to the real tile, starts and stops a working VPN without opening the app")
    finally:
        adb("shell","cmd statusbar collapse")
        adb("shell","cmd statusbar remove-tile",component)
        verify_added(False)
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("启动")


def test_energy():
    tap("设置")
    adb("shell","input swipe 800 1700 800 400 350")
    tap("通知栏速度与流量统计")
    tap("首页")
    start=len(logs())
    adb("shell","input keyevent HOME")
    events_since(start,"Monitor period=15000")
    try:
        adb("shell","input keyevent KEYCODE_SLEEP")
        events_since(start,"Monitor period=60000")
        wait_traffic(18881)
    finally:
        adb("shell","input keyevent KEYCODE_WAKEUP")
        adb("shell","wm dismiss-keyguard")
    start=len(logs())
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    events_since(start,r"Monitor period=1000\b")
    find("运行中")
    print("PASS stats disabled: background 15s, screen off 60s with live traffic, dashboard resumes 1s")


def test_resilience():
    # Enter with a stopped VPN, shell UID selected and B saved. No automatic
    # boot or always-on option is needed to protect a manually started VPN.
    app=PKG+"/org.ruleproxy.MainActivity"
    tap("后台运行")
    find("始终开启 VPN")
    screenshot("13-background")
    tap("知道了")
    tap("开机自动连接")
    find("开机自动连接")
    assert "重启解锁后在后台连接 VPN，无需打开应用。" not in snap["ui"]
    assert adb("shell","settings","get","secure","always_on_vpn_app")=="null"
    tap("首页")
    test_network()
    test_tile()
    tap("启动")
    find("运行中")
    wait_traffic(18881)
    test_energy()
    vpn=process(PKG+":vpn")
    ui=process(PKG)
    core=child_core()
    tun=vpn_interface()
    assert ui and vpn and core and len({ui,vpn,core})==3
    swipe_away()
    wait_traffic(18881,10)
    assert process(PKG+":vpn")==vpn and child_core()==core and vpn_interface()==tun
    print("PASS recents swipe removed task, stable VPN process, core, interface and selected-node traffic")
    if process(PKG)!=ui:
        adb("shell","am","start","-W","-n",app)
        find("运行中")
        adb("shell","input","keyevent","HOME")
        time.sleep(1)
        ui=process(PKG)
    kill_own_debug(ui)
    time.sleep(2)
    assert process(PKG)!=ui
    wait_traffic(18881,10)
    assert process(PKG+":vpn")==vpn and child_core()==core and vpn_interface()==tun
    print("PASS UI process death independent of VPN and native core")
    kill_own_debug(core)
    wait_traffic(18881)
    assert process(PKG+":vpn")==vpn and child_core() not in (None,core) and vpn_interface()==tun
    assert marker() and not foreground()
    print("PASS core death, new process on original VPN interface, selected B, no activity")
    old_core=child_core()
    kill_own_debug(vpn)
    wait_traffic(18881)
    assert process(PKG+":vpn") not in (None,vpn) and child_core() not in (None,old_core)
    assert marker() and not foreground() and "isForeground=true" in adb("shell","dumpsys","activity","services",PKG)
    print("PASS sticky recovery without boot option, new VPN and core, app stays in background")
    adb("shell","am","start","-W","-n",app)
    find("运行中")
    find("B")
    find("选中应用 · 1")
    screenshot("15-reattached")
    tap("停止")
    find("启动")
    assert not marker()
    adb("shell","input","keyevent","HOME")
    time.sleep(5)
    assert not marker() and not child_core()
    assert "isForeground=true" not in adb("shell","dumpsys","activity","services",PKG)
    print("PASS manual stop after sticky restart, no residual core")
    adb("shell","am","start","-W","-n",app)
    tap("启动")
    find("运行中")
    wait_traffic(18881)
    adb("shell","am","force-stop",PKG)
    time.sleep(7)
    assert not process(PKG) and not process(PKG+":vpn") and not child_core()
    print("PASS Android force stop honored")
    adb("shell","am","start","-W","-n",app)
    find("启动")
    tap("设置")
    tap("开机自动连接")
    find("重启解锁后在后台连接 VPN，无需打开应用。")
    # Explicit start and stop clear a marker left by an uncatchable force-stop.
    tap("首页")
    tap("启动")
    find("运行中")
    tap("停止")
    find("启动")
    assert not marker()


def test_resume():
    apk="app/build/outputs/apk/debug/app-debug.apk"
    flags=ET.fromstring(adb("shell",f"run-as {PKG} cat /data/user_de/0/{PKG}/shared_prefs/startup.xml"))
    assert [(x.tag,x.get("name"),x.get("value")) for x in flags]==[("boolean","enabled","true")]
    print("PASS device-protected startup manifest contains the opt-in flag only")
    adb("shell","input","keyevent","HOME")
    assert os.environ.get("GITHUB_ACTIONS")=="true" and adb("shell","getprop","ro.kernel.qemu")=="1"
    # A synthetic lock on this disposable VM exercises the real locked boot
    # broadcast. Never set a device credential outside the hosted emulator.
    pin="5832"
    adb("shell","locksettings","set-pin",pin)
    reboot(pin)
    background_tunnel("actual reboot")
    adb("shell","locksettings","clear","--old",pin)
    screenshot("10-boot-background")
    prior=process(PKG+":vpn")
    assert prior
    assert "Success" in adb("install","-r","-g",apk)
    background_tunnel("in-place update")
    assert prior != process(PKG+":vpn")
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("停止")
    find("选中应用 · 1")
    screenshot("11-resumed")
    tap("停止")
    find("启动")
    assert not marker()
    adb("shell","input","keyevent","HOME")
    assert "Success" in adb("install","-r","-g",apk)
    time.sleep(6)
    assert not marker() and not foreground()
    print("PASS stopped VPN stays stopped across upgrade")
    # The only target is the disposable emulator's debug build. Revoke both
    # permissions to prove recovery works without a notification or an activity.
    assert adb("shell","getprop","ro.kernel.qemu")=="1" and PKG.endswith(".debug")
    adb("shell","pm","revoke",PKG,"android.permission.POST_NOTIFICATIONS")
    adb("shell","cmd","appops","set","--user","0",PKG,"ACTIVATE_VPN","ignore")
    # Android 15's AccessPersistence queues writes on IoThread. AppOpService
    # implements writeState() as a no-op, so write-settings alone isn't a
    # persistence barrier. Keep adb unprivileged through this whole scenario.
    adb("shell","cmd","appops","write-settings")
    def verify_revoked():
        vpn=adb("shell","cmd","appops","get","--user","0",PKG,"ACTIVATE_VPN")
        state=adb("shell","dumpsys","package",PKG)
        assert "ACTIVATE_VPN: ignore" in vpn,vpn
        assert "android.permission.POST_NOTIFICATIONS: granted=false" in state
        assert "stopped=false" in state and "enabledComponents:" in state
    verify_revoked()
    time.sleep(8)
    verify_revoked()
    adb("shell","sync")
    reboot()
    verify_revoked()
    print("PASS VPN and notification revocation persisted across a real reboot")
    end=time.monotonic()+60
    while time.monotonic()<end:
        if "needs-vpn-consent" in adb("shell",f"run-as {PKG} grep -o needs-vpn-consent shared_prefs/private.xml || true"):
            break
        time.sleep(1)
    else:
        print("VPN session",marker(),"top activity",foreground(),"process",
              adb("shell",f"pidof {PKG} || true"))
        raise AssertionError("Missing consent reminder after revocation")
    assert not marker() and not foreground()
    assert "isForeground=true" not in adb("shell","dumpsys","activity","services",PKG)
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("开机未连接，请点启动重新授权 VPN")
    screenshot("12-consent-required")
    print("PASS revoked VPN consent, notifications off, no background dialog or tunnel, in-app renewal prompt")
    tap("设置")
    find("重启解锁后在后台连接 VPN，无需打开应用。")
    tap("开机自动连接")
    find("开机自动连接")
    assert "重启解锁后在后台连接 VPN，无需打开应用。" not in snap["ui"]
    adb("shell","input","keyevent","HOME")
    reboot()
    time.sleep(12)
    assert not marker() and not foreground()
    assert "isForeground=true" not in adb("shell","dumpsys","activity","services",PKG)
    print("PASS startup switch disabled, no tunnel or UI after reboot")


def verify_settings_navigation():
    # Check the full lower card, including the rows that can start off screen.
    adb("shell","input swipe 540 1980 540 370 350")
    for language,heading,stats,theme,image in (
        ("语言","界面与体验","通知栏速度与流量统计","外观","01-interface"),
        ("Language","Display and language","Notification speed and traffic","Appearance","01-interface-en"),
    ):
        find(language)
        labels=snap["ui"]
        for label in (heading,stats,theme,language):
            assert labels.count(label)==1,(label,labels)
        assert not set(labels).intersection({"WebDAV","快捷磁贴","Quick Settings tile","同步与体验","Sync and appearance"}),labels
        screenshot(image)
        tap(language)
    find("界面与体验")
    adb("shell","input swipe 540 370 540 1980 350")
    find("TPROXY ROOT")
    print("PASS Settings in both languages keeps statistics, appearance and language without duplicate shortcuts")


def rates(nodes):
    def count(label):
        matched = 0
        for node in nodes:
            if re.fullmatch(label+r" [0-9]+\.[0-9] Mbps",node["content-desc"]):
                matched+=1
        return matched
    return min(count("下载"),count("上传"))


def move_first_card(duration=850):
    def point(name):
        node = find("拖动 "+name)
        l,t,r,b = map(int,re.findall(r"\d+",node["bounds"]))
        return (l+r)//2,(t+b)//2,b-t
    x,y,h = point("B")
    _,end,_ = point("A")
    assert y < end
    adb("shell","input","swipe",x,y,x,end+h//3,duration)
    def swapped(nodes):
        handles = {n["content-desc"]: int(re.findall(r"\d+",n["bounds"])[1])
                   for n in nodes if n["content-desc"].startswith("拖动 ")}
        return {"拖动 A","拖动 B"} <= handles.keys() and handles["拖动 A"] < handles["拖动 B"]
    wait(swapped,"drag B below A")


def card_order(a,b):
    def check(nodes):
        def y(label):
            return next((int(re.findall(r"\d+",n["bounds"])[1])
                        for n in nodes if label in (n["text"],n["content-desc"])),None)
        first,second = y(a),y(b)
        return first is not None and second is not None and first < second
    wait(check,"visible order "+a+" → "+b)


def test_reorder():
    card_order("B","A")
    tap("调整顺序")
    move_first_card()
    screenshot("06-card-order")
    tap("取消")
    card_order("B","A")
    tap("调整顺序")
    # A fast release must work even if the last MOVE and UP share a frame.
    move_first_card(120)
    tap("取消")
    card_order("B","A")
    tap("调整顺序")
    move_first_card()
    tap("保存顺序")
    card_order("A","B")
    assert os.environ.get("GITHUB_ACTIONS")=="true" and PKG.endswith(".debug")
    # API 35 can replay BOOT_COMPLETED when a force-stopped app is opened.
    # Startup is enabled, but the manual stop must survive a same-boot reopen.
    boot = adb("shell","settings","get","global","boot_count")
    def check_startup():
        prefs = ET.fromstring(adb("shell",f"run-as {PKG} cat shared_prefs/private.xml"))
        assert any(x.get("name")=="startup-boot-count" and x.get("value")==boot for x in prefs)
        assert "vpn-boot" in [x.text for x in prefs.findall(".//set[@name='options']/string")]
        assert not marker() and not child_core()
    check_startup()
    adb("shell","am","force-stop",PKG)
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("A")
    find("已停止")
    check_startup()
    tap("代理")
    card_order("A","B")
    print("PASS card drag, cancel, save and cold restart with selection preserved")


def test_proxy_gestures(first, second):
    def center(label):
        left, top, right, bottom = map(int,re.findall(r"\d+",find(label)["bounds"]))
        return (left+right)//2, (top+bottom)//2

    # A cold UI or remote client may skip MOVE between press and release.
    # Inject exactly those events so this does not depend on emulator speed.
    x,y = center(second)
    _,end = center(first)
    assert y > end
    boundary = (end+y)//2
    adb("shell",f"input touchscreen motionevent DOWN {x} {y}; input touchscreen motionevent UP {x} {end}")
    time.sleep(.65)
    assert center("当前")[1] < boundary, "swiping switched the selected node"
    tap(second)
    assert center("当前")[1] > boundary, "ordinary tap did not switch the selected node"
    tap(first)
    assert center("当前")[1] < boundary, "could not reselect original node"
    print("PASS distant release without MOVE never selects a proxy, normal taps still select")


def import_fixture(filename, data):
    assert os.environ.get("GITHUB_ACTIONS")=="true" and adb("shell","getprop","ro.kernel.qemu")=="1"
    assert PKG.endswith(".debug") and filename in ("RP-sample.yaml","RP-nodes.yaml")
    path = "/sdcard/Download/"+filename
    local = Path(os.environ["RUNNER_TEMP"])/filename
    local.write_text(yaml.safe_dump(data,allow_unicode=True))
    assert local.stat().st_size < 1024
    adb("push",str(local),path)
    adb("shell","am","broadcast","-a","android.intent.action.MEDIA_SCANNER_SCAN_FILE",
        "-d","file:///storage/emulated/0/Download/"+filename)
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("导入配置")
    tap("配置")
    tap("导入本地 YAML")
    def item(ns):
        return next((n for n in ns if n["text"] in (filename,Path(filename).stem)),None)
    def roots(ns):
        return next((n for n in ns if n["content-desc"] in ("Show roots","显示根目录")
                     or n["resource-id"].endswith(":id/roots_toolbar")),None)
    def downloads(ns):
        return next((n for n in ns if n["text"] in ("Downloads","下载")),None)
    first = wait(lambda ns: ns if item(ns) or roots(ns) or downloads(ns) else None,"system document picker")
    if not item(first):
        if not downloads(first):
            press(roots(first))
        press(wait(downloads,"Downloads root"))
    press(wait(item,"small local YAML file"))
    find("导入本地 YAML")
    find(filename)
    return path, local


def test_document_picker():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and adb("shell","getprop","ro.kernel.qemu")=="1"
    assert PKG.endswith(".debug")
    # Return from the real system picker with a sub-KiB file while the engine rebinds.
    filename = "RP-sample.yaml"
    nodes = ["香港 · 01","新加坡 · 02","东京 · 03","法兰克福 · 04","洛杉矶 · 05",
             "Pacific Coast · A longer node name for small screens · 06","首尔 · 07","大阪 · 08"]
    data = {"proxies":[dict(name=n,type="http" if i%2 else "socks5",server="127.0.0.1",port=18000+i)
                       for i,n in enumerate(nodes)]}
    path, local = import_fixture(filename, data)
    tap("代理")
    find(nodes[0])
    assert "一键测速" not in snap["ui"] and "测试全部延迟" not in snap["ui"]
    test_proxy_gestures(nodes[0],nodes[1])
    screenshot("13-proxy-cards")
    try:
        adb("shell","cmd","uimode","night","yes")
        time.sleep(1)
        find(nodes[0])
        screenshot("13-proxy-dark")
        adb("shell","wm","size","760x1550")
        time.sleep(1)
        find("调整顺序")
        screenshot("13-proxy-compact")
        tap("调整顺序")
        find("保存顺序")
        screenshot("13-order-compact")
        tap("取消")
    finally:
        adb("shell","wm","size","reset")
        adb("shell","cmd","uimode","night","no")
    # The longest English sort label and the reorder handle must stay reachable
    # on a 320dp display with enlarged text. Keep the emulator settings scoped.
    tap("设置")
    adb("shell","input swipe 540 1980 540 370 350")
    tap("语言")
    find("Language")
    tap("Proxies")
    find("Custom")
    original_scale = adb("shell","settings","get","system","font_scale")
    try:
        adb("shell","wm","size","760x1550")
        adb("shell","settings","put","system","font_scale","1.30")
        time.sleep(1)
        tap("Custom")
        tap("Download")
        reorder = find("Reorder")
        selected = find("Download")
        def bounds(node):
            return list(map(int,re.findall(r"\d+",node["bounds"])))
        l,t,r,b = bounds(reorder)
        left,top,right,bottom = bounds(selected)
        assert 0 <= left < right <= l < r <= 760 and min(b,bottom) > max(t,top), (selected,reorder)
        screenshot("13-proxy-compact-en")
        tap("Download")
        find("Save order")
        screenshot("13-sort-compact-en")
        tap("Custom")
        tap("Reorder")
        find("Save order")
        tap("Cancel")
    finally:
        adb("shell","wm","size","reset")
        if original_scale in ("","null"):
            adb("shell","settings","delete","system","font_scale")
        else:
            adb("shell","settings","put","system","font_scale",original_scale)
        time.sleep(1)
    tap("Settings")
    adb("shell","input swipe 540 1980 540 370 350")
    tap("Language")
    find("语言")
    print("PASS compact English sort and reorder controls at 130 percent font scale")
    tap("配置")
    tap("移除本地配置 "+filename)
    tap("取消")
    find(filename)
    tap("移除本地配置 "+filename)
    tap("从本机移除")
    tap("首页")
    find("导入配置")
    assert adb("shell","stat","-c","%s",path)==str(local.stat().st_size)
    assert not adb("shell","run-as",PKG,"ls","files/profiles")
    adb("shell","am","force-stop",PKG)
    print("PASS small YAML through DocumentsUI, light, dark and compact cards, cancel and remove only the local profile")


def accept(m):
    global fault
    assert adb("shell","id","-u")=="2000"
    test_document_picker()
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("导入配置")
    assert snap["ui"].count("导入配置")==1
    screenshot("00-home")
    tap("设置")
    find("TPROXY ROOT")
    find("全部应用 · 全局")
    find("尚未选择")
    assert not any(any(s in value for s in ["Logcat","BPF","黑名单","覆写脚本","广播控制","UID:","强调色","搜索"]) for value in snap["ui"])
    screenshot("01-settings")
    verify_settings_navigation()
    tap("VPN Service")
    tap("选择应用")
    enter(0,"com.android.shell")
    tap("Shell")
    find("已选 1 项")
    screenshot("02-selected")
    tap("全部应用 · 全局")
    find("所有应用按配置规则分流，直连规则仍有效。")
    assert "搜索名称或包名" not in snap["ui"]
    screenshot("02-all")
    tap("选中应用")
    find("已选 1 项")
    tap("‹  返回")
    find("1 项")
    tap("配置")
    find("WebDAV")
    assert snap["ui"].count("WebDAV")==1 and "同步与备份" in snap["ui"],snap["ui"]
    screenshot("03-profiles")
    tap("WebDAV")
    find("连接设置")
    print("PASS Profiles retains a single WebDAV entry and opens connection settings")
    enter(0,"https://10.0.2.2:18443")
    enter(1,"ci")
    enter(2,"fixture")
    tap("保存设置")
    find("已保存")
    find("清除")
    before=len(events)
    original=dav.pop("/ruleproxy.json")
    tap("测试连接")
    find("连接成功 · 目录中暂无配置")
    assert events[before:]==[("GET","/ruleproxy.json"),("PROPFIND","/")]
    tap("拉取")
    tap("确认")
    find("目录中没有 ruleproxy.json，请先从另一端上传")
    screenshot("03-missing")
    dav["/ruleproxy.json"]=original
    fault="unauthorized"
    tap("测试连接")
    find("WebDAV 401 · 请检查用户名和应用密码")
    find("连接测试失败")
    fault=None
    tap("测试连接")
    find("连接成功 · 云端配置有效")
    assert all(method!="PUT" for method,path in events[before:])
    print("PASS read-only DAV probe, empty directory, missing profile and HTTP 401")
    enabled_switches=[n for n in tree() if n["checkable"]=="true" and n["checked"]=="true"]
    assert len(enabled_switches)>=2,"new accounts must sync both optional fields"
    print("PASS fresh WebDAV account enables selection and DNS")
    tap("拉取")
    tap("确认")
    find("已拉取并验证")
    screenshot("03-sync")
    if "恢复选中应用" not in snap.get("ui",[]):
        adb("shell","input","swipe",600,1970,600,580,350)
    tap("备份选中应用")
    tap("确认")
    find("已备份并验证应用名单")
    assert json.loads(dav["/ruleproxy_android_apps.json"])["packages"]==["com.android.shell"]
    tap("恢复选中应用")
    tap("确认")
    find("已恢复应用名单")
    tap("‹  返回")
    tap("首页")
    find("A")
    assert "订阅用量" not in snap["ui"]
    tap("设置")
    tap("开机自动连接")
    vpn_consent(False)
    find("未授权 VPN，开机自动连接保持关闭")
    assert not marker()
    tap("开机自动连接")
    vpn_consent(True)
    find("重启解锁后在后台连接 VPN，无需打开应用。")
    screenshot("09-boot-setting")
    assert not marker()
    print("PASS opt-in asks VPN permission, handles rejection and does not start early")
    tap("首页")
    tap("启动")
    find("停止")
    screenshot("04-tunnel")
    net=adb("shell","dumpsys","connectivity")
    assert "VPN" in net
    worker=threading.Thread(target=live,daemon=True)
    worker.start()
    tap("代理")
    tap("测试全部延迟")
    wait(lambda ns: sum(bool(re.fullmatch(r"\d+ ms",x["text"])) for x in ns)==2,"two delay readings")
    screenshot("05-latency")
    tap("测速",0)
    wait(lambda ns:rates(ns)>=1,"single-node rates")
    tap("一键测速")
    wait(lambda ns:rates(ns)==2,"two speed readings")
    find("一键测速")
    screenshot("06-rates")
    tap("测速",0)
    wait(lambda ns:any(x["text"]=="一键测速" and x["enabled"]=="true" for x in ns),"final probe")
    time.sleep(.5)
    stop.set()
    worker.join(10)
    assert not errors, errors
    online=[p for p,meth,path in traffic if path.endswith("/live")]
    assert len(online)>=3 and set(online)=={18880},online
    for port in (18880,18881):
        for endpoint in ("/generate_204","/down","/up"):
            assert any(p==port and path.endswith(endpoint) for p,_,path in traffic),(port,endpoint)
    # Verify the live generated config and query both selectors on the real core.
    raw=adb("exec-out","run-as",PKG,"cat","files/core/config.yaml")
    cfg=json.loads(raw)
    assert cfg["unified-delay"] and cfg["sniffer"]["enable"]
    assert cfg["dns"]["nameserver"]==["https://1.1.1.1/dns-query"]
    test=next(l for l in cfg["listeners"] if l["name"]=="RuleProxySpeedtest")
    assert test["listen"]=="127.0.0.1" and test["users"][0]["password"]
    assert any(x["name"]=="RuleProxySpeedtest" and x["hidden"] for x in cfg["proxy-groups"])
    import http.client
    unauthorized=adb("forward","tcp:0","tcp:"+str(test["port"]))
    try:
        conn=http.client.HTTPConnection("127.0.0.1",int(unauthorized),timeout=5)
        conn.request("CONNECT","10.0.2.2:18882")
        assert conn.getresponse().status==407
        conn.close()
        print("PASS Android probe requires authentication")
    finally:
        adb("forward","--remove","tcp:"+unauthorized)
    import urllib.request
    api_port=cfg["external-controller"].split(":")[-1]
    forwarded=adb("forward","tcp:0","tcp:"+api_port)
    try:
        for group, expected in [("RuleProxySelected","A"),("RuleProxySpeedtest","B")]:
            req=urllib.request.Request(f"http://127.0.0.1:{forwarded}/proxies/{group}",headers={"Authorization":"Bearer "+cfg["secret"]})
            with urllib.request.urlopen(req,timeout=5) as response:
                assert json.load(response)["now"]==expected,group
    finally:
        adb("forward","--remove","tcp:"+forwarded)
    tap("首页")
    find("A")
    tap("停止")
    find("启动")
    tap("代理")
    test_reorder()
    tap("B")
    tap("首页")
    find("B")
    tap("配置")
    find("WebDAV")
    assert snap["ui"].count("WebDAV")==1,snap["ui"]
    tap("WebDAV")
    original=dav["/ruleproxy.json"]
    for fault,expected in [("conflict","WebDAV 412 · 云端已变更，请重新拉取或合并"),
                           ("corrupt","云端回读不一致，请检查存储服务后重试")]:
        tap("上传")
        tap("确认")
        find(expected)
        if fault=="conflict":
            assert dav["/ruleproxy.json"]==original
        dav["/ruleproxy.json"]=original
    fault=None
    print("PASS WebDAV conflict and mismatched read-back")
    # The two devices deliberately disagree on both fields. Switches take effect
    # without saving the account again. Every combination uses the on-device UI.
    alternate=json.loads(original)
    alternate["yaml"]=alternate["yaml"].replace("1.1.1.1","8.8.8.8")
    assert alternate["selected"]=="A" and "8.8.8.8" in alternate["yaml"]
    for field,selection,dns in [("同步当前节点",False,True),("同步源 DNS",False,False),
                                ("同步当前节点",True,False),("同步源 DNS",True,True)]:
        dav["/ruleproxy.json"]=json.dumps(alternate).encode().ljust(len(original))
        tap(field)
        tap("上传")
        tap("确认")
        find("已上传并回读验证")
        synced=json.loads(dav["/ruleproxy.json"])
        assert synced["selected"]==("B" if selection else "A")
        assert yaml.safe_load(synced["yaml"])["dns"]["nameserver"]==[
            "https://1.1.1.1/dns-query" if dns else "https://8.8.8.8/dns-query"]
        print("PASS Android DAV scope",selection,dns)
    dav["/ruleproxy.json"]=original
    tap("上传")
    tap("确认")
    find("已上传并回读验证")
    assert events[-2:]==[("PUT","/ruleproxy.json"),("GET","/ruleproxy.json")]
    assert len(dav["/ruleproxy.json"])==16384
    m.sync.run({"action":"pull"})
    assert m.compiled.selected_node=="B" and m.node_order==["A","B"]
    print("PASS manually reordered nodes reached desktop over WebDAV")
    assert yaml.safe_load(m.source)["rules"][0].endswith(",DIRECT")
    assert yaml.safe_load(m.source)["dns"]["nameserver"]==["https://1.1.1.1/dns-query"]
    tap("‹  返回")
    tap("设置")
    assert not marker() and not child_core(), "VPN restarted after force-stop without reboot"
    find("1 项")
    assert "停止代理后可更改引擎和接管范围。" not in snap["ui"]
    print("PASS manual stop with auto-connect enabled survives same-boot relaunch")
    tap("全部应用 · 全局")
    find("所有应用按配置规则分流，直连规则仍有效。")
    tap("首页")
    find("全局 · 全部应用")
    tap("启动")
    find("停止")
    screenshot("08-all-vpn")
    response=adb("shell",r"""printf 'GET /live HTTP/1.1\r\nHost: check.example.net\r\nConnection: close\r\n\r\n' | toybox nc -w 4 192.0.2.10 8080""")
    assert "wrong-node" in response  # B is now the active node.
    tap("停止")
    find("启动")
    tap("设置")
    tap("选中应用")
    find("1 项")
    print("PASS all-app VPN data plane, selection restored")
    test_resilience()
    test_resume()
    print("PASS desktop → Android → desktop, selected UID VPN, stable A during B probes, verified WebDAV",len(online),"live requests")


def main():
    start_hosts()
    profile=json.loads((ROOT/"sync/ruleproxy.json").read_text())
    data=yaml.safe_load(profile["yaml"])
    for i,node in enumerate(data["proxies"]):
        node.update(type="http",port=18880+i)
    with tempfile.TemporaryDirectory() as folder:
        m=Manager(Path(folder),18879)
        try:
            m.import_yaml(yaml.safe_dump(data),order=profile["order"],selected="A")
            m.sync.run(dict(action="save",url="https://127.0.0.1:18443",user="ci",password="fixture",dns=True,selection=True))
            m.sync.run({"action":"push"})
            dav["/ruleproxy.json"]=dav["/ruleproxy.json"].ljust(16384)
            assert decode(dav["/ruleproxy.json"])["selected"]=="A"
            accept(m)
        except BaseException:
            screenshot("failure")
            print("UI",snap.get("ui"),"DAV",events,"live errors",errors)
            subprocess.run(["adb","shell","run-as",PKG,"tail","-n","20","files/error.log"],timeout=5)
            raise
        finally:
            stop.set()
            m.close()


if __name__=="__main__":
    main()
