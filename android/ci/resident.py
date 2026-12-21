"""Exercise the packaged service.d program only on the disposable hosted AOSP VM."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import time
import uuid
import urllib.request
from zipfile import ZipFile
import app_nodes

PKG="org.ruleproxy.android.debug"
HOME=f"/data/adb/{PKG}.resident"
ENTRY=f"/data/adb/service.d/{PKG}.sh"
DE=f"/data/user_de/0/{PKG}/no_backup"
FLAG=DE+"/root-generation"
PERMIT=DE+"/root-enabled"
BASE="/data/local/tmp/rp-accept"
SCRIPT=BASE+"/source/manager.sh"
FILES=Path("app/build/ci-inputs")


def root_program(apk, script):
    source = apk.read("assets/" + script)
    assert source.count(b"# ROOT_DNS_HELPERS") == 1
    return source.replace(b"# ROOT_DNS_HELPERS", apk.read("assets/root-dns.sh"))


def test_resident(adb,shell,snapshot,traffic,settle_network):
    assert os.environ.get("GITHUB_ACTIONS")=="true" and shell("getprop ro.kernel.qemu")=="1"
    assert shell("id -u")=="0" and shell("getprop sys.boot_completed")=="1"
    assert shell(f"test ! -e {ENTRY} && test ! -e {HOME} && test ! -e {FLAG} && test ! -e {PERMIT} && echo empty")=="empty"
    uid=int(shell(f"stat -c %u /data/user_de/0/{PKG}"))
    assert 10000<=uid<100000
    shell(f"mkdir -p {DE} && chown {uid}:{uid} {DE}")
    with ZipFile("app/build/outputs/apk/release/app-release-unsigned.apk") as apk:
        script=root_program(apk,"resident.sh").replace(b"__PACKAGE__",PKG.encode())
    template=script
    script=template.replace(b"__VERSION_CODE__",b"101")
    digest=hashlib.sha256(script).hexdigest()
    def put(name,value):
        path=Path(os.environ["RUNNER_TEMP"])/name
        path.write_bytes(value if isinstance(value,bytes) else value.encode())
        adb("push",path,BASE+"/source/"+name)
    put("manager.sh",script)
    shell(f"sh -n {SCRIPT}")
    put("uid",str(uid))
    probe="org.ruleproxy.netcheck"
    second="org.ruleproxy.second"
    scope=f"{PKG} {uid}\ncom.android.shell 2000\n{app_nodes.WEB} -\n"
    for package in (probe,second):
        scope+=f"{package} {int(shell('stat -c %u /data/user/0/'+package))}\n"
    put("apps",scope)
    put("control",f"20000 {uuid.uuid4()} 20001 {uuid.uuid4()}\n")
    def call(*args,expected):
        cmd=shlex.join(["sh",SCRIPT,*args])
        result=subprocess.run(["adb","shell",cmd],text=True,capture_output=True,timeout=65)
        states=[line for line in result.stdout.splitlines() if line.startswith("RP_")]
        if not states or states[-1]!=expected:
            print("Resident diagnostics",shell(f"tail -c 580 {HOME}/watch.log 2>/dev/null || true"))
            raise AssertionError((args[0],expected,states,result.stderr[-420:]))
        assert result.returncode==0 or expected in {"RP_FILES","RP_CHANGED","RP_BUSY","RP_CONFLICT","RP_SPAWN"}
        return states
    def mark(generation):
        shell(f"echo enabled >{PERMIT} && chown {uid}:{uid} {PERMIT}")
        shell(f"echo {generation} >{FLAG}.tmp && chown {uid}:{uid} {FLAG}.tmp && mv -f {FLAG}.tmp {FLAG}")
    def publish(mode,boot="yes",valid=True):
        gen=uuid.uuid4().hex
        fixture="NODES-TPROXY" if mode=="TPROXY" else mode
        config=json.loads((FILES/f"{fixture}.json").read_text())
        root=json.loads((FILES/f"{fixture}.root.json").read_text())
        if mode=="TPROXY":
            app_nodes.bind_apps(shell,mode,config,root)
            assert root["network"]["appPolicy"]["mode"]=="whitelist"
            root["network"]["appPolicy"]["bypassUids"]=[uid]
        else:
            for node in config["proxies"]:
                if node.get("name") in {"A","B"}:
                    node.update(type="http",server="10.0.2.2",port=18880)
        daemon=json.dumps(root)
        put("config.yaml",json.dumps(config))
        put("mode",mode)
        put("tun-dns",(FILES/f"{fixture}.dns").read_text())
        put("daemon.json",daemon.replace(BASE+"/active",HOME+"/"+gen))
        call("publish",gen,BASE+"/source",BASE+"/libs",boot,digest if valid else "0"*64,BASE+"/source",
             expected="RP_PUBLISHED" if valid else "RP_FILES")
        if valid:
            assert shell(f"cat {HOME}/current")==gen
            assert shell(f"stat -c %a {HOME}/{gen}/config.yaml")=="600"
            assert shell(f"stat -c %a {HOME}")=="700"
            mark(gen)
        return gen
    def check_traffic(mode):
        if mode=="TPROXY":
            app_nodes.check_exit(lambda cmd: shell(shlex.join(["su","2000,3003","sh","-c",cmd])),
                                 "independent "+mode,"A")
            return
        request=r"printf 'GET /live HTTP/1.1\r\nHost: check.example.net\r\nConnection: close\r\n\r\n' | toybox nc -w 5 -W 5 198.18.10.17 8080"
        got=shell(shlex.join(["su","2000,3003","sh","-c",request]))
        assert "online-A" in got and traffic[-1][0]==18880,mode
    def up(mode,previous=0):
        end=time.monotonic()+55
        while time.monotonic()<end:
            try:
                gen=shell(f"cat {HOME}/active 2>/dev/null || true")
                if len(gen)==32:
                    raw=shell(f"{HOME}/{gen}/asteriskd status 2>/dev/null || true")
                    if raw:
                        state=json.loads(raw)["result"]["snapshot"]
                        # The control socket can report a null snapshot in
                        # between the old supervisor exiting and the new bind.
                        if (isinstance(state,dict) and state["supervisorPid"]!=previous and state["phase"]=="running"
                                and state["mode"]==mode.lower()):
                            ready=shell(f"cat {HOME}/{gen}/dns-ready 2>/dev/null || true")
                            if ready != str(state["supervisorPid"]):
                                time.sleep(.1)
                                continue
                            call("status",expected="RP_RUNNING")
                            check_traffic(mode)
                            return state
            except (KeyError,ValueError,subprocess.CalledProcessError):
                pass
            time.sleep(.4)
        print(shell(f"tail -c 600 {HOME}/watch.log; cat {HOME}/failure 2>/dev/null || true"))
        raise AssertionError("Root supervisor did not reach running")
    private_dns=shell("settings get global private_dns_mode")
    def stopped():
        assert shell("settings get global private_dns_mode")==private_dns, "Private DNS changed after Root stop"
        assert not shell("pidof asteriskd mihomo || true")
        assert not shell("ls /sys/class/net/rp0 2>/dev/null || true")
        after=snapshot()
        for key,rules in before.items():
            assert rules==after[key],(key,set(after[key])^set(rules))
    before=snapshot()
    try:
        first=publish("TPROXY","enable")
        assert shell(f"stat -c %a {ENTRY}")=="700"
        shell(f"sh -n {ENTRY}")
        publish("TPROXY",valid=False)
        assert shell(f"cat {HOME}/current")==first
        mark("0"*32)
        call("start",expected="RP_CHANGED")
        shell(f"sh {ENTRY}")
        time.sleep(1)
        stopped()
        mark(first)
        print("PASS APK service.d syntax, private files, digest failure rollback, stale generation veto")
        # The AOSP VM has no Magisk. Reboot the OS, then invoke precisely
        # the service.d entry installed by the APK, with its persisted slot.
        assert os.environ["GITHUB_ACTIONS"]=="true" and shell("getprop ro.kernel.qemu")=="1"
        boot=shell("cat /proc/sys/kernel/random/boot_id")
        adb("reboot")
        adb("wait-for-device",timeout=180)
        adb("root")
        adb("wait-for-device",timeout=180)
        deadline=time.monotonic()+170
        while shell("getprop sys.boot_completed")!="1":
            assert time.monotonic()<deadline,"AVD boot failed"
            time.sleep(1)
        assert shell("id -u")=="0" and shell("cat /proc/sys/kernel/random/boot_id")!=boot
        shell("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard")
        settle_network()
        before=snapshot()
        assert private_dns==shell("settings get global private_dns_mode")
        shell(f"sh {ENTRY}")
        state=up("TPROXY")
        app_nodes.check_app(shell,"first TPROXY connection after reboot",probe,"B")
        app_nodes.check_app(shell,"second TPROXY connection after reboot",second,"C")
        print("PASS real AVD reboot -> saved independent allow-list -> two pinned app UIDs over TCP and UDP")
        states=call("status",expected="RP_RUNNING")
        assert "RP_OLD_RUNTIME" not in states
        assert "RP_SCOPE "+hashlib.sha256(scope.encode()).hexdigest() in states
        # Neither an early phase=running nor an old PID is proof that the
        # current generation has completed Android resolver setup.
        shell(f"echo 0 >{HOME}/{first}/dns-ready")
        call("status",expected="RP_STARTING")
        shell(f"echo {state['supervisorPid']} >{HOME}/{first}/dns-ready")
        call("status",expected="RP_RUNNING")
        print("PASS independent ready signal awaits current supervisor DNS setup")
        permit_before=shell(f"stat -c %i {PERMIT}; cat {PERMIT}")
        # A live node switch must actually reach netd. A no-op handler
        # would also keep the same file and supervisor alive.
        def last_flush():
            return shell("logcat -d -s netd:I | grep 'flushNetworkCache(' | tail -1")
        # Android 13 can omit the netd log. Prove the result independently
        # from new app processes (no in-process InetAddress cache). Change
        # the isolated DNS answer, flush only Mihomo, and observe the old
        # system response before letting the real permission watch fire.
        def answer():
            out=shell(f"am instrument -w -e op cachedns {probe}/.Check")
            assert "INSTRUMENTATION_CODE: -1" in out, out[:230]
            return next(line.split("target=")[1] for line in out.splitlines() if "target=" in line)
        initial_flush=last_flush()
        log_required=int(shell("getprop ro.build.version.sdk"))>=35
        if log_required:
            assert initial_flush, "missing initial netd cache flush"
        runtime=json.loads((FILES/"NODES-TPROXY.json").read_text())
        port=runtime["external-controller"].split(":")[-1]
        forwarded=adb("forward","tcp:0","tcp:"+port)
        try:
            app_nodes.Resolver.cache_octet=18
            assert answer()=="198.18.10.18"
            app_nodes.Resolver.cache_octet=19
            req=urllib.request.Request(f"http://127.0.0.1:{forwarded}/cache/dns/flush", data=b"",
                                       headers={"Authorization":"Bearer "+runtime["secret"]})
            with urllib.request.urlopen(req,timeout=5) as response:
                assert response.status in (200,204)
            assert answer()=="198.18.10.18","expected Android to keep its 300-second answer"
            shell(f": >>{PERMIT}")
            until=time.monotonic()+8
            while time.monotonic()<until:
                if answer()=="198.18.10.19":
                    break
                time.sleep(.25)
            else:
                raise AssertionError("resident refresh did not change the system resolver answer")
            if log_required:
                assert last_flush()!=initial_flush, "resident refresh did not reach netd"
            print("PASS independent app observes Android cache 18 -> 18 -> 19 after the live DNS signal")
        finally:
            adb("forward","--remove","tcp:"+forwarded)
            app_nodes.Resolver.cache_octet=18
        assert shell(f"stat -c %i {PERMIT}; cat {PERMIT}")==permit_before
        assert up("TPROXY")["supervisorPid"]==state["supervisorPid"]
        print("PASS resident resolver refresh keeps authorization and the running supervisor")
        # Use a real install. Different Android Toybox releases parse the
        # mask differently, and an active inotifyd alone proves very little.
        # Launch once so --exclude-stopped-packages can reach our receiver.
        # The debug app has no independent-mode opt-in, hence a signal must
        # neither republish the test slot nor start another root process.
        shell(f"am start -W -n {PKG}/org.ruleproxy.MainActivity")
        shell("input keyevent HOME")
        def last_signal():
            return shell("logcat -d -s RuleProxy:I | grep 'Received independent scope signal' | tail -1")
        signal=last_signal()
        assert "Success" in adb("install","--no-incremental",Path(os.environ["RUNNER_TEMP"])/"netcheck/web.apk")
        try:
            until=time.monotonic()+15
            while last_signal()==signal and time.monotonic()<until:
                time.sleep(.25)
            if last_signal()==signal:
                print("Package observer",shell(f"tail -c 380 {HOME}/watch.log; pidof inotifyd || true"))
                raise AssertionError("real install did not reach the private scope receiver")
            assert up("TPROXY")["supervisorPid"]==state["supervisorPid"]
            print("PASS actual late install reached independent scope receiver behind closed dashboard")
        finally:
            adb("uninstall",app_nodes.WEB)
        # A new controller sees the previous live slot even after a new one
        # has been staged. Reading the status must never disrupt the session.
        script=template.replace(b"__VERSION_CODE__",b"102")
        digest=hashlib.sha256(script).hexdigest()
        put("manager.sh",script)
        assert "RP_OLD_RUNTIME" in call("status",expected="RP_RUNNING")
        # The same entry must be idempotent, including during a live refresh.
        shell(f"sh {ENTRY}")
        second=publish("TPROXY")
        assert shell(f"cat {HOME}/active")==first
        assert "RP_OLD_RUNTIME" in call("status",expected="RP_RUNNING")
        assert up("TPROXY")["supervisorPid"]==state["supervisorPid"]
        child=int(state["supervisorPid"])
        assert child>1 and shell(f"readlink /proc/{child}/exe")==f"{HOME}/{first}/asteriskd"
        shell(f"kill -KILL {child}")
        state=up("TPROXY",child)
        assert shell(f"cat {HOME}/active")==second
        assert "RP_OLD_RUNTIME" not in call("status",expected="RP_RUNNING")
        print("PASS independent Root upgrade notice follows the active generation without interrupting it")
        print("PASS independent TPROXY, duplicate boot ignored, atomic live refresh, recovered supervisor, selected UID traffic")
        previous=state["supervisorPid"]
        third=publish("TPROXY")
        call("refresh",first,expected="RP_CHANGED")
        assert up("TPROXY")["supervisorPid"]==previous
        call("refresh",third,expected="RP_STARTING")
        up("TPROXY",previous)
        assert shell(f"cat {HOME}/active")==third
        print("PASS scoped refresh requires the committed generation and retires only the previous owner")
        call("stop",expected="RP_STOPPED")
        call("refresh",third,expected="RP_CHANGED")
        shell(f"sh {ENTRY}")
        time.sleep(2)
        call("status",expected="RP_STOPPED")
        stopped()
        print("PASS explicit stop marker survives service.d invocation, all route and firewall rules restored")
        publish("TUN","enable")
        before=snapshot()
        # A foreign policy rule must remain intact. No retry on conflict.
        shell("ip rule add priority 8884 lookup 28887")
        try:
            call("start",expected="RP_CONFLICT")
            time.sleep(3)
            call("status",expected="RP_CONFLICT")
            assert "8884:" in shell("ip rule show")
            assert not shell("pidof asteriskd mihomo || true")
        finally:
            shell("ip rule del priority 8884 lookup 28887")
        call("start",expected="RP_RUNNING")
        up("TUN")
        assert "RP_TDNS_" in shell("iptables -t nat -S OUTPUT")
        shell(f"rm -f {PERMIT}")
        end=time.monotonic()+25
        while time.monotonic()<end:
            if shell(f"test -e {HOME}/stopped && test ! -e {HOME}/pid && flock -n 1 >{HOME}/watch.lock && echo released || true")=="released":
                break
            time.sleep(.3)
        call("status",expected="RP_STOPPED")
        stopped()
        print("PASS withdrawal of the private DE flag shuts down the running TUN without another su request")
        publish("TUN","no")
        assert shell(f"test ! -e {ENTRY} && echo removed")=="removed"
        stopped()
        print("PASS TUN conflict fails closed, manual start after resolution, service.d toggle and route cleanup")
    finally:
        call("remove",expected="RP_REMOVED")
        shell(f"rm -f {FLAG} {PERMIT}")
    assert shell(f"test ! -e {HOME} && test ! -e {ENTRY} && echo removed")=="removed"
    print("PASS opt-out removed only the independent test directory and boot entry")
