"""Run the packaged root supervisor on an isolated, throwaway AOSP userdebug emulator."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import threading
import time
from zipfile import ZipFile

from acceptance import Handler, ThreadingHTTPServer, traffic

BASE = "/data/local/tmp/rp-accept"
FILES = Path("app/build/ci-inputs")
TEMP = Path(os.environ["RUNNER_TEMP"])


def adb(*args, timeout=30):
    return subprocess.check_output(["adb", *map(str, args)], timeout=timeout).decode().strip()


def shell(cmd):
    return adb("shell", cmd)


def snapshot():
    result = {}
    for cmd in ("ip rule show", "ip -6 rule show", "iptables -t mangle -S", "ip6tables -t mangle -S",
                "iptables -t nat -S", "ip6tables -t nat -S", "iptables -t filter -S", "ip6tables -t filter -S"):
        p = subprocess.run(["adb","shell",cmd],capture_output=True,text=True,timeout=15)
        # The stock Android 35 AOSP kernel can lack CONFIG_IP6_NF_NAT.
        # Its absence, when verified, must also be identical after shutdown.
        if cmd == "ip6tables -t nat -S" and p.returncode == 3 and "Table does not exist" in p.stderr + p.stdout:
            result[cmd] = ["IPv6 nat table absent"]
            continue
        if p.returncode:
            raise RuntimeError((cmd,p.returncode,p.stderr[:240]))
        result[cmd] = [line.strip() for line in p.stdout.splitlines()]
    return result


def settle_network():
    # At early boot netd may still remove the emulator's temporary eth0
    # registration after Wi-Fi has become the default. Take no baseline
    # until the physical route tables have settled. No rule is ignored.
    shell("svc wifi enable")
    deadline=time.monotonic()+100
    previous=None
    since=time.monotonic()
    while time.monotonic()<deadline:
        now=time.monotonic()
        current=shell("ip -4 rule show; ip -6 rule show")
        if current!=previous:
            since=now
            previous=current
        if now-since>=15 and float(shell("cut -d' ' -f1 /proc/uptime"))>=75:
            print("Stable network baseline",shell("ip -o link show | cut -d: -f2").splitlines())
            return
        time.sleep(1)
    raise AssertionError("Android physical policy routes never settled")


def check_engine(mode, fixture=None, crash=False):
    fixture = fixture or mode
    cfg = json.loads((FILES / (fixture + ".json")).read_text())
    for node in cfg["proxies"]:
        if node.get("name") in {"A","B"}:
            node.update(type="http", server="10.0.2.2", port=18880)
    (TEMP / "config.yaml").write_text(json.dumps(cfg))
    adb("push", TEMP / "config.yaml", BASE + "/source/config.yaml")
    adb("push", FILES / (fixture + ".root.json"), BASE + "/source/daemon.json")
    before = snapshot()
    command = f"sh {BASE}/root-session.sh {BASE}/active {BASE}/libs {BASE}/source {mode} 8879 28879"
    process = subprocess.Popen(["adb", "shell", "-T", command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    status = []
    def read_events():
        for line in process.stdout:
            status.append(line.strip())
            if line.startswith("RP_"):
                print(mode, line.strip(), flush=True)
    reader = threading.Thread(target=read_events, daemon=True)
    reader.start()
    try:
        process.stdin.write("start\n")
        process.stdin.flush()
        deadline = time.monotonic()+40
        while "RP_READY" not in status and time.monotonic()<deadline and process.poll() is None:
            time.sleep(.25)
        assert "RP_READY" in status,(mode,status[:8])
        snap = json.loads(shell(BASE+"/active/asteriskd status"))["result"]["snapshot"]
        assert snap["phase"]=="running" and snap["mode"]==mode.lower()
        assert snap["network"]["ipv4Ready"] and snap["network"]["ipv6Ready"]
        during = snapshot()
        assert before["ip rule show"] != during["ip rule show"]
        if fixture=="FAKE":
            assert "fake-dns" in snap["rules"]["categories"]
            assert cfg["dns"]["fake-ip-range"]=="198.19.0.1/16"
            assert before["iptables -t nat -S"]!=during["iptables -t nat -S"]
        if mode == "TPROXY":
            assert before["iptables -t mangle -S"] != during["iptables -t mangle -S"]
        else:
            assert shell("test -e /sys/class/net/rp0 && echo present") == "present"
        request = r"printf 'GET /live HTTP/1.1\r\nHost: check.example.net\r\nConnection: close\r\n\r\n' | toybox nc -w 5 -W 5 198.18.10.17 8080"
        # Drop to the selected application's UID for the actual traffic probe.
        reply = shell(shlex.join(["su","2000,3003","sh","-c",request]))
        assert "online-A" in reply and traffic[-1][0]==18880,mode
        if crash:
            child=int(snap["corePid"])
            assert child>1 and shell(f"readlink /proc/{child}/exe")==BASE+"/active/mihomo"
            shell(f"kill -KILL {child}")
            end=time.monotonic()+25
            while "RP_CHILD_EXIT" not in status and time.monotonic()<end and process.poll() is None:
                time.sleep(.2)
            assert "RP_CHILD_EXIT" in status,status[:8]
    finally:
        if process.poll() is None and not crash:
            process.stdin.write("stop\n")
            process.stdin.flush()
        process.stdin.close()
        process.wait(timeout=40)
        reader.join(timeout=3)
        for line in status:
            if '"level":"error"' in line or "level=error" in line or "failed" in line:
                print(line[:500])
    assert "RP_EXIT" in status and (process.returncode!=0 if crash else process.returncode==0),status[:8]
    assert not shell("pidof asteriskd mihomo || true")
    assert not shell(f"ls {BASE}/active/*.yaml {BASE}/active/daemon.json /sys/class/net/rp0 2>/dev/null || true")
    after = snapshot()
    for key, rules in before.items():
        assert rules==after[key],(key,set(after[key])^set(rules))
    print("PASS", mode, fixture, "core crash" if crash else "explicit stop",
          "selected UID traffic, supervisor shutdown, private files, firewall and policy routes restored")


def main():
    assert os.environ.get("GITHUB_ACTIONS")=="true" and shell("getprop ro.kernel.qemu")=="1"
    assert shell("id -u")=="2000"
    adb("root")
    adb("wait-for-device")
    assert shell("id -u")=="0"
    shell(f"mkdir -p {BASE}/libs {BASE}/source")
    with ZipFile("app/build/outputs/apk/release/app-release-unsigned.apk") as apk:
        for name, dest in [("assets/root-session.sh",""),("lib/x86_64/libasteriskd.so","libs/"),
                           ("lib/x86_64/libmihomo.so","libs/")]:
            path = TEMP / Path(name).name
            path.write_bytes(apk.read(name))
            adb("push", path, f"{BASE}/{dest}{path.name}")
    for name in ("geoip.dat","geosite.dat","country.mmdb","GeoLite2-ASN.mmdb"):
        adb("push", Path("app/build/generated/runtime/assets")/name, BASE+"/source/"+name)
    settle_network()
    with ThreadingHTTPServer(("127.0.0.1",18880),Handler) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            for mode in ("TPROXY","TUN"):
                check_engine(mode)
            check_engine("TPROXY","FAKE")
            check_engine("TPROXY",crash=True)
            from resident import test_resident
            test_resident(adb,shell,snapshot,traffic)
        finally:
            server.shutdown()
            adb("unroot")
            adb("wait-for-device")
    assert shell("id -u")=="2000"


if __name__=="__main__":
    main()
