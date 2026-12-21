"""Run the packaged root supervisor on an isolated, throwaway AOSP userdebug emulator."""
import json
import os
import re
from pathlib import Path
import shlex
import subprocess
import sys
import threading
import time
from zipfile import ZipFile

from acceptance import Handler, ThreadingHTTPServer, traffic
import secure_dns
import app_nodes
from resident import root_program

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
    # 2.5.x may provision a scoped IPv6 route on an IPv4-only uplink.
    # Address and table lifetimes are independent of the policy rules.
    for cmd, marker in (("ip -6 route show table all", "table 28661"),
                        ("ip -6 addr show", "2001:db8:a57e:7269:")):
        result[cmd] = [line.strip() for line in shell(cmd).splitlines() if marker in line]
    return result


def settle_network():
    # On this AVD eth0 is the metered cellular network (transport 0).
    # If left idle it is unregistered asynchronously several minutes after
    # wlan0 takes over. Keep one uplink for exact before/after comparisons.
    # Restore mobile data for the subsequent handover and offline UI suite.
    shell("svc wifi enable; svc data disable")
    deadline=time.monotonic()+100
    previous=None
    since=time.monotonic()
    while time.monotonic()<deadline:
        now=time.monotonic()
        current=shell("ip -4 rule show; ip -6 rule show")
        if current!=previous:
            since=now
            previous=current
        if ("lookup wlan0" in current and "lookup eth0" not in current and now-since>=12
                and "dev wlan0" in shell("ip -4 route get 10.0.2.2 2>/dev/null || true")):
            print("Stable single uplink for exact policy and firewall snapshots",flush=True)
            return
        time.sleep(1)
    raise AssertionError(("Android uplink not ready",previous,shell("ip -4 route get 10.0.2.2 || true")))


def as_uid(uid, command):
    return shell(shlex.join(["su", f"{uid},3003", "sh", "-c", command]))


def check_default_tracking(during):
    # Simulate overlapping netd defaults on an AVD without moving traffic
    # to a real second interface. The extra table is verified empty and
    # RuleProxy must never take ownership of this foreign rule.
    default = [r for r in during["ip rule show"] if r.startswith("31000:")]
    assert len(default) == 1 and "lookup wlan0" in default[0], default
    assert any(r.startswith("12999:") and "0x20000000" in r for r in during["ip rule show"])
    assert not shell("ip -4 route show table 28883 2>/dev/null || true")
    assert not any("28883" in r for r in during["ip rule show"])

    def await_supplement(present):
        end = time.monotonic() + 7
        while True:
            rows = shell("ip -4 rule show").splitlines()
            supplemental = [r for r in rows if r.startswith("31989:")]
            if bool(supplemental) == present:
                if present:
                    assert len(supplemental) == 1
                    rule = supplemental[0]
                    assert "iif lo" in rule and "uidrange 0-0" in rule and "lookup wlan0" in rule, rule
                    assert re.search(r"fwmark 0x0(?:/0xffffffff)?\s", rule), rule
                return rows
            if time.monotonic() >= end:
                raise AssertionError(("root egress", present, rows))
            time.sleep(.25)

    await_supplement(True)
    extra = "priority 31000 iif lo fwmark 0x0/0xffff lookup 28883"
    shell("ip -4 rule add " + extra)
    try:
        assert any(r.startswith("31000:") and "28883" in r for r in await_supplement(False))
    finally:
        shell("ip -4 rule del " + extra)
    await_supplement(True)
    print("PASS TPROXY default route validation, root-only fallback withdrawal and recovery")


def check_sparse_scope(mode, during, request):
    # These UIDs deliberately straddle both the app's own UID and holes
    # between two allowed apps. Run the *shipped* route manager, not a mock.
    if mode == "TUN":
        for uid in (1051, 2000, 10320, 10321, 10322, 10323, 10324, 10325, 10327, 10328, 10329):
            route = shell(f"ip -4 route get 198.18.10.17 uid {uid} 2>&1 || true")
            assert " dev " in route, (uid, route)
            assert (" dev rp0 " in route + " ") == (uid in (1051, 2000, 10324, 10328)), (uid, route)
    else:
        for family, binary in [(4, "iptables"), (6, "ip6tables")]:
            chain = f"ASTERISK_DNS_UID{family}"
            rules = during[binary+" -t mangle -S"]
            jumps = [r for r in rules if r.endswith(" -g "+chain)]
            assert len(jumps) == 2 and all("--dport 53" in r for r in jumps), jumps
            uids = {int(m[1]) for r in rules if r.startswith("-A "+chain+" ")
                    if (m := re.search(r"--uid-owner (\d+)", r))}
            assert uids == {0,1051,1052,2000,10324,10328}, (family,uids)
        extra = [r for r in during["ip -6 rule show"] if r.startswith("31990:")]
        if extra:
            included = set()
            for row in extra:
                span = re.search(r"uidrange (\d+)-(\d+)", row)
                assert span and "lookup 28661" in row, row
                low, high = map(int, span.groups())
                assert 0 <= high - low <= 1, row
                included.update(range(low, high + 1))
            assert included == {0,1051,1052,2000,10324,10328}, (included, extra)
            print("PASS IPv6 fallback UID ranges exclude neighbours and the controller")
        check_default_tracking(during)
        # A synthetic in-core host answer proves receipt before private CIDR bypass.
        # An unselected UID querying the same address must never see that answer.
        question = r"\022\064\001\000\000\001\000\000\000\000\000\000\005scope\004test\000\000\001\000\001"
        probe = (f"printf '{question}' | timeout 3 toybox nc -4 -u -w 1 -W 1 -q 1 192.0.2.10 53"
                 " | od -v -A n -t x1")
        for uid in (2000, 10322):
            reply = bytes.fromhex(as_uid(uid, probe))
            assert (b"\xc0\x00\x02\x7b" in reply) == (uid == 2000), (uid, reply.hex())
    for uid in (10324, 10328):
        assert "online-A" in as_uid(uid, request), (mode, uid)
    print("PASS", mode, "sparse app UIDs, neighbours, self and DNS scope")


def check_engine(mode, fixture=None, crash=False, resolver=None):
    fixture = fixture or mode
    cfg = json.loads((FILES / (fixture + ".json")).read_text())
    for node in cfg["proxies"]:
        if not fixture.startswith("NODES-") and node.get("name") in {"A","B"}:
            node.update(type="http", server="10.0.2.2", port=18880)
    if fixture.startswith("NODES-"):
        cfg["log-level"] = "debug"
    if fixture == "SCOPED-TPROXY":
        cfg["hosts"] = {"scope.test": "192.0.2.123"}
        cfg["dns"]["use-hosts"] = True
    daemon = json.loads((FILES / (fixture + ".root.json")).read_text())
    if fixture.startswith("NODES-"):
        global_scope = fixture.startswith("NODES-GLOBAL-")
        assigned = app_nodes.bind_apps(shell, mode, cfg, daemon, global_scope=global_scope)
    if resolver is not None:
        secure_dns.configure(shell, cfg, daemon)
    (TEMP / "daemon.json").write_text(json.dumps(daemon))
    (TEMP / "config.yaml").write_text(json.dumps(cfg))
    adb("push", TEMP / "config.yaml", BASE + "/source/config.yaml")
    adb("push", TEMP / "daemon.json", BASE + "/source/daemon.json")
    spec = (FILES/(fixture+".dns")).read_text() if mode=="TUN" else "off\n"
    if mode=="TUN" and "include-uid" in cfg["tun"]:
        port, stack, scope, *owners = spec.split()
        assert scope=="only"
        # The runner assigns fresh UIDs to the APKs on each installation.
        if fixture.startswith("NODES-"):
            owners = [assigned.get(int(x),int(x)) for x in owners]
        elif resolver is not None:
            netcheck = int(shell(f"stat -c %u /data/user/0/{secure_dns.PKG}"))
            owners = [netcheck if x=="10324" else int(x) for x in owners]
        assert sorted(map(int,owners)) == sorted(cfg["tun"]["include-uid"])
        spec = " ".join([port, stack, scope, *map(str, owners)]) + "\n"
    (TEMP / "tun-dns").write_text(spec)
    adb("push", TEMP / "tun-dns", BASE + "/source/tun-dns")
    private_dns = shell("settings get global private_dns_mode")
    before = snapshot()
    if fixture == "NODES-TUN":
        # Simulate a hard reboot: app state survives, iptables does not.
        shell(f"mkdir -p {BASE}/active && echo 77777_54001 > {BASE}/active/private_dns.orig.iptables")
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
        assert "RP_READY" in status,(mode,status[:14])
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
            gates = [row for row in during["iptables -t nat -S"] if "RP_TDNS_" in row]
            for proto in ("udp","tcp"):
                assert sum("--dport 53" in row and "-p "+proto in row for row in gates)==1,gates
                redirects = [row for row in gates if "-p "+proto in row and "REDIRECT" in row]
                seen = {int(re.search(r"--uid-owner (\d+)", row)[1]) for row in redirects}
                if "include-uid" in cfg["tun"]:
                    assert seen == set(cfg["tun"]["include-uid"]), (seen,gates)
                    assert all("! --uid-owner" not in row for row in redirects)
                else:
                    assert seen == set(cfg["tun"]["exclude-uid"]), (seen,gates)
                    assert all("! --uid-owner" in row for row in redirects)
            assert any("--gid-owner 3005" in row and "RETURN" in row for row in gates)
            assert any("-o lo" in row and "RETURN" in row for row in gates)
        if fixture.startswith("NODES-"):
            try:
                app_nodes.check_app(shell, mode, "org.ruleproxy.netcheck", "B")
                app_nodes.check_exit(lambda cmd: as_uid(2000,cmd), f"{mode} UID 2000", "A")
                app_nodes.check_app(shell, mode, "org.ruleproxy.second", "C")
                app_nodes.check_web(shell, mode)
                app_nodes.check_app(shell, mode, "org.ruleproxy.netcheck", "B")
                if mode=="TUN":
                    app_nodes.check_lan_dns(shell, as_uid, 2000, 10321)
                print("PASS", fixture, "app pins, independent browser origin and unpinned default", flush=True)
            except AssertionError:
                trace=shell(f"tail -140 {BASE}/active/error.log")
                print("\n".join(line for line in trace.splitlines() if re.search("DNS|webapp|browser[.]example|error|[.]17:443",line,re.I))[-2500:])
                for host in ("10.0.2.3", "10.0.2.2", "192.0.2.1", "8.8.8.8"):
                    print("Lookup", host, shell(f"ip route get {host} uid 1051 | head -1"))
                print("DNS path", shell("dumpsys connectivity | grep -F 'DnsAddresses' | cut -c1-340 | head -4"))
                print("Local resolver", shell("am instrument -w -e op webdns org.ruleproxy.netcheck/.Check")[:400])
                print("Selected DNS", shell("ip route show table 28879 | head -15; iptables -t nat -S | grep -E 'mihomo|RP_TDNS' || true"))
                print("Selection", shell(f"ip -4 route get 198.18.10.17 uid {assigned[10324]}"), cfg["rules"], cfg["sub-rules"], flush=True)
                # The AVD has both synthetic and real UIDs. Record each policy
                # verdict on failure instead of inferring the cause from nc.
                for who in (2000, *assigned.values()):
                    print("Probe",who,as_uid(who,"id; printf rp-route | timeout 4 toybox nc -4 -u -w 2 -W 2 -q 1 198.18.10.17 18888 2>&1 || true"),flush=True)
                print("Filter counters",shell("for table in raw mangle filter nat; do iptables -t $table -nvxL | grep -E 'rp0|mihomo|REJECT|DROP|uidmatch|owner UID'; done | tail -55"))
                print("Network rules",shell("ip rule show | head -35"))
                print("Android policy",shell("logcat -d -t 400 -s netd:I DnsResolver:I | tail -15 || true"))
                raise
        elif resolver is not None:
            try:
                secure_dns.exercise(shell, resolver, fixture)
            except AssertionError:
                # The only names in the fixture are synthetic example.com names.
                trace = shell(f"tail -n 250 {BASE}/active/error.log | grep -Ei 'scope[a-z0-9-]*[.]example[.]com|192[.]0[.]2[.]53' | tail -35")
                print("Controlled resolver trace", trace[-6300:], flush=True)
                print("Default", shell("dumpsys connectivity | grep -i 'active default' | head -3"),
                      "private", shell("settings get global private_dns_mode"), flush=True)
                print("Resolver", shell("dumpsys dnsresolver | head -36"), flush=True)
                print("UID counters", shell("iptables -t mangle -nvxL ASTERISK_DNS_UID4 2>/dev/null || true"), flush=True)
                print("netd", shell("logcat -d -t 680 | grep -Ei 'dnsresolver|resolv(_|er)|netd|scopealternate' | tail -24"), flush=True)
                raise
        else:
            request = r"printf 'GET /live HTTP/1.1\r\nHost: check.example.net\r\nConnection: close\r\n\r\n' | toybox nc -w 5 -W 5 198.18.10.17 8080"
            # Drop to the selected application's UID for the actual traffic probe.
            reply = as_uid(2000, request)
            assert "online-A" in reply and traffic[-1][0]==18880,mode
            if fixture.startswith("SCOPED-"):
                check_sparse_scope(mode, during, request)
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
    assert shell("settings get global private_dns_mode") == private_dns, "Private DNS changed after stop"
    assert not shell("pidof asteriskd mihomo || true")
    assert not shell(f"ls {BASE}/active/*.yaml {BASE}/active/daemon.json {BASE}/active/tun-dns {BASE}/active/private_dns.orig.ipt* /sys/class/net/rp0 2>/dev/null || true")
    after = snapshot()
    for key, rules in before.items():
        assert rules==after[key],(key,set(after[key])^set(rules))
    print("PASS", mode, fixture, "core crash" if crash else "explicit stop",
          "selected UID traffic, supervisor shutdown, private files, firewall and policy routes restored")


def check_resident():
    from resident import test_resident
    adb("install","--no-incremental","-r",TEMP/"netcheck/netcheck.apk")
    adb("install","--no-incremental","-r",TEMP/"netcheck/second.apk")
    try:
        with app_nodes.peers():
            test_resident(adb,shell,snapshot,traffic,settle_network)
    finally:
        adb("uninstall","org.ruleproxy.second")
        adb("uninstall","org.ruleproxy.netcheck")


def main():
    assert sys.argv[1:] in ([], ["--cold-root"])
    assert os.environ.get("GITHUB_ACTIONS")=="true" and shell("getprop ro.kernel.qemu")=="1"
    assert shell("id -u")=="2000"
    adb("root")
    adb("wait-for-device")
    assert shell("id -u")=="0"
    shell(f"mkdir -p {BASE}/libs {BASE}/source")
    with ZipFile("app/build/outputs/apk/release/app-release-unsigned.apk") as apk:
        for script in ("root-session.sh","resident.sh"):
            source = root_program(apk,script)
            assert b"ndc resolver clearnetdns" not in source and b"service call dnsresolver 11 " in source
        for name, dest in [("assets/root-session.sh",""),("lib/x86_64/libasteriskd.so","libs/"),
                           ("lib/x86_64/libmihomo.so","libs/")]:
            path = TEMP / Path(name).name
            path.write_bytes(root_program(apk,path.name) if name.startswith("assets/") else apk.read(name))
            adb("push", path, f"{BASE}/{dest}{path.name}")
    for name in ("geoip.dat","geosite.dat","country.mmdb","GeoLite2-ASN.mmdb"):
        adb("push", Path("app/build/generated/runtime/assets")/name, BASE+"/source/"+name)
    data=shell("settings get global mobile_data")
    with ThreadingHTTPServer(("127.0.0.1",18880),Handler) as server:
        threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            settle_network()
            if sys.argv[1:]:
                # The first connection on this image must use the saved
                # selected-app policy. No default or global proxy warm-up.
                sdk=int(shell("getprop ro.build.version.sdk"))
                assert sdk==33 or sdk>=36
                check_resident()
                return
            adb("install","--no-incremental","-r",TEMP/"netcheck/netcheck.apk")
            adb("install","--no-incremental","-r",TEMP/"netcheck/second.apk")
            adb("install","--no-incremental","-r",TEMP/"netcheck/web.apk")
            try:
                with app_nodes.peers():
                    for mode in ("TPROXY","TUN"):
                        check_engine(mode, "NODES-" + mode)
                        check_engine(mode, "NODES-GLOBAL-" + mode)
            finally:
                adb("uninstall",app_nodes.WEB)
                adb("uninstall","org.ruleproxy.second")
                adb("uninstall","org.ruleproxy.netcheck")
            for mode in ("TPROXY","TUN"):
                check_engine(mode)
            check_engine("TPROXY","FAKE")
            for mode in ("TPROXY","TUN"):
                check_engine(mode, "SCOPED-" + mode)
            secure_dns.run(adb, check_engine)
            check_engine("TPROXY",crash=True)
            check_resident()
        finally:
            server.shutdown()
            if data!="0":
                shell("svc data enable")
            # adbd may disconnect before the console acknowledges the request.
            for _ in range(3):
                try:
                    adb("unroot")
                except subprocess.CalledProcessError:
                    time.sleep(1)
                adb("wait-for-device")
                if shell("id -u")=="2000":
                    break
            assert shell("id -u")=="2000"


if __name__=="__main__":
    main()
