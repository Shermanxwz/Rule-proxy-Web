"""End-to-end app routing through Android VpnService, only on a hosted test AVD."""
import base64
import json
import os
from pathlib import Path
import re
import subprocess
import time

from acceptance import (PKG, adb, child_core, enter, find, import_fixture, marker, reboot,
                        screenshot, snap, tap, vpn_consent, vpn_interface)
from app_nodes import PORTS, WEB, Resolver, check_app, check_exit, check_web, dns_input, peers

PROBE = "org.ruleproxy.netcheck"
SECOND = "org.ruleproxy.second"
NODES = ("Hong Kong · 01", "Singapore · 02", "Tokyo · 03")
CHOOSE = "为 RuleProxy NetCheck 选择节点"


def probe(expected):
    result = adb("shell", "am", "instrument", "-w", "-e", "op", "route", PROBE + "/.Check")
    for key in ("tcp", "udp"):
        assert key + "=exit-" + expected in result, result[:260]
    print("PASS independent app UID via VPN, TCP and unconnected UDP through", expected)


def check_dns(octet):
    # Send raw DNS through the selected Shell UID. The OS cache and its TTL
    # cannot obscure whether the live core retired the previous answer.
    query = b"\x51\x49\x01\0\0\1" + b"\0"*6 + b"\x07refresh\x07example\x03net\0\0\1\0\1"
    out = adb("shell", f"{dns_input(query)} | timeout 6 "
              "toybox nc -4 -u -w 3 -W 2 -q 2 192.0.2.53 53 2>/dev/null | base64")
    answer = base64.b64decode(out)
    assert (len(answer) >= 12 and answer[:2] == query[:2] and answer[2] & 128
            and answer[3] & 15 == 0 and bytes([198, 18, 10, octet]) in answer), (octet, answer[:80])


def compact_picker():
    scale = adb("shell", "settings get system font_scale")
    try:
        adb("shell", "wm size 760x1550")
        adb("shell", "settings put system font_scale 1.30")
        adb("shell", "cmd uimode night yes")
        time.sleep(1)
        node = find(CHOOSE)
        left, top, right, bottom = map(int, re.findall(r"\d+", node["bounds"]))
        assert right <= 760 and right - left >= 110 and bottom - top >= 110, node["bounds"]
        screenshot("14-scope-compact-dark")
        tap(CHOOSE)
        find("跟随默认")
        find(NODES[1])
        screenshot("14-nodes-compact-dark")
        adb("shell", "input keyevent BACK")
        find(CHOOSE)
    finally:
        adb("shell", "wm size reset")
        adb("shell", "cmd uimode night no")
        if not scale or scale == "null":
            adb("shell", "settings delete system font_scale")
        else:
            adb("shell", "settings put system font_scale", scale)
        time.sleep(1)


def global_nodes():
    # The selected-app run ended on C with all pins cleared. Pick an app
    # never on the allow-list and a WebAPK without pinning its browser.
    tap("设置")
    tap("全部应用 · 全局")
    tap("应用节点")
    find("已指定 0 项")
    enter(0, SECOND)
    tap("RuleProxy Route Check")
    tap(NODES[0])
    find("已指定 1 项")
    tap("清空")
    enter(0, WEB)
    tap("为 Web Notes 选择节点")
    find("跟随默认")
    tap(NODES[1])
    find("已指定 2 项")
    tap("清空")
    tap("选中应用")
    find("已选 3 项")
    assert NODES[0] not in snap["ui"]
    tap("全部应用 · 全局")
    find("已指定 2 项")
    find(NODES[0])
    find(NODES[1])
    screenshot("14-global-nodes")

    adb("shell", "am", "force-stop", PKG)
    adb("shell", "am", "start", "-W", "-n", PKG + "/org.ruleproxy.MainActivity")
    find(NODES[2])
    tap("启动")
    find("停止")
    core, tun = child_core(), vpn_interface()
    assert core and marker()

    def shell(cmd):
        return adb("shell", cmd)

    check_app(shell, "VPN global", SECOND, "A")
    check_exit(shell, "VPN global unpinned", "C")
    check_web(shell, "VPN global automatic host", b"B", b"C")
    adb("shell", "am", "start", "-W", "-n", PKG + "/org.ruleproxy.MainActivity")
    tap("代理")
    tap(NODES[1])
    tap("首页")
    find(NODES[1])
    check_app(shell, "VPN global switched", SECOND, "A")
    check_exit(shell, "VPN global new default", "B")
    assert core == child_core() and tun == vpn_interface()
    tap("停止")
    find("启动")
    tap("设置")
    tap("应用节点")
    find("已指定 2 项")
    enter(0, PROBE)
    tap(CHOOSE)
    tap(NODES[2])
    find("已指定 3 项")
    tap("清空")
    tap("‹  返回")
    tap("首页")
    tap("启动")
    find("停止")
    check_web(shell, "VPN global pinned browser and site", b"B", b"C")
    adb("shell", "am", "start", "-W", "-n", PKG + "/org.ruleproxy.MainActivity")
    tap("停止")
    find("启动")
    tap("设置")
    tap("应用节点")
    tap("为 Web Notes 选择节点")
    tap("跟随浏览器")
    find("已指定 2 项")
    find("浏览器")
    screenshot("14-global-browser")
    tap(CHOOSE)
    tap("跟随默认")
    find("已指定 1 项")
    tap("选中应用")
    find("已选 3 项")
    tap("‹  返回")
    tap("首页")
    tap("启动")
    find("停止")
    config = json.loads(adb("exec-out", "run-as", PKG, "cat", "files/core/config.yaml"))
    assert "sub-rules" not in config, "dormant global pin leaked into selected scope"
    probe("B")
    tap("停止")
    find("启动")
    print("PASS VPN global app and WebAPK pins, cold start, default change and selected list preserved")


def late_install():
    # The last global pin (SECOND -> A) is dormant, B is the current default.
    # Select the package by name, then simulate a delayed package restore.
    # Only an ordinary UID inside this disposable AVD is ever uninstalled.
    apk = Path(os.environ["RUNNER_TEMP"]) / "netcheck/second.apk"
    tap("设置")
    tap("选择应用")
    enter(0, SECOND)
    tap("RuleProxy Route Check")
    find("已选 4 项")
    tap("检查接管范围  ›")
    find("已选 4 项 · 0 项待就绪")
    tap("关闭")
    find("已选 4 项")
    tap("‹  返回")
    tap("首页")
    assert "Success" in adb("uninstall", SECOND)
    tap("设置")
    tap("开机自动连接")
    find("重启解锁后在后台连接 VPN，无需打开应用。")
    adb("shell", "input", "keyevent", "HOME")
    def check_receiver():
        state = adb("shell", "dumpsys", "package", PKG)
        assert "org.ruleproxy.Boot" in state.split("enabledComponents:")[-1].split("disabledComponents:")[0] and \
            "enabledComponents:" in state, "startup receiver is disabled"
        assert 'name="enabled" value="true"' in adb("shell", "run-as", PKG, "cat",
            f"/data/user_de/0/{PKG}/shared_prefs/startup.xml")
    check_receiver()
    reboot()
    check_receiver()
    end = time.monotonic() + 70
    while not marker() and time.monotonic() < end:
        time.sleep(1)
    assert marker(), "cold boot did not connect a usable subset"
    adb("shell", "am", "start", "-W", "-n", PKG + "/org.ruleproxy.MainActivity")
    find("1 项待就绪  ›")
    probe("B")
    before = child_core()
    assert before
    adb("shell", "input", "keyevent", "HOME")
    assert "Success" in adb("install", "--no-incremental", "-r", apk)
    end = time.monotonic() + 35
    while time.monotonic() < end:
        if marker() and child_core() not in (None, before):
            break
        time.sleep(.5)
    else:
        raise AssertionError("late install did not reconcile the live VPN")
    adb("shell", "am", "start", "-W", "-n", PKG + "/org.ruleproxy.MainActivity")
    find("按配置规则分流  ›")
    find("运行中")
    current = child_core()
    assert current and marker()
    check_app(lambda cmd: adb("shell", cmd), "late VPN pin", SECOND, "A")
    probe("B")
    assert "Success" in adb("install", "--no-incremental", "-r", apk)
    time.sleep(2)
    assert current == child_core(), "same UID package replacement restarted the engine"
    check_app(lambda cmd: adb("shell", cmd), "replaced VPN pin", SECOND, "A")
    tap("停止")
    find("启动")
    assert "Success" in adb("install", "--no-incremental", "-r", apk)
    time.sleep(1)
    assert not marker() and not child_core()
    print("PASS real reboot, delayed restore behind a closed dashboard, TCP/UDP pins, no global warmup, stable UID and manual Stop")


def assign():
    import_fixture("RP-nodes.yaml", {
        "proxies": [dict(name=name, type="socks5", server="10.0.2.2", port=port, udp=True)
                    for name, port in zip(NODES, PORTS)],
        "dns": {"enable": True, "ipv6": False, "enhanced-mode": "redir-host", "nameserver": ["udp://10.0.2.2:19883#DIRECT"]},
        "rules": ["MATCH," + NODES[0]]
    })
    tap("设置")
    tap("VPN Service")
    tap("选择应用")
    enter(0, "com.android.shell")
    tap("Shell")
    find("已选 1 项")
    tap("清空")
    # Linking must be explicit. Cancelling cannot add the browser or the app.
    enter(0, WEB)
    tap("Web Notes")
    find("同时选中 RuleProxy NetCheck？")
    tap("取消")
    find("已选 1 项")
    tap("清空")
    enter(0, PROBE)
    tap("RuleProxy NetCheck")
    find("已选 2 项")
    tap(CHOOSE)
    find("跟随默认")
    find(NODES[1])
    screenshot("14-nodes")
    tap(NODES[1])
    find(CHOOSE)
    find(NODES[1])
    tap("清空")
    find("默认")
    find("已选 2 项")
    enter(0, WEB)
    tap("Web Notes")
    find("已选 3 项")
    tap("为 Web Notes 选择节点")
    find("跟随默认")
    screenshot("14-web-picker")
    tap(NODES[2])
    find("为 Web Notes 选择节点")
    tap("清空")
    find("已选 3 项")
    screenshot("14-scope")
    tap("全部应用 · 全局")
    find("所有应用按配置规则分流，直连规则仍有效。")
    tap("选中应用")
    find(NODES[1])
    compact_picker()
    # Restart the UI and worker to prove the mapping is not UI-only.
    adb("shell", "am", "force-stop", PKG)
    adb("shell", "am", "start", "-W", "-n", PKG + "/org.ruleproxy.MainActivity")
    find(NODES[0])
    tap("启动")
    vpn_consent(True)
    find("停止")
    core, tun = child_core(), vpn_interface()
    assert core and marker()
    probe("B")
    check_exit(lambda cmd: adb("shell", cmd), "VPN default", "A")
    check_web(lambda cmd: adb("shell", cmd), "VPN")
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("停止")
    tap("代理")
    check_dns(18)
    Resolver.cache_octet = 19
    check_dns(18)  # the old answer must still be in the core cache
    tap(NODES[2])
    tap("首页")
    find(NODES[2])
    check_dns(19)
    print("PASS VPN default node change invalidates a live 300s DNS answer")
    probe("B")
    check_exit(lambda cmd: adb("shell", cmd), "VPN switched default", "C")
    assert core == child_core() and tun == vpn_interface()
    # A pinned site's shell can be restored before the browser handling
    # its sockets. The remaining app must still work while both are pending.
    assert "Success" in adb("uninstall", PROBE)
    find("2 项待就绪  ›")
    find("运行中")
    check_exit(lambda cmd: adb("shell", cmd), "VPN without browser", "C")
    assert "Success" in adb("install", "--no-incremental", "-r",
                            Path(os.environ["RUNNER_TEMP"]) / "netcheck/netcheck.apk")
    find("按配置规则分流  ›")
    find("运行中")
    probe("B")
    check_web(lambda cmd: adb("shell", cmd), "VPN restored browser")
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("停止")
    print("PASS missing browser leaves other apps online, restores browser B and site C using new UID")
    tap("停止")
    find("启动")
    tap("设置")
    tap("选择应用")
    tap(CHOOSE)
    tap("跟随默认")
    find(CHOOSE)
    assert NODES[1] not in snap["ui"]
    # Toggling the top row must keep the neighbouring rows on screen.
    tap("RuleProxy NetCheck")
    find("已选 2 项")
    find("关联浏览器")
    tap("RuleProxy NetCheck")
    find("已选 3 项")
    find("为 Web Notes 选择节点")
    # A linked WebAPK can also follow the ordinary default without
    # keeping a dedicated SOCKS listener running just for the browser.
    tap("为 Web Notes 选择节点")
    tap("跟随默认")
    find("为 Web Notes 选择节点")
    find("已选 3 项")
    tap("‹  返回")
    tap("首页")
    tap("启动")
    find("停止")
    probe("C")
    config = json.loads(adb("exec-out", "run-as", PKG, "cat", "files/core/config.yaml"))
    assert "sub-rules" not in config
    check_web(lambda cmd: adb("shell", cmd), "VPN following default", b"C", b"C")
    adb("shell","am","start","-W","-n",PKG+"/org.ruleproxy.MainActivity")
    find("停止")
    tap("停止")
    find("启动")
    print("PASS VPN node pin, persisted scope, default change without reconnect, clear and follow")


def main():
    assert os.environ.get("GITHUB_ACTIONS") == "true" and PKG == "org.ruleproxy.android.debug"
    assert adb("shell", "getprop", "ro.kernel.qemu") == "1"
    assert adb("shell", "id", "-u") == "2000"
    adb("install", "--no-incremental", "-r", Path(os.environ["RUNNER_TEMP"]) / "netcheck/netcheck.apk")
    adb("install", "--no-incremental", "-r", Path(os.environ["RUNNER_TEMP"]) / "netcheck/web.apk")
    adb("install", "--no-incremental", "-r", Path(os.environ["RUNNER_TEMP"]) / "netcheck/second.apk")
    try:
        with peers():
            assign()
            global_nodes()
            late_install()
    except BaseException:
        screenshot("14-nodes-failure")
        print("Fixture UI", snap.get("ui"))
        subprocess.run(["adb", "shell", "run-as", PKG, "tail", "-n", "12", "files/error.log"], timeout=5)
        raise
    finally:
        if adb("shell", "pm", "list", "packages", SECOND) == "package:" + SECOND:
            adb("uninstall", SECOND)
        adb("uninstall", WEB)
        if adb("shell", "pm", "list", "packages", PROBE) == "package:" + PROBE:
            adb("uninstall", PROBE)
        # The original acceptance suite requires a fresh VPN consent prompt.
        adb("uninstall", PKG)
        adb("shell", "rm", "-f", "/sdcard/Download/RP-nodes.yaml")
        adb("install", "--no-incremental", "-r", "-g", "app/build/outputs/apk/debug/app-debug.apk")


if __name__ == "__main__":
    main()
