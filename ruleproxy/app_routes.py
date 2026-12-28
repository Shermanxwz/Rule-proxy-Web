"""Node pins belong to local launcher cards, never to the imported subscription."""
from __future__ import annotations

from contextlib import ExitStack
import socket
import sys
import time


def reserve_ports(apps, current, reserved):
    """Keep stable listeners for live nodes, share one port per distinct pin."""
    nodes = dict.fromkeys(app["proxy_node"] for app in apps if app.get("enabled") and app.get("proxy_node"))
    ports = {node: current[node] for node in nodes if node in current}
    taken = set(reserved) | set(current.values())
    with ExitStack() as sockets:
        for node in nodes:
            if node in ports:
                continue
            for _ in range(64):
                tcp = udp = None
                try:
                    if sys.platform == "win32":
                        # Bind UDP first on Windows so the OS skips Hyper-V/WinNAT
                        # excluded UDP port ranges before pairing the TCP socket.
                        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        udp.bind(("127.0.0.1", 0))
                        port = udp.getsockname()[1]
                        if port in taken or port <= 1024:
                            udp.close()
                            continue
                        tcp = socket.socket()
                        tcp.bind(("127.0.0.1", port))
                    else:
                        tcp = socket.socket()
                        tcp.bind(("127.0.0.1", 0))
                        port = tcp.getsockname()[1]
                        if port in taken or port <= 1024:
                            tcp.close()
                            continue
                except OSError:
                    for sock in (tcp, udp):
                        if sock is not None:
                            try:
                                sock.close()
                            except OSError:
                                pass
                    continue
                if tcp is not None:
                    sockets.enter_context(tcp)
                if udp is not None:
                    sockets.enter_context(udp)
                ports[node] = port
                taken.add(port)
                break
            else:
                raise ValueError("无法为应用节点分配本地端口。")
    return ports


def check_listeners(ports, core):
    """A successful controller reload alone does not guarantee a bound listener."""
    if not ports:
        return
    remaining = set(ports.values())
    deadline = time.monotonic() + 3
    while core.poll() is None and time.monotonic() < deadline:
        for port in tuple(remaining):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25) as probe:
                    probe.sendall(b"\x05\x01\x00")
                    if probe.makefile("rb").read(2) == b"\x05\x00":
                        remaining.remove(port)
            except OSError:
                pass
        if not remaining:
            return
        time.sleep(0.05)
    raise ValueError("独立节点入口未能就绪，请检查端口并重试。")


def launch_record(app):
    # Chromium's network service and process singleton belong to a user data
    # directory. Preserve the original preference and data on unpin.
    if app.get("proxy_node") and app.get("use_original_data") and (
            app.get("web_app") or app.get("adapter") == "chromium"):
        return {**app, "use_original_data": False}
    return app
