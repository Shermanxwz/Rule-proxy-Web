"""Runs inside an empty Linux network namespace. No host IP socket is inherited."""
from __future__ import annotations

import json
import os
import select
import signal
import socket
import subprocess
import sys
import threading


def bridge(client: socket.socket, endpoint: str) -> None:
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        peer.connect(endpoint)
        sockets = (client, peer)
        while True:
            readable, _, _ = select.select(sockets, [], [], 60)
            for source in readable:
                chunk = source.recv(65536)
                if not chunk:
                    return
                target = peer if source is client else client
                target.sendall(chunk)
    except (OSError, ValueError):
        pass
    finally:
        client.close()
        peer.close()


def main() -> int:
    try:
        stdin_fd: int | None = sys.stdin.buffer.fileno()
    except (AttributeError, OSError, ValueError):
        stdin_fd = None

    pending = bytearray()
    if stdin_fd is not None:
        while b"\n" not in pending:
            chunk = os.read(stdin_fd, 4096)
            if not chunk:
                break
            pending.extend(chunk)
        newline = pending.find(b"\n")
        if newline >= 0:
            first_line = bytes(pending[:newline])
            del pending[:newline + 1]
        else:
            first_line = bytes(pending)
            pending.clear()
    else:
        first_line = sys.stdin.buffer.readline()

    policy = json.loads(first_line.decode("utf-8"))  # the launcher writes UTF-8 whatever the locale
    # Assert the boundary BEFORE exposing the proxy or executing the workload.
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("Refusing to launch: this namespace has an uplink")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", policy["port"]))
    listener.listen(64)

    def accept() -> None:
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=bridge, args=(client, "/run/ruleproxy.sock"), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    print("RULEPROXY_NAMESPACE_READY", flush=True)
    child = subprocess.Popen(policy["command"], env=policy["env"], stdin=subprocess.DEVNULL)
    children_lock = threading.Lock()
    extra_children: list[subprocess.Popen] = []
    stop_control = threading.Event()
    control_thread: threading.Thread | None = None

    if policy.get("control") is True:
        allowed_executable = policy["command"][0]

        def handle_control_line(raw: bytes) -> None:
            try:
                message = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                return
            if not isinstance(message, dict) or message.get("action") != "launch":
                return
            extra_cmd = message.get("command")
            if (not isinstance(extra_cmd, list) or not extra_cmd
                    or not all(isinstance(part, str) and part for part in extra_cmd)
                    or extra_cmd[0] != allowed_executable):
                return
            try:
                extra = subprocess.Popen(extra_cmd, env=policy["env"], stdin=subprocess.DEVNULL)
            except OSError:
                return
            with children_lock:
                extra_children[:] = [proc for proc in extra_children if proc.poll() is None]
                extra_children.append(extra)

        def control_loop() -> None:
            if stdin_fd is None:
                while not stop_control.is_set():
                    raw = sys.stdin.buffer.readline()
                    if not raw:
                        return
                    handle_control_line(raw)
                return
            while not stop_control.is_set():
                while True:
                    nl = pending.find(b"\n")
                    if nl < 0:
                        break
                    line = bytes(pending[:nl])
                    del pending[:nl + 1]
                    if line:
                        handle_control_line(line)
                try:
                    ready, _, _ = select.select([stdin_fd], [], [], 0.15)
                except (OSError, ValueError):
                    return
                if not ready:
                    continue
                try:
                    chunk = os.read(stdin_fd, 4096)
                except OSError:
                    return
                if not chunk:
                    if pending:
                        handle_control_line(bytes(pending))
                        pending.clear()
                    return
                pending.extend(chunk)

        control_thread = threading.Thread(target=control_loop, daemon=True)
        control_thread.start()

    def ask_child_to_exit(*_: object) -> None:
        # Chromium skips writing cookies when it is stopped by SIGTERM (a
        # session-end path). SIGINT is its normal exit request, so relay that.
        if child.poll() is None:
            child.send_signal(signal.SIGINT)
        with children_lock:
            for extra in list(extra_children):
                if extra.poll() is None:
                    try:
                        extra.send_signal(signal.SIGINT)
                    except OSError:
                        pass

    signal.signal(signal.SIGTERM, ask_child_to_exit)
    signal.signal(signal.SIGINT, ask_child_to_exit)
    try:
        return child.wait()
    finally:
        stop_control.set()
        if control_thread is not None:
            control_thread.join(timeout=1.0)


if __name__ == "__main__":
    sys.exit(main())
