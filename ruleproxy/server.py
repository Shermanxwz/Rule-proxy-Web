"""Localhost web panel with origin, Host and mutation-token checks."""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import signal
import socket
import sys
import threading
import time
import traceback
import urllib.parse
import webbrowser

from . import __version__
from .manager import Manager, ROOT, state_directory
from .panel_client import PROBE_HEADER, PanelError, panel_state, post, wait_for_panel


MAX_REQUEST = 2 * 1024 * 1024 + 65536
# A rejected upload may still be arriving when its response is sent. Give those
# bytes a short, fixed opportunity to drain before the socket is fully closed.
REJECT_DRAIN_SECONDS = 0.2
REJECT_DRAIN_BYTES = 64 * 1024
# An open panel page reads the state every few seconds, and at least once a minute
# from a background tab. A page that has not read it for this long counts as closed.
VIEWER_TIMEOUT_SECONDS = 150.0
# panel.log, kept when the panel runs without a console, starts over past this size.
LOG_LIMIT = 1024 * 1024
# Backoff delays (seconds) for gentle cold-boot --auto-start-core retries (up to 6 total attempts).
AUTO_START_CORE_DELAYS = (1.0, 2.0, 3.0, 4.0, 5.0)


class PanelServer(ThreadingHTTPServer):
    """The panel's HTTP server. Exactly one panel may own a port."""

    daemon_threads = True
    # On Windows SO_REUSEADDR lets a second socket take over a port that is in use,
    # so a second panel would silently steal it. Ask for exclusive use there instead.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, port: int, manager: Manager | None = None, *, hosted: bool = False):
        self.manager = manager
        self.process_elevated = None
        self.client_identity = None
        if os.name == 'nt':
            from .windows_app_process import _get_api
            from .windows_http_identity import WindowsHTTPIdentity

            try:
                self.process_elevated = _get_api().is_elevated()
                if not isinstance(self.process_elevated, bool):
                    raise OSError('Invalid Windows process token status')
                if self.process_elevated:
                    self.client_identity = WindowsHTTPIdentity()
            except OSError as exc:
                raise RuntimeError('无法确认 Windows 面板权限或本机账户身份，请查看 panel.log。') from exc
        # A panel hosted by a desktop shortcut exits once nothing uses it.
        self.hosted = hosted
        # Monotonic time of the last state read by a panel page; None until a page reads it.
        self.last_view: float | None = None
        # Set by the page's "quit" button; whoever runs the panel then shuts it down and exits.
        self.quit_requested = threading.Event()
        super().__init__(("127.0.0.1", port), Handler)

    def server_bind(self):
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def viewer_recent(self) -> bool:
        # The monotonic clock starts near zero at boot, so "never viewed" must not be 0.0.
        return self.last_view is not None and time.monotonic() - self.last_view < VIEWER_TIMEOUT_SECONDS


class Handler(BaseHTTPRequestHandler):
    server_version = "RuleProxy"

    def log_message(self, *_):
        pass

    def finish(self):
        try:
            if getattr(self, "_drain_on_close", False):
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_WR)
                deadline = time.monotonic() + REJECT_DRAIN_SECONDS
                remaining = REJECT_DRAIN_BYTES
                while remaining:
                    timeout = deadline - time.monotonic()
                    if timeout <= 0:
                        break
                    self.connection.settimeout(timeout)
                    # The header reader may have buffered part of the upload.
                    chunk = self.rfile.read1(min(16 * 1024, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
        except OSError:
            # A client can close, reset or stop uploading; never send a second reply.
            pass
        finally:
            super().finish()

    def reply(self, status, body, content_type="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if getattr(self, "_drain_on_close", False):
            self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(body)

    def state_payload(self, **options):
        return {**self.server.manager.state(**options), "hosted": bool(getattr(self.server, "hosted", False)),
                "process_elevated": self.server.process_elevated}

    def valid_origin(self, mutation=False):
        identity = self.server.client_identity
        if identity is not None and not identity.authorize(self.connection):
            return False
        port = self.server.server_address[1]
        allowed = {f"127.0.0.1:{port}", f"localhost:{port}"}
        if self.headers.get("Host", "") not in allowed:
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {"http://" + host for host in allowed}:
            return False
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return False
        if mutation and not secrets.compare_digest(self.headers.get("X-RuleProxy-Token", ""), self.server.manager.token):
            return False
        return True

    def do_GET(self):
        if not self.valid_origin():
            return self.reply(403, {"error": "仅允许从本机面板访问。"})
        url = urllib.parse.urlsplit(self.path)
        path = url.path
        if path == "/api/state":
            if self.headers.get(PROBE_HEADER) != "1":
                self.server.last_view = time.monotonic()
            refresh_apps = urllib.parse.parse_qs(url.query).get("refresh_apps") == ["1"]
            return self.reply(200, self.state_payload(refresh_apps=refresh_apps))
        allowed = {"/": "index.html", "/web/index.html": "index.html", "/web/app.js": "app.js", "/web/style.css": "style.css",
                   "/favicon.ico": "favicon.ico", "/web/favicon.ico": "favicon.ico",
                   "/web/favicon.svg": "favicon.svg", "/web/favicon-32.png": "favicon-32.png",
                   "/web/apple-touch-icon.png": "apple-touch-icon.png"}
        if path not in allowed:
            return self.reply(404, {"error": "不存在。"})
        file = ROOT / "web" / allowed[path]
        content_type = {".ico": "image/x-icon", ".svg": "image/svg+xml", ".png": "image/png"}.get(file.suffix)
        content_type = content_type or (mimetypes.guess_type(str(file))[0] or "text/plain") + "; charset=utf-8"
        self.reply(200, file.read_bytes(), content_type)

    def do_POST(self):
        self.mutate()

    def do_DELETE(self):
        self.mutate()

    def mutate(self):
        self._drain_on_close = True
        self.close_connection = True
        if not self.valid_origin(mutation=True):
            return self.reply(403, {"error": "请求来源或面板凭据无效，请刷新面板。"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= MAX_REQUEST:
                return self.reply(413, {"error": "请求内容过大。"})
            if length and self.headers.get("Content-Type", "").split(";")[0].strip() != "application/json":
                return self.reply(415, {"error": "请求必须是 JSON。"})
            body = self.rfile.read(length)
            self._drain_on_close = False
            data = json.loads(body or b"{}")
            if not isinstance(data, dict):
                raise ValueError("请求必须是对象。")
            path = urllib.parse.urlsplit(self.path).path
            manager = self.server.manager
            if self.command == "DELETE":
                if not path.startswith("/api/apps/") or len(path.split("/")) != 4:
                    return self.reply(404, {"error": "不存在。"})
                manager.change_app(path.split("/")[3], delete=True)
            elif path == "/api/webdav":
                manager.sync.run(data)
            elif path == "/api/node-order":
                manager.reorder(data.get("order"))
            elif path == "/api/import":
                manager.import_yaml(data.get("yaml"))
            elif path == "/api/settings":
                manager.save_settings(data)
            elif path == '/api/mode':
                if set(data) != {'capture_mode'}:
                    raise ValueError('接管模式请求只能包含 capture_mode。')
                manager.set_capture_mode(data['capture_mode'])
            elif path == "/api/start":
                if hasattr(manager, "cancel_autostart_core"):
                    manager.cancel_autostart_core()
                manager.start()
            elif path == "/api/autostart":
                if "enabled" not in data or not set(data) <= {"enabled", "start_core"}:
                    raise ValueError("自动启动请求只能包含 enabled 和可选的 start_core。")
                enabled = data["enabled"]
                start_core = data.get("start_core", False)
                if not isinstance(enabled, bool) or not isinstance(start_core, bool):
                    raise ValueError("自动启动参数必须是布尔值。")
                manager.set_autostart(enabled, start_core=start_core)
            elif path == "/api/windows/diagnostics":
                if data != {"action": "inspect"}:
                    raise ValueError("仅支持只读联网检查。")
                return self.reply(200, manager.windows_diagnostics())
            elif path == "/api/windows/network":
                if set(data) != {"ipv6"}:
                    raise ValueError("只接受 IPv6 策略。")
                manager.set_windows_network(data)
            elif path == "/api/promote":
                if data:
                    raise ValueError("接管面板请求不能包含多余字段。")
                if getattr(self.server, "hosted", False):
                    self.server.hosted = False
                    print("RuleProxy 面板已接管为常驻模式。", flush=True)
            elif path == "/api/quit":
                # A failed safe stop must leave the panel available for retry,
                # with the guard and core still owned by this manager.
                manager.begin_quit()
                # Answer first: the page then knows the panel is going away on purpose.
                self.server.quit_requested.set()
                self.reply(200, {"quitting": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            elif path == "/api/stop":
                manager.stop()
            elif path == "/api/node":
                manager.select_node(data.get("name"))
            elif path == "/api/node-test":
                if set(data) != {'name'}:
                    raise ValueError("节点测试请求只能包含 name。")
                return self.reply(200, manager.test_node(data['name']))
            elif path == "/api/node-speedtest":
                if set(data) != {'name'}:
                    raise ValueError("节点测速请求只能包含 name。")
                return self.reply(200, manager.speedtest_node(data['name']))
            elif path == "/api/apps":
                manager.add_app(data)
            elif path == "/api/launch-enabled":
                results = []
                for app in list(manager.settings["apps"]):
                    if app["enabled"]:
                        try:
                            result = manager.launch(app["id"])
                        except Exception as exc:
                            result = {"error": str(exc)}
                        results.append({"id": app["id"], "label": app["label"], **result})
                return self.reply(200, {"results": results})
            elif path.startswith("/api/apps/"):
                parts = path.split("/")
                if len(parts) == 4:
                    manager.change_app(parts[3], data.get("enabled"))
                elif len(parts) == 5 and parts[4] == "node":
                    if set(data) != {"node"}:
                        raise ValueError("应用节点请求只能包含 node。")
                    manager.set_app_node(parts[3], data["node"])
                elif len(parts) == 5 and parts[4] == "scope":
                    if set(data) != {"scope"}:
                        raise ValueError("应用范围请求只能包含 scope。")
                    manager.set_windows_scope(parts[3], data["scope"])
                elif len(parts) == 5 and parts[4] == "shortcut":
                    created = manager.create_shortcuts(parts[3])
                    return self.reply(200, {**self.state_payload(), "created": created})
                elif len(parts) == 5 and parts[4] == "profile":
                    manager.set_app_profile(parts[3], data.get("use_original_data"))
                elif len(parts) == 5 and parts[4] == "launch":
                    if not set(data) <= {"new_window"}:
                        raise ValueError("启动应用请求只能包含 new_window。")
                    new_window = data.get("new_window", False)
                    if not isinstance(new_window, bool):
                        raise ValueError("new_window 必须是布尔值。")
                    result = manager.launch(parts[3], new_window=True) if new_window else manager.launch(parts[3])
                    return self.reply(200, result)
                elif len(parts) == 5 and parts[4] == "stop":
                    manager.stop_app(parts[3])
                else:
                    return self.reply(404, {"error": "不存在。"})
            else:
                return self.reply(404, {"error": "不存在。"})
            self.reply(200, self.state_payload())
        except (ValueError, TypeError, OSError, RuntimeError) as exc:
            self.reply(400, {"error": str(exc)})
        except Exception as exc:
            # Record frame locations only. Paths, exception messages and
            # request contents can include private profile or node data.
            frames = " ".join(f"{frame.f_code.co_name}:{line}"
                              for frame, line in traceback.walk_tb(exc.__traceback__))
            if sys.stderr is not None:
                print(f"PanelFailure {type(exc).__name__} {frames}", file=sys.stderr, flush=True)
            self.reply(500, {"error": "操作未完成。启动失败时不会启动应用；运行中发生故障时不保证阻止直连。请查看本机 panel.log 或运行终端。"})


def _open_running_panel(args, url: str, state: dict) -> bool:
    """Another panel already owns the port: use or promote it instead of starting a second one."""
    if state.get("hosted") is True and state.get("token"):
        try:
            promoted = post(args.port, state["token"], "/api/promote")
            if isinstance(promoted, dict):
                state = promoted
            print(f"RuleProxy 面板已接管为常驻模式：{url}", flush=True)
        except PanelError:
            refreshed = panel_state(args.port)
            if refreshed is None:
                return False
            state = refreshed
            print(f"RuleProxy 面板已在运行：{url}", flush=True)
    else:
        print(f"RuleProxy 面板已在运行：{url}", flush=True)
    if args.start_core and not state.get("running"):
        try:
            post(args.port, state["token"], "/api/start")
        except PanelError as exc:
            raise SystemExit(f"RuleProxy: {exc}") from None
    elif getattr(args, "auto_start_core", False) and state.get("imported") and not state.get("running") and state.get("token"):
        try:
            post(args.port, state["token"], "/api/start")
        except PanelError as exc:
            print(f"RuleProxy: 登录后自动启动核心未完成（面板将继续运行）：{exc}", file=sys.stderr, flush=True)
    if not args.no_browser:
        webbrowser.open(url)
    return True


def _running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _refuse_root(platform: str | None = None) -> None:
    """Keep Linux's browser-sandbox requirement; Windows supports the owner's token."""
    platform = sys.platform if platform is None else platform
    if platform.startswith("linux") and _running_as_root():
        raise SystemExit("RuleProxy: 请用登录桌面的普通用户运行，不要用 sudo 或 root。root 下 Chrome、ChatGPT 等程序必须关闭浏览器沙箱才能启动，本工具不会这样做。")


def _tolerant_console() -> None:
    """Never crash on a message the console cannot encode (a redirected cp1252 pipe on Windows)."""
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (OSError, ValueError):
                pass


def _windowless_log(state_dir: Path) -> bool:
    """Started without a console (pythonw): keep the panel's messages in panel.log in its data folder.

    Returns True when the panel has no console of its own.
    """
    if sys.stdout is not None and sys.stderr is not None:
        return False
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        path = state_dir / "panel.log"
        # Start over past the limit, so a panel that always runs in the background cannot grow it without end.
        mode = "w" if path.is_file() and path.stat().st_size > LOG_LIMIT else "a"
        stream = open(path, mode, encoding="utf-8", errors="replace", buffering=1)
    except OSError:
        return True
    stream.write(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')} RuleProxy {__version__} ---\n")
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream
    return True


def main():
    _tolerant_console()
    parser = argparse.ArgumentParser(description="RuleProxy local web panel")
    parser.add_argument("--port", type=int, default=8879, help="panel HTTP port (default: 8879)")
    parser.add_argument("--proxy-port", type=int, default=10809, help="local Mihomo mixed proxy port (default: 10809)")
    parser.add_argument("--controller-port", type=int, default=19097, help="local Mihomo controller port (default: 19097)")
    parser.add_argument("--start-core", action="store_true", help="start the core using the saved YAML on launch")
    parser.add_argument("--auto-start-core", action="store_true",
                        help="gently start the core in the background after login if a YAML is saved")
    parser.add_argument("--state-dir", type=Path, default=state_directory())
    browser = parser.add_mutually_exclusive_group()
    browser.add_argument("--no-browser", action="store_true", dest='no_browser',
                         help="leave the browser closed (the default on Windows)")
    browser.add_argument("--open-browser", action="store_false", dest='no_browser',
                         help="open the panel in the browser for this manual launch")
    parser.set_defaults(no_browser=sys.platform == 'win32')
    parser.add_argument("--create-panel-shortcut", type=Path, metavar="DESTINATION",
                        help="create the Windows panel shortcut without a console, then exit")
    parser.add_argument("--shortcut-root", type=Path, metavar="INSTALL_ROOT",
                        help="final install root for a shortcut created during staging")
    parser.add_argument("--launch-app", metavar="APP_ID", help="start one saved app from a desktop shortcut, then exit when it closes")
    args = parser.parse_args()
    if args.shortcut_root is not None and args.create_panel_shortcut is None:
        parser.error('--shortcut-root requires --create-panel-shortcut')
    if args.create_panel_shortcut is not None:
        from .shortcuts import create_panel_shortcut

        create_panel_shortcut(args.create_panel_shortcut, args.shortcut_root)
        return
    ports = (args.port, args.proxy_port, args.controller_port)
    if any(not 1025 <= port <= 65535 for port in ports) or len(set(ports)) != len(ports):
        parser.error("Panel, proxy, and controller ports must be 1025–65535 and all different")
    windowless = _windowless_log(args.state_dir)
    try:
        _run(args, windowless)
    except SystemExit as exc:
        # Without a console nobody would see why the panel did not start.
        if windowless and isinstance(exc.code, str):
            from .shortcut_launcher import _notify

            print(exc.code, file=sys.stderr, flush=True)
            if sys.platform != 'win32':
                _notify("RuleProxy", exc.code.removeprefix("RuleProxy: "))
        raise


def _auto_start_core(
    manager: Manager,
    quit_requested: threading.Event,
    *,
    retry_delays: tuple[float, ...] = AUTO_START_CORE_DELAYS,
) -> bool:
    """Gently start the core in the background after login with bounded backoff retries.

    Never exits the panel process on missing YAML or startup failure, and aborts
    immediately when the user manually starts/stops the core or quits the panel.
    """
    cancelled_event = getattr(manager, "_autostart_core_cancelled", None)

    def cancelled() -> bool:
        return (
            quit_requested.is_set()
            or getattr(manager, "quitting", False)
            or (getattr(manager, "closed", None) is not None and manager.closed.is_set())
            or (cancelled_event is not None and cancelled_event.is_set())
        )

    def wait_backoff(delay: float) -> bool:
        if delay <= 0:
            return cancelled()
        deadline = time.monotonic() + delay
        while True:
            if cancelled():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return cancelled()
            step = min(remaining, 0.1)
            if cancelled_event is not None:
                if cancelled_event.wait(step):
                    return True
            else:
                if quit_requested.wait(step):
                    return True

    if cancelled() or manager.compiled is None:
        return False
    if manager.core is not None and manager.core.poll() is None:
        return True

    last_error: Exception | None = None
    total_attempts = len(retry_delays) + 1
    for attempt in range(total_attempts):
        if cancelled() or manager.compiled is None:
            return False
        if manager.core is not None and manager.core.poll() is None:
            return True
        try:
            manager.start()
            print("RuleProxy: 已在后台自动启动代理核心。", flush=True)
            return True
        except (ValueError, TypeError, OSError, RuntimeError) as exc:
            last_error = exc
            if cancelled() or attempt >= len(retry_delays):
                break
            if wait_backoff(retry_delays[attempt]):
                return False

    if not cancelled() and last_error is not None:
        print(
            f"RuleProxy: 登录后自动启动核心失败，已尝试 {total_attempts} 次，面板将继续运行：{last_error}",
            file=sys.stderr,
            flush=True,
        )
    return False


def _run(args, windowless: bool):
    _refuse_root()
    if args.launch_app:
        from .shortcut_launcher import run as run_shortcut

        raise SystemExit(run_shortcut(
            args.launch_app,
            state_dir=args.state_dir,
            panel_port=args.port,
            mixed_port=args.proxy_port,
            controller_port=args.controller_port,
            windowless=windowless,
        ))

    url = f"http://127.0.0.1:{args.port}"
    existing = panel_state(args.port)
    if existing is not None and _open_running_panel(args, url, existing):
        return
    try:
        server = PanelServer(args.port)
    except OSError as exc:
        # Lost a race with another panel that is still starting, or a different program holds the port.
        existing = wait_for_panel(args.port, 5)
        if existing is not None:
            if _open_running_panel(args, url, existing):
                return
            try:
                server = PanelServer(args.port)
            except OSError as retry_exc:
                existing = wait_for_panel(args.port, 5)
                if existing is not None and _open_running_panel(args, url, existing):
                    return
                raise SystemExit(f"RuleProxy: 无法使用面板端口 {args.port}（{retry_exc.strerror or retry_exc}）。该端口可能被其他程序占用，可用 --port 指定其他端口。") from None
        else:
            raise SystemExit(f"RuleProxy: 无法使用面板端口 {args.port}（{exc.strerror or exc}）。该端口可能被其他程序占用，可用 --port 指定其他端口。") from None

    manager = None
    explicit_interrupt = threading.Event()
    try:
        manager = Manager(
            args.state_dir,
            args.port,
            mixed_port=args.proxy_port,
            controller_port=args.controller_port,
        )
        server.manager = manager
        def shutdown_on_signal(number, _frame):
            if number == signal.SIGINT:
                explicit_interrupt.set()
            manager.cancel_autostart_core()
            threading.Thread(target=server.shutdown, daemon=True).start()
        for name in ("SIGINT", "SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)
            if number is not None:
                signal.signal(number, shutdown_on_signal)
        print("RuleProxy: " + url, flush=True)
        if windowless:
            print("Running without a window. Use Quit on the panel page to stop the panel and its protected applications.", flush=True)
        else:
            print("Press Ctrl+C, or use Quit on the panel page, to stop the panel and its protected applications.", flush=True)
        # The isolation check can take seconds; start it now so the page does not wait for it.
        threading.Thread(target=manager.protection, name="RuleProxyIsolationCheck", daemon=True).start()
        if args.start_core:
            try:
                manager.start()
            except ValueError as exc:
                raise SystemExit(f"RuleProxy: {exc}") from None
        elif getattr(args, "auto_start_core", False):
            threading.Thread(
                target=_auto_start_core,
                args=(manager, server.quit_requested),
                name="RuleProxyAutoStartCore",
                daemon=True,
            ).start()
        if not args.no_browser:
            webbrowser.open(url)
        server.serve_forever(poll_interval=0.2)
    finally:
        try:
            if manager is not None:
                manager.close(restore_global=(explicit_interrupt.is_set() or server.quit_requested.is_set()))
        finally:
            server.server_close()
