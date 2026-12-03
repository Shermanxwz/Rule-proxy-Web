"""Start one saved app from a desktop shortcut without opening the web panel.

A running panel owns the protected instances. When one answers on the panel port,
the shortcut asks it to start the core (when needed) and the app, then exits.

Otherwise the shortcut becomes that panel: it serves the web panel on the same
port without opening a browser, starts the core and the app, and exits once no
app has run and no panel page has been open for a short while. Later shortcuts
and the web page use this panel. The port is bound before anything else is
started, so shortcuts started together end up sharing one panel instead of
racing for the proxy ports.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback

from .panel_client import panel_state, post, wait_for_panel


_APP_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
# A hosted panel stays this long after its last app closed, so a quick relaunch reuses it.
PANEL_IDLE_SECONDS = 30.0
# How long to wait for a panel that another shortcut is starting on the same port.
PANEL_START_WAIT_SECONDS = 20.0
# Native Windows warning dialog auto-dismiss timeout (milliseconds).
_WINDOWS_ALERT_TIMEOUT_MS = 15000


class LaunchError(RuntimeError):
    """A user-facing reason why the app did not start."""


def run(app_id: str, *, state_dir: Path, panel_port: int, mixed_port: int, controller_port: int,
        windowless: bool = False) -> int:
    try:
        if not isinstance(app_id, str) or not _APP_ID_RE.fullmatch(app_id):
            raise LaunchError("快捷方式中的应用 ID 无效，请在面板中重新创建快捷方式。")
        state = panel_state(panel_port)
        if state is None:
            server = _bind_panel(panel_port)
            if server is not None:
                _host_panel(server, app_id, Path(state_dir), panel_port, mixed_port, controller_port)
                return 0
            state = wait_for_panel(panel_port, PANEL_START_WAIT_SECONDS)
            if state is None:
                raise LaunchError(f"面板端口 {panel_port} 被其他程序占用。请关闭占用它的程序，或在面板中换用其他端口后重新创建快捷方式。")
        _launch_in_panel(panel_port, state, app_id)
        return 0
    except (RuntimeError, ValueError) as exc:  # LaunchError, PanelError and the runtime's own refusals
        return _report(str(exc), show_dialog=windowless)
    except OSError as exc:
        return _report(f"系统拒绝了启动请求：{exc.strerror or exc}", show_dialog=windowless)
    except Exception as exc:
        # A desktop shortcut has no console, so even an unexpected failure must reach the user.
        if sys.stderr is not None:
            traceback.print_exc(file=sys.stderr)
        return _report(f"启动失败：{exc}", show_dialog=windowless)


def _launch_in_panel(port: int, state: dict, app_id: str) -> None:
    token = state["token"]
    if not state.get("running"):
        post(port, token, "/api/start")
    post(port, token, f"/api/apps/{app_id}/launch")


def _bind_panel(port: int):
    """Claim the panel port, or return None when another process already holds it."""
    from .server import PanelServer

    try:
        return PanelServer(port)
    except OSError:
        return None


def _host_panel(server, app_id: str, state_dir: Path, panel_port: int, mixed_port: int, controller_port: int) -> None:
    from .manager import Manager

    stop = threading.Event()
    explicit_interrupt = threading.Event()
    _stop_on_signal(stop, explicit_interrupt)
    manager = None
    serving = None
    idle_exit = False
    try:
        manager = Manager(state_dir, panel_port, mixed_port=mixed_port, controller_port=controller_port)
        if manager.app(app_id) is None:
            raise LaunchError("这个应用已不在面板的清单中。请在面板中重新添加后再创建快捷方式。")
        server.manager = manager
        server.hosted = True
        serving = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, name="RuleProxyPanel", daemon=True)
        serving.start()
        manager.start()
        manager.launch(app_id)
        idle_since = None
        while not stop.wait(0.5):
            if server.quit_requested.is_set():
                break
            if not server.hosted:
                # Promoted to resident mode by a permanent panel launch.
                idle_since = None
                continue
            global_capture = (getattr(manager, 'capture_mode', 'applications') == 'global'
                              and (manager.core is not None or getattr(manager, '_global_fault', False)))
            if manager.has_active_apps() or server.viewer_recent() or global_capture:
                idle_since = None
            elif idle_since is None:
                idle_since = time.monotonic()
            elif time.monotonic() - idle_since >= PANEL_IDLE_SECONDS:
                idle_exit = True
                break
    finally:
        if serving is not None:
            server.shutdown()
        server.server_close()
        if manager is not None:
            clean_idle = (
                idle_exit
                and not getattr(manager, "_global_fault", False)
                and not getattr(manager, "error", "")
            )
            manager.close(restore_global=(explicit_interrupt.is_set() or server.quit_requested.is_set() or clean_idle))


def _stop_on_signal(stop: threading.Event, explicit_interrupt: threading.Event | None = None) -> None:
    def handler(number, _frame):
        if number == signal.SIGINT and explicit_interrupt is not None:
            explicit_interrupt.set()
        stop.set()

    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        if number is not None:
            try:
                signal.signal(number, handler)
            except (OSError, ValueError):
                pass


def _windows_interactive_desktop() -> bool:
    """True only when running on an interactive, visible Windows window station."""
    if sys.platform != "win32" or os.name != "nt":
        return False
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetProcessWindowStation.restype = wintypes.HANDLE
        winsta = user32.GetProcessWindowStation()
        if not winsta:
            return False

        class UserObjectFlags(ctypes.Structure):
            _fields_ = [("fInherit", wintypes.BOOL), ("fReserved", wintypes.BOOL), ("dwFlags", wintypes.DWORD)]

        flags = UserObjectFlags()
        needed = wintypes.DWORD()
        user32.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        user32.GetUserObjectInformationW.restype = wintypes.BOOL
        # UOI_FLAGS = 1, WSF_VISIBLE = 0x0001
        if not user32.GetUserObjectInformationW(winsta, 1, ctypes.byref(flags), ctypes.sizeof(flags), ctypes.byref(needed)):
            return False
        return bool(flags.dwFlags & 0x0001)
    except Exception:
        return False


def _windows_alert(title: str, message: str, *, timeout_ms: int = _WINDOWS_ALERT_TIMEOUT_MS) -> bool:
    """Show a bounded native dialog for a windowless Windows shortcut failure."""
    if not _windows_interactive_desktop():
        return False
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        dialog = getattr(user32, "MessageBoxTimeoutW", None)
        if dialog is None:
            return False
        dialog.argtypes = [
            wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT, wintypes.WORD, wintypes.DWORD,
        ]
        dialog.restype = ctypes.c_int
        # MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST
        dialog(None, message, title, 0x00000030 | 0x00010000 | 0x00040000, 0, timeout_ms)
        return True
    except Exception:
        return False


def _report(message: str, *, show_dialog: bool = False) -> int:
    title = "RuleProxy 无法启动应用"
    if sys.stderr is not None:
        print(f"{title}：{message}", file=sys.stderr, flush=True)
    if sys.platform == "win32":
        if show_dialog:
            _windows_alert(title, message)
    else:
        _notify(title, message)
    return 1


def _notify(title: str, message: str) -> None:
    """Linux desktop feedback; Windows background launchers report in panel.log."""
    if sys.platform == "win32":
        return
    if shutil.which("notify-send"):
        try:
            subprocess.run(["notify-send", "-a", "RuleProxy", title, message], capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.SubprocessError):
            pass
