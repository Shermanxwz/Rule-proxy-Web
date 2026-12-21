"""Recognize Google's per-user Gemini launcher and its versioned executables."""

import os
from pathlib import Path
import re


_VERSION = re.compile(r"app-\d+(?:\.\d+){1,4}\Z", re.IGNORECASE)
_BINARIES = ("Gemini.exe", "GeminiAppLauncher.exe")
# Observed in installed Gemini 1.17.0's packaged switch validator. Reject
# explicitly rather than silently deleting user arguments or bypassing it.
_UNSUPPORTED_SWITCHES = frozenset({
    'remote-debugging-port', 'remote-debugging-pipe', 'remote-allow-origins',
    'inspect', 'inspect-brk', 'inspect-port', 'inspect-publish-uid',
    'proxy-server', 'proxy-pac-url', 'host-rules', 'host-resolver-rules',
    'ignore-certificate-errors', 'disable-web-security',
})


def validate_launch_args(args: list[str]) -> None:
    for arg in args:
        token = arg.strip()
        prefix = next((p for p in ('--', '-', '/')
                       if token.startswith(p) and len(token) > len(p)), None)
        if prefix is None:
            continue
        option = token[len(prefix):].split('=', 1)[0].lower()
        if option in _UNSUPPORTED_SWITCHES:
            # Report only the switch name, never a value (which may be a secret).
            raise ValueError(f'Gemini 不支持启动参数 --{option}；请从应用参数中移除。'
                             '代理环境变量不代表该应用已接受代理，联网状态须独立验证。')


def _root() -> Path | None:
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return None
    return (Path(local) / "Google" / "Gemini").resolve()


def is_gemini(path: str | Path) -> bool:
    """Match only Gemini's expected per-user installation, not its display name."""
    root = _root()
    if root is None:
        return False
    candidate = Path(path).resolve()
    if candidate.name.casefold() not in {name.casefold() for name in _BINARIES}:
        return False
    parent = candidate.parent
    return (str(parent).casefold() == str(root).casefold() or
            (_VERSION.fullmatch(parent.name) is not None and
             str(parent.parent).casefold() == str(root).casefold()))


def launch_path(path: str | Path) -> str:
    """Select the newest matching image under the verified application root."""
    from .windows_proxy_selection import versioned_image
    root = _root()
    selected = Path(path)
    if root is None or not is_gemini(selected):
        raise ValueError("请重新选择 Gemini 安装目录中的程序。")
    return versioned_image(root, selected.name, fallback=selected)
