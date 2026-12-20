"""Ordinary-user Windows application discovery and node capability checks."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import socket
import stat
import urllib.parse

from .windows_proxy_policy import install_root, normalize_network, recommended_scope

_VERSION = re.compile(r"app-(\d{1,10}(?:\.\d{1,10}){0,6})\Z", re.I)
_IPV6_TARGET = "2606:4700:4700::1111"


def _plain(path: Path, *, directory: bool) -> None:
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))):
        raise ValueError("自动更新路径包含链接或重解析点，请重新选择实际安装目录内的程序。")


def check_image_path(path: Path, *, propagate_missing=False) -> None:
    # Check before Path.resolve can hide a junction in an application selection.
    if not path.is_absolute():
        raise ValueError("请选择本地绝对程序路径。")
    try:
        for parent in reversed(path.parents):
            _plain(parent, directory=True)
        _plain(path, directory=False)
    except OSError as exc:
        if propagate_missing:
            raise
        raise ValueError("找不到这个程序。") from exc


def current_image(path: str, scope: str | None) -> str:
    """Follow numeric app-* siblings under the same anchor, never a name search."""
    selected = Path(path)
    version = _VERSION.fullmatch(selected.parent.name)
    if not version or scope == "exact" or not selected.is_absolute():
        return path
    if os.name == "nt":
        install_root(path)
    root = selected.parent.parent
    try:
        for parent in reversed((root, *root.parents)):
            _plain(parent, directory=True)
        candidates = []
        with os.scandir(root) as entries:
            for index, entry in enumerate(entries):
                if index >= 2048:
                    raise ValueError("版本目录过大，请手动选择当前版本的程序。")
                match = _VERSION.fullmatch(entry.name)
                if not match:
                    continue
                folder = Path(entry.path)
                _plain(folder, directory=True)
                target = folder / selected.name
                try:
                    _plain(target, directory=False)
                except FileNotFoundError:
                    continue
                candidates.append((tuple(map(int, match[1].split("."))), str(target)))
        if not candidates:
            raise ValueError("更新后找不到同名程序，请重新选择应用。")
        return max(candidates)[1]
    except OSError as exc:
        raise ValueError("无法安全检查应用版本目录，请重新选择实际程序。") from exc


def ipv6_available(compiled, controller) -> bool:
    """Require both a local IPv6 route and a successful IPv6-target node test."""
    if not socket.has_ipv6 or compiled is None:
        return False
    node = next((n for n in compiled.config.get("proxies", [])
                 if n.get("name") == compiled.selected_node), None)
    if not node or node.get("ipv6") is False or node.get("ip-version") == "ipv4":
        return False
    try:
        # UDP connect only queries the route. No datagram is sent to the target.
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as route:
            route.connect((_IPV6_TARGET, 443))
            source = ipaddress.IPv6Address(route.getsockname()[0])
            if source.is_loopback or source.is_link_local or source.is_unspecified or source.ipv4_mapped:
                return False
        path = "/proxies/" + urllib.parse.quote(compiled.selected_node, safe="") + "/delay?"
        path += urllib.parse.urlencode({"url": f"https://[{_IPV6_TARGET}]/cdn-cgi/trace",
                                        "timeout": 2500, "expected": "200"})
        result = controller("GET", path, timeout=3)
        return isinstance(result, dict) and type(result.get("delay")) is int and result["delay"] > 0
    except (OSError, RuntimeError, ValueError):
        return False


def routing_options(manager, *, live: bool) -> dict:
    options = {}
    network = normalize_network(manager.settings.get("windows_network", {}))
    scopes = {}
    for app in manager.settings["apps"]:
        if not app["enabled"]:
            continue
        path = app["path"]
        if "windows_scope" in app:
            scopes[path] = app["windows_scope"]
        # Related programs were explicitly selected as individual files.
        for helper in app.get("related_paths", ()):
            if recommended_scope(helper) != "exact":
                scopes.setdefault(helper, "exact")
    if scopes:
        options["scopes"] = scopes
    if "windows_network" in manager.settings:
        options["network"] = network
    if live and network["ipv6"] == "auto" and getattr(manager, "compiled", None) is not None:
        identity = (manager.core.pid, manager.compiled.selected_node)
        if getattr(manager, "_ipv6_probe_key", None) != identity:
            manager._ipv6_available = ipv6_available(manager.compiled, manager._controller)
            manager._ipv6_probe_key = identity
        options["ipv6_available"] = manager._ipv6_available
    return options
