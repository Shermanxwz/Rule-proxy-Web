"""Ordinary-user Windows application discovery and node capability checks."""
from __future__ import annotations

import ctypes
from dataclasses import replace
import ipaddress
import ntpath
import os
from pathlib import Path
import re
import socket
import stat
import urllib.parse

from .windows_proxy_policy import install_root, normalize_network, recommended_scope

_VERSION = re.compile(r"app-(\d{1,10}(?:\.\d{1,10}){0,6})\Z", re.I)
_IPV6_PROBE_URL = "https://[2606:4700:4700::1111]/cdn-cgi/trace"


def _plain(path: Path, *, directory: bool) -> None:
    info = path.lstat()
    if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))):
        raise ValueError("自动更新路径包含链接或重解析点，请重新选择实际安装目录内的程序。")


def _local_drive(path: Path) -> None:
    # Reject network namespaces, drive-relative and device paths before
    # querying file attributes. The broker repeats fixed-drive verification.
    if os.name != "nt":
        return
    if (not re.fullmatch(r"[a-zA-Z]:\\", path.anchor) or ".." in path.parts
            or any(":" in part for part in path.parts[1:])):
        raise ValueError("程序必须使用固定本地磁盘上的绝对路径，不能使用网络或设备路径。")
    drive_type = ctypes.WinDLL("kernel32", use_last_error=True).GetDriveTypeW
    drive_type.argtypes = [ctypes.c_wchar_p]
    drive_type.restype = ctypes.c_uint
    if drive_type(path.anchor) != 3:
        raise ValueError("请选择固定本地磁盘上的程序。")


def check_image_path(path: Path, *, propagate_missing=False) -> None:
    # Check before Path.resolve can hide a junction in an application selection.
    if not path.is_absolute():
        raise ValueError("请选择本地绝对程序路径。")
    _local_drive(path)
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
        if scope is None and recommended_scope(path) == "exact":
            return path
        install_root(path)
    return versioned_image(selected.parent.parent, selected.name)


def versioned_image(root: Path, name: str, *, fallback: Path | None = None) -> str:
    """Use only same-name plain images beneath numeric version directories."""
    if (not name or name != ntpath.basename(name) or not name.casefold().endswith(".exe")
            or not root.is_absolute()):
        raise ValueError("应用版本入口无效。")
    _local_drive(root)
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
                target = folder / name
                try:
                    _plain(target, directory=False)
                except FileNotFoundError:
                    continue
                candidates.append((tuple(map(int, match[1].split("."))), str(target)))
        if not candidates:
            if fallback is not None and fallback.parent == root and fallback.name == name:
                _plain(fallback, directory=False)
                return str(fallback)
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
        target = urllib.parse.urlsplit(_IPV6_PROBE_URL)
        address = str(ipaddress.IPv6Address(target.hostname))
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as route:
            route.connect((address, target.port or 443))
            source = ipaddress.IPv6Address(route.getsockname()[0])
            if source.is_loopback or source.is_link_local or source.is_unspecified or source.ipv4_mapped:
                return False
        path = "/proxies/" + urllib.parse.quote(compiled.selected_node, safe="") + "/delay?"
        path += urllib.parse.urlencode({"url": _IPV6_PROBE_URL,
                                        "timeout": 2500, "expected": "200"})
        result = controller("GET", path, timeout=3)
        return isinstance(result, dict) and type(result.get("delay")) is int and result["delay"] > 0
    except (OSError, RuntimeError, ValueError):
        return False


def routed_apps(manager):
    # Global mode retains WinINet. Add transparent rules only for a fixed
    # native route or an explicit choice of image / folder / child scope.
    # A web card never chooses an image-wide node for its browser.
    return [app for app in manager.settings["apps"] if app["enabled"] and
            (getattr(manager, "capture_mode", "applications") != "global" or app.get("windows_scope")
             or (app.get("proxy_node") and not app.get("web_app")))]


def system_routes(manager):
    images = {}
    groups = getattr(manager, "_windows_path_groups", ())
    for index, app in enumerate(routed_apps(manager)):
        if not app.get("proxy_node") or app.get("web_app") or app.get("adapter") == "chromium":
            # Chromium cards specify their own native listener. An image rule
            # here would swallow other PWAs that follow the main node.
            continue
        paths = groups[index] if index < len(groups) else (app["path"], *app.get("related_paths", ()))
        for image in paths:
            images[image] = app["proxy_node"]
    return images


def routing_options(manager, *, live: bool) -> dict:
    options = {}
    network = normalize_network(manager.settings.get("windows_network", {}))
    enabled = routed_apps(manager)
    # One executable may be shared by several web-app records, or selected
    # independently as well as listed as a helper. Never let list order decide.
    primary = {ntpath.normcase(app["path"]) for app in enabled}
    choices = {}
    for app in enabled:
        if "windows_scope" in app:
            path = app["path"]
            key = ntpath.normcase(path)
            scope = app["windows_scope"]
            if key in choices and choices[key][1] != scope:
                raise ValueError("同一程序路径的多条记录不能设置不同的接管范围，请先恢复智能推荐。")
            choices[key] = (path, scope)
    helpers = [path for app in enabled for path in app.get("related_paths", ())]
    helpers.extend(path for group in getattr(manager, "_windows_path_groups", ()) for path in group)
    for helper in helpers:
        key = ntpath.normcase(helper)
        if key not in primary and recommended_scope(helper) != "exact":
            choices.setdefault(key, (helper, "exact"))
    scopes = dict(choices.values())
    if scopes:
        options["scopes"] = scopes
    if "windows_network" in manager.settings:
        options["network"] = network
    # PWA identities share one browser EXE. Their per-card endpoints are
    # explicit Chromium switches, never competing image or directory rules.
    groups = getattr(manager, "_windows_path_groups", ())
    pinned = {}
    images = {}
    for app, paths in zip(enabled, groups):
        if app.get("web_app"):
            continue
        name = app.get("proxy_node")
        for path in paths:
            key = ntpath.normcase(path)
            if key in images and images[key][1] != name:
                raise ValueError("同一辅助程序不能同时走不同节点，请检查相关程序路径。")
            images[key] = (path, name)
    # Validate overlapping directory claims at edit time, including when
    # stopped. Dry-run ports only distinguish node identities, never bind.
    if live:
        ports = getattr(manager, "_node_ports", {})
    else:
        names = dict.fromkeys(name for _, name in images.values() if name)
        candidates = (p for p in range(65535, 1024, -1) if p != manager.mixed_port)
        ports = dict(zip(names, candidates))
    for path, name in images.values():
        if name:
            port = ports.get(name)
            if not port:
                raise ValueError("独立入口未准备好，请重新启动代理。")
            pinned[path] = port
    if pinned:
        options["path_ports"] = pinned
    if live and network["ipv6"] == "auto" and getattr(manager, "compiled", None) is not None:
        identity = (manager.core.pid, manager.compiled.selected_node)
        if getattr(manager, "_ipv6_probe_key", None) != identity:
            manager._ipv6_available = ipv6_available(manager.compiled, manager._controller)
            manager._ipv6_probe_key = identity
        options["ipv6_available"] = manager._ipv6_available
        if pinned:
            ports = set(pinned.values())
            cache = getattr(manager, "_ipv6_by_node", {})
            checked = {}
            for name, port in manager._node_ports.items():
                if port not in ports:
                    continue
                key = (manager.core.pid, name)
                if name == manager.compiled.selected_node:
                    checked[key] = manager._ipv6_available
                elif key in cache:
                    checked[key] = cache[key]
                else:
                    checked[key] = ipv6_available(replace(manager.compiled, selected_node=name), manager._controller)
            manager._ipv6_by_node = checked
            options["dual_ports"] = [manager._node_ports[name] for (_, name), ok in checked.items() if ok]
    return options
