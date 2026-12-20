"""Pure, bounded policy for the Windows application-routing backend."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import ntpath
from pathlib import PureWindowsPath
import re

SCHEMA_VERSION = 2
V2_OPS = frozenset({"apply", "route_diagnostics", "sample_start", "sample_cancel"})
SERVICE_NAME = "RuleProxyControl"
ENGINE_SERVICE_NAME = "ProxiFyreService"
# A UTF-8 YAML source has its own 2 MiB bound. JSON escaping can at most
# double otherwise valid YAML text; leave a fixed allowance for the envelope.
MAX_GLOBAL_SOURCE = 2 * 1024 * 1024
MAX_MESSAGE = 2 * MAX_GLOBAL_SOURCE + 64 * 1024
MAX_PATHS = 128
MAX_IPC_GROUPS = 128
MAX_IPC_MEMBERSHIPS = 512
MAX_IPC_CLIENT_RULES = 256
SID_RE = re.compile(r"S-1-5-21-(?:\d+-){3}\d+\Z")
HASH_RE = re.compile(r"[0-9a-f]{64}\Z")
SENSITIVE_NAMES = frozenset({"svchost.exe", "services.exe", "lsass.exe", "winlogon.exe",
    "csrss.exe", "smss.exe", "wininit.exe", "spoolsv.exe", "registry", "system"})
LIMITATIONS = [
    "规则按程序路径匹配，同一路径的其他实例也可能被接管；已有连接需要重启应用后重新建立。",
    "仅主程序按完整 EXE 路径匹配。安装目录规则会覆盖目录内新增的程序。排除项会中断子进程继承。",
    "子进程依赖 ETW，服务重启后已退出的父进程无法补录，必要时请重启应用。",
    "DNS 默认为直连（UDP 和 TCP 53）；开启 DNS 代理会影响全机，包括未选应用。",
    "仅 IPv4 会阻断匹配应用的普通 IPv6 流量，但上游可能直放 IPv6 分片。",
    "代理引擎停止或故障后可能恢复直连；Windows 模式不提供严格隔离。",
]
APP_GUARD_LIMITATIONS = [
    "出站守卫已启用：所选程序仅可连接本机代理端口，直连、局域网、其他本机端口、直连 DNS 与 IPv6 出站均被 WFP 持久规则阻断。",
    "系统服务代办的 DNS 解析不是应用自身连接，仍可能从网卡外发；应用自身的直连 DNS 已被阻断。",
    "规则按程序路径身份匹配；异名子进程需要显式添加其程序路径才会纳入守卫。",
    "启用前已建立的连接需要重启应用后才受守卫约束；守卫尚未通过 Windows 原生不泄漏验收，不提供 Linux 等效隔离。",
]
GLOBAL_LIMITATIONS = [
    "全局模式会接管整台设备；应用仍以面板当前账户权限运行。",
    "TUN strict-route 本身不等同于核心或服务故障后的独立防直连保护。",
    "保护状态以独立 guard 的实际状态和原生测试为准，不能据启动成功宣称零泄漏。",
]


class ProxyError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def pipe_name(owner_sid: str) -> str:
    if not isinstance(owner_sid, str) or not SID_RE.fullmatch(owner_sid):
        raise ProxyError("invalid_deployment", "安装用户 SID 无效。")
    return "RuleProxyControl-v1-" + hashlib.sha256(owner_sid.encode("ascii")).hexdigest()[:16]


# Clients submit explicit executable paths and scope selections. The broker
# derives every pattern independently. Never accept a caller's glob, proxy
# endpoint, DNS proxy ID, log path, or log level on the pipe.
SCOPES = ("exact", "directory", "children")
SHELL_NAMES = SENSITIVE_NAMES | frozenset({
    "explorer.exe", "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe",
    "windowsterminal.exe", "wt.exe", "conhost.exe", "openconsole.exe", "runtimebroker.exe",
    "taskhostw.exe", "sihost.exe", "rundll32.exe", "dllhost.exe", "wscript.exe", "cscript.exe",
    "bash.exe", "sh.exe", "wsl.exe", "wslhost.exe", "msiexec.exe", "winlogon.exe",
})
DEFAULT_EXCLUDES = ("mihomo.exe", "ProxiFyre.exe", "ProxiFyreUI.exe")
_VERSION_DIR = re.compile(r"app-\d[\w.-]{0,79}\Z", re.I)
_RESERVED_DIRS = frozenset({
    "users", "windows", "windows.old", "system32", "syswow64", "program files",
    "program files (x86)", "common files", "programdata", "programs", "windowsapps",
    "applications", "apps", "packages", "tools", "temp", "tmp", "public",
    "appdata", "local", "locallow", "roaming", "desktop", "downloads", "documents",
    "start menu", "startup", "bin", "system volume information", "$recycle.bin",
})
_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?\Z", re.I)
_EXE = re.compile(r'[^\\/:*?"<>|\x00-\x1f]{1,251}\.exe\Z', re.I)


def _absolute(value: str) -> str:
    if (not isinstance(value, str) or len(value) > 4096
            or not re.match(r"^[a-zA-Z]:[\\/]", value)
            or re.search(r'[\x00-\x1f:*?"<>|\ud800-\udfff]', value[2:])):
        raise ProxyError("invalid_policy", "请选择本地磁盘中的绝对 EXE 路径，不能使用通配符或设备路径。")
    path = value.replace("/", "\\")
    if any(not part or part != part.strip() or part.endswith(".") or _DEVICE.fullmatch(part)
           or len(part) > 255 for part in path[3:].split("\\")):
        raise ProxyError("invalid_policy", "程序路径不能包含空段、相对目录、设备名或首尾空格。")
    if not _EXE.fullmatch(ntpath.basename(path)):
        raise ProxyError("invalid_policy", "请选择本地磁盘中的绝对 EXE 路径。")
    return path


def normalize_paths(paths, *, root=r"C:\Program Files\RuleProxy-Web",
                    proxifyre_root=r"C:\Program Files\ProxiFyre", windows_root=r"C:\Windows") -> list[str]:
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_PATHS:
        raise ProxyError("invalid_policy", "请选择 1 至 128 个明确的程序路径。")
    result, seen = [], set()
    protected = [ntpath.normcase(ntpath.normpath(str(value))).rstrip("\\")
                 for value in (root, proxifyre_root)]
    system = ntpath.normcase(ntpath.normpath(str(windows_root))).rstrip("\\")
    for value in paths:
        path = _absolute(value)
        key = ntpath.normcase(path)
        if (any(key == base or key.startswith(base + "\\") for base in protected)
                or ntpath.basename(key) in SENSITIVE_NAMES
                or (key.startswith(system + "\\") and key != system + r"\system32\curl.exe")):
            raise ProxyError("invalid_policy", "不能接管代理组件或系统服务程序。")
        if key not in seen:
            seen.add(key)
            result.append(path)
    return result


def install_root(path, *, root=r"C:\Program Files\RuleProxy-Web",
                 proxifyre_root=r"C:\Program Files\ProxiFyre", windows_root=r"C:\Windows") -> str:
    """Anchor only the containing application, or its parent for app-<version>."""
    path = _absolute(path)
    if ntpath.basename(path).lower() in SHELL_NAMES:
        raise ProxyError("invalid_policy", "系统进程、终端和命令解释器不能接管目录或继承子进程。")
    anchor = ntpath.dirname(path)
    if _VERSION_DIR.fullmatch(ntpath.basename(anchor)):
        anchor = ntpath.dirname(anchor)
    key = ntpath.normcase(anchor)
    parts = PureWindowsPath(key).parts[1:]
    reserved = [ntpath.normcase(ntpath.normpath(str(item))).rstrip("\\")
                for item in (root, proxifyre_root, windows_root)]
    if (len(parts) < 2 or parts[-1] in _RESERVED_DIRS
            or (parts[0] in {"users", "documents and settings", "profiles"} and len(parts) < 3)
            or any(part in {"windows", "windows.old", "system32", "syswow64", "temp", "tmp",
                            "downloads", "$recycle.bin", "system volume information"} for part in parts)
            or any(re.search(r"~\d", part) for part in parts)
            or any(key == item or key.startswith(item + "\\") or item.startswith(key + "\\")
                   for item in reserved)):
        raise ProxyError("invalid_policy", "目录范围过宽或包含系统、临时或用户根目录，请选择应用专属安装目录内的 EXE 或仅主程序。")
    return anchor


def recommended_scope(path: str, adapter: str = "") -> str:
    try:
        install_root(path)
    except ProxyError:
        return "exact"
    name = ntpath.basename(path).lower()
    if name in {"gemini.exe", "geminiapplauncher.exe", "antigravity.exe", "claude.exe",
                "chatgpt.exe", "electron.exe", "code.exe", "cursor.exe"}:
        return "children"
    if _VERSION_DIR.fullmatch(ntpath.basename(ntpath.dirname(path))):
        return "directory"
    return "exact"


def normalize_excludes(values) -> list[str]:
    if not isinstance(values, list) or len(values) > MAX_PATHS:
        raise ProxyError("invalid_policy", "直连排除最多支持 128 项。")
    result = {}
    for value in values:
        if not isinstance(value, str) or not value.strip() or value != value.strip():
            raise ProxyError("invalid_policy", "直连排除请填写 EXE 名称或完整路径。")
        if any(c in value for c in "\\/:"):
            entry = _absolute(value)
        else:
            entry = value if value.lower().endswith(".exe") else value + ".exe"
            if (not _EXE.fullmatch(entry) or _DEVICE.fullmatch(entry)
                    or re.search(r"[\ud800-\udfff]", entry) or entry.startswith(".")):
                raise ProxyError("invalid_policy", "直连排除只接受完整 EXE 名称或绝对路径，不能使用通配符。")
        if ntpath.basename(entry).lower() in SHELL_NAMES:
            raise ProxyError("invalid_policy", "不能排除系统进程或常见 shell，这会截断子进程继承链。")
        result[ntpath.normcase(entry)] = entry
    return [result[key] for key in sorted(result)]


def _dns_server(value: str) -> str:
    try:
        if not isinstance(value, str) or not 1 <= len(value) <= 80 or "%" in value:
            raise ValueError
        port = None
        match = re.fullmatch(r"\[([:a-fA-F0-9.]+)\]:([0-9]{1,5})", value)
        if match:
            address = ipaddress.IPv6Address(match[1])
            port = int(match[2])
        elif value.count(":") == 1:
            host, number = value.split(":")
            if not re.fullmatch(r"[0-9]{1,5}", number):
                raise ValueError
            address, port = ipaddress.IPv4Address(host), int(number)
        else:
            address = ipaddress.ip_address(value)
        if (address.is_multicast or address.is_unspecified or address.is_loopback or address.is_link_local
                or getattr(address, "ipv4_mapped", None) is not None
                or address == ipaddress.IPv4Address("255.255.255.255")):
            raise ValueError
        if port is None:
            return str(address)
        if not 1 <= port <= 65535:
            raise ValueError
        return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    except ValueError as exc:
        raise ProxyError("invalid_policy", "DNS 服务器须为可路由的 IP 地址，可附端口，IPv6 带端口时请加方括号。") from exc


def normalize_network(value) -> dict:
    if not isinstance(value, dict) or set(value) - {"dns", "ipv6", "excludes"}:
        raise ProxyError("invalid_policy", "高级网络设置字段无效。")
    mode = value.get("ipv6", "auto")
    if mode not in ("auto", "dual", "ipv4"):
        raise ProxyError("invalid_policy", "IPv6 策略必须是自动、允许双栈或仅 IPv4。")
    dns = value.get("dns", {"mode": "Direct"})
    if (not isinstance(dns, dict) or set(dns) - {"mode", "serverOverride"}
            or dns.get("mode") not in ("Direct", "Proxy")
            or ("serverOverride" in dns and dns["mode"] != "Proxy")):
        raise ProxyError("invalid_policy", "仅开启全机 DNS 代理时可指定 DNS 服务器。")
    result = {"mode": dns["mode"]}
    if "serverOverride" in dns:
        server = _dns_server(dns["serverOverride"])
        if mode == "ipv4" and server.count(":") > 1:
            raise ProxyError("invalid_policy", "仅 IPv4 时不能使用 IPv6 DNS 服务器。")
        result["serverOverride"] = server
    return {"dns": result, "ipv6": mode, "excludes": normalize_excludes(value.get("excludes", []))}


def route_options(selected: list[str], routing, **directories) -> tuple[dict, dict, bool]:
    if routing is None:
        routing = {}
    if not isinstance(routing, dict) or set(routing) - {"network", "scopes", "ipv6_available"}:
        raise ProxyError("invalid_policy", "Windows 应用策略字段无效。")
    network = normalize_network(routing.get("network", {}))
    available = routing.get("ipv6_available", False)
    scopes = routing.get("scopes", {})
    if type(available) is not bool or not isinstance(scopes, dict) or len(scopes) > MAX_PATHS:
        raise ProxyError("invalid_policy", "应用范围或 IPv6 能力无效。")
    keys = {ntpath.normcase(path) for path in selected}
    result = {}
    for path, scope in scopes.items():
        key = ntpath.normcase(_absolute(path))
        if key not in keys or key in result or not isinstance(scope, str) or scope not in SCOPES:
            raise ProxyError("invalid_policy", "请为所选主程序指定唯一的有效接管范围。")
        result[key] = scope
    dual = network["ipv6"] == "dual" or (network["ipv6"] == "auto" and available)
    if not dual and network["dns"].get("serverOverride", "").count(":") > 1:
        raise ProxyError("invalid_policy", "当前 IPv6 不可用，请更换 DNS 地址或手动允许双栈。")
    return result, network, dual


def _distinct(paths):
    values = {}
    for path in paths:
        values.setdefault(ntpath.normcase(path), path)
    return [values[k] for k in sorted(values)]


def exact_image_pattern(path: str) -> str:
    """Use ProxiFyre 2.11 full-path matching for one verified drive and EXE.

    Plain paths are substrings, so Tool.exe also matches Tool.exe.other.exe.
    The upstream validator treats C:* as matching exactly one drive. In a
    Win32 absolute process image the drive segment is exactly two characters,
    so this * can only match the empty string. All other segments are literal.
    """
    path = _absolute(path)
    return path[:2] + "*" + path[2:]


def routing_patterns(path, scope, *, smart=False, **directories) -> tuple[str, str | None]:
    if scope == "exact":
        return path, None
    anchor = install_root(path, **directories)
    if scope == "directory":
        return path, ntpath.join(anchor, "**")
    # A versioned child root must survive an updater removing the old exe.
    # Only the directory segment is variable, never the drive or file name.
    entry = path
    if ntpath.dirname(path) != anchor:
        entry = ntpath.join(anchor, "app-*", ntpath.basename(path))
    return entry, ntpath.join(anchor, "**") if smart else None


def build_policy(paths, proxy_port, *, routing=None, **directories) -> dict:
    if type(proxy_port) is not int or not 1025 <= proxy_port <= 65535:
        raise ProxyError("invalid_policy", "本机 SOCKS 端口必须在 1025 至 65535 之间。")
    selected = normalize_paths(paths, **directories)
    scopes, network, dual = route_options(selected, routing, **directories)
    # ProxiFyre name exclusions use substring matching. A whole-path glob
    # with a fixed final segment excludes only that exact executable name.
    excluded = _distinct([*DEFAULT_EXCLUDES, *network["excludes"]])
    excludes = [exact_image_pattern(item) if ntpath.dirname(item) else "**\\" + item for item in excluded]
    groups = {"children": [], "exact": [], "directory": []}
    for path in selected:
        key = ntpath.normcase(path)
        if any(ntpath.normcase(item) == ntpath.basename(key) or
               (ntpath.dirname(item) and ntpath.normcase(item) == key) for item in excluded):
            raise ProxyError("invalid_policy", "选中程序也在直连排除中，请取消选择或删除该排除项。")
        smart = key not in scopes
        scope = scopes.get(key, recommended_scope(path))
        entry, pattern = routing_patterns(path, scope, smart=smart, **directories)
        if scope != "directory":
            groups[scope].append(exact_image_pattern(entry) if entry == path else entry)
        if smart and scope == "children" and entry == path:
            groups["children"].append(ntpath.join(ntpath.dirname(path), "app-*", ntpath.basename(path)))
        if pattern:
            groups["directory"].append(pattern)
    rules = []
    for name, entries in groups.items():
        if not entries:
            continue
        rules.append({"id": "ruleproxy-" + name, "appNames": _distinct(entries),
                      "includeChildren": name == "children",
                      "socks5ProxyEndpoint": "127.0.0.1:" + str(proxy_port),
                      "socks5Transport": "TCP", "supportedProtocols": ["TCP", "UDP"],
                      "supportedAddressFamilies": ["IPv4", "IPv6"] if dual else ["IPv4"]})
    dns = dict(network["dns"])
    if dns["mode"] == "Proxy":
        dns["proxyId"] = rules[0]["id"]
    return {"logLevel": "Info", "bypassLan": False, "excludes": excludes, "dns": dns, "proxies": rules}


def policy_identity(compiled: dict) -> str:
    """Keep rule order and every setting, including unknown future properties."""
    def canonical(value, field=None):
        if isinstance(value, dict):
            return {key: canonical(item, key) for key, item in value.items()}
        if isinstance(value, list):
            if field in ("appNames", "excludes"):
                return sorted({ntpath.normcase(item) for item in value})
            if field in ("supportedAddressFamilies", "supportedProtocols"):
                return sorted(set(value))
            return [canonical(item) for item in value]
        return value
    return json.dumps(canonical(compiled), sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def normalize_ipc_groups(groups, **directories) -> list[list[str]]:
    """Application membership only; never accept caller-selected ports or PIDs."""
    if type(groups) is not list or len(groups) > MAX_IPC_GROUPS:
        raise ProxyError('invalid_request', 'Local IPC requires at most 128 application groups')
    result, seen, paths, memberships = [], set(), set(), 0
    for group in groups:
        normalized = normalize_paths(group, **directories)
        key = tuple(sorted(ntpath.normcase(path) for path in normalized))
        if key in seen:
            continue
        seen.add(key)
        memberships += len(key)
        paths.update(key)
        if len(paths) > MAX_PATHS or memberships > MAX_IPC_MEMBERSHIPS:
            raise ProxyError('invalid_request', 'Local IPC application membership limit exceeded')
        result.append(list(key))
    return sorted(result)


def validate_global_request(request: dict) -> None:
    """Validate data only; the broker compiles it again before privileged use."""
    source, secret = request.get("source"), request.get("secret")
    try:
        source_size = len(source.encode("utf-8")) if isinstance(source, str) else 0
    except UnicodeError as exc:
        raise ProxyError("invalid_request", "全局 YAML 必须是有效的 UTF-8 文本。") from exc
    if (not isinstance(source, str) or not source or "\0" in source
            or source_size > MAX_GLOBAL_SOURCE):
        raise ProxyError("invalid_request", "全局 YAML 必须是至多 2 MiB 的文本。")
    if (not isinstance(secret, str) or not secret.strip() or len(secret) > 512
            or "\0" in secret):
        raise ProxyError("invalid_request", "核心控制密钥无效。")
    for key in ("mixed_port", "controller_port"):
        if type(request.get(key)) is not int or not 1025 <= request[key] <= 65535:
            raise ProxyError("invalid_request", "全局核心本地端口无效。")
    if request["mixed_port"] == request["controller_port"]:
        raise ProxyError("invalid_request", "核心监听端口不能重复。")
    node = request.get("selected_node")
    if node is not None and (not isinstance(node, str) or not node or len(node) > 4096 or "\0" in node):
        raise ProxyError("invalid_request", "所选节点无效。")
    if type(request.get("require_strict", False)) is not bool:
        raise ProxyError("invalid_request", "严格保护选项无效。")


def decode_request(raw: bytes) -> dict:
    if not isinstance(raw, bytes) or not raw or len(raw) > MAX_MESSAGE:
        raise ProxyError("invalid_request", "请求大小无效。")
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ProxyError("invalid_request", "请求含有重复字段。")
            value[key] = item
        return value
    try:
        request = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ProxyError("invalid_request", "请求不是有效的 JSON。") from exc
    if not isinstance(request, dict):
        raise ProxyError("invalid_request", "请求必须是对象。")
    common = {"schema_version", "request_id", "op", "client_pid"}
    operation = request.get("op")
    if not isinstance(operation, str):
        raise ProxyError("invalid_request", "请求操作无效。")
    extra = {"apply": {"paths", "proxy_port", "mihomo_pid", "generation", "routing"},
             "sample_start": {"confirmed"},
             "global_start": {"source", "secret", "mixed_port", "controller_port", "selected_node", "require_strict"},
             "global_select_node": {"selected_node"},
             "app_guard_apply": {"proxy_port"}, "app_guard_revoke": set(),
              "antigravity_ipc": {"enabled"}, "local_ipc": {"groups"},
             "container_allow": {"container", "proxy_port"}, "container_revoke": {"container"}}
    expected = common | extra.get(operation, set())
    if (operation not in V2_OPS and operation not in {"status", "apply", "stop", "stop_retain_guard", "global_status", "global_start", "global_stop", "global_select_node",
                           "app_guard_apply", "app_guard_revoke", "antigravity_ipc", "local_ipc",
                          "container_allow", "container_revoke"}
            or set(request) != expected
            or type(request.get("schema_version")) is not int or request.get("schema_version") != (SCHEMA_VERSION if operation in V2_OPS else 1)
            or not isinstance(request.get("request_id"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", request["request_id"])
            or type(request.get("client_pid")) is not int or not 1 <= request["client_pid"] <= 0xFFFFFFFF):
        raise ProxyError("invalid_request", "请求协议或字段无效。")
    if operation == "antigravity_ipc" and type(request["enabled"]) is not bool:
        raise ProxyError("invalid_request", "IPC enabled must be a boolean")
    if operation == 'local_ipc':
        normalize_ipc_groups(request['groups'])
    if operation == "sample_start" and request["confirmed"] is not True:
        raise ProxyError("invalid_request", "请先确认服务重启和子进程继承风险。")
    if operation == "apply":
        if not isinstance(request["routing"], dict):
            raise ProxyError("invalid_policy", "应用接管策略必须为对象。")
        build_policy(request["paths"], request["proxy_port"], routing=request["routing"])
        for name in ("generation", "mihomo_pid"):
            if type(request[name]) is not int or not 1 <= request[name] <= 0xFFFFFFFF:
                raise ProxyError("invalid_request", "配置代次或核心进程无效。")
    if operation == "app_guard_apply":
        if type(request["proxy_port"]) is not int or not 1025 <= request["proxy_port"] <= 65535:
            raise ProxyError("invalid_request", "出站守卫代理端口无效。")
    if operation == "global_start":
        validate_global_request(request)
    if operation == "global_select_node":
        node = request["selected_node"]
        if not isinstance(node, str) or not node or len(node) > 4096 or "\0" in node:
            raise ProxyError("invalid_request", "所选节点无效。")
    if operation in {"container_allow", "container_revoke"}:
        if not isinstance(request["container"], str) or not re.fullmatch(r"RuleProxy\.[0-9a-f]{20}", request["container"]):
            raise ProxyError("invalid_request", "AppContainer 名称无效。")
        if operation == "container_allow" and (type(request["proxy_port"]) is not int
                                               or not 1025 <= request["proxy_port"] <= 65535):
            raise ProxyError("invalid_request", "代理端口无效。")
    return request
