"""Bounded observations for the Windows per-application proxy.

The broker queries the fixed engine's ETW session and reads only its own log
epoch. The ordinary panel inspects its user's processes and calls Mihomo.
Raw logs, process command lines and controller responses never cross the UI.
"""
from __future__ import annotations

from collections import Counter
import ctypes
from ctypes import wintypes
import ipaddress
import ntpath
import os
from pathlib import Path
import re
import socket
import stat
import time

SAMPLE_SECONDS = 20
MAX_ROWS = 128
MAX_TAIL = 256 * 1024
_FILETIME_EPOCH = 116444736000000000
STATES = {"proxied": "已走代理", "direct": "存在直连外联", "blocked": "被阻断", "unknown": "无法确认"}
_REDIRECT = re.compile(
    r"\bRedirecting (TCP|UDP)6?:?\s+([0-9a-f:.]+)\s+:\s+(\d{1,5})\s+->\s+([0-9a-f:.]+)\s+:\s+(\d{1,5})\b",
    re.I)
_DNS_REDIRECT = re.compile(r"Redirecting DNS over (TCP|UDP) from local port (\d{1,5}) to ", re.I)
_ALERTS = {
    "etw_off": "ProxiFyreProcessTree 未启动或已停止，新的子进程可能直连。",
    "etw_loss": "ETW 丢失事件或缓冲区，子进程继承可能不完整。",
    "etw_limit": "进程树快照失败或达到容量上限，部分子进程可能直连。",
    "etw_unknown": "无法查询 ProxiFyreProcessTree，尚未确认继承状态。",
    "shadow": "子进程继承规则可能被前序规则遮蔽，请检查规则顺序。",
    "overlap": "APP_MATCH_SHADOWED · 规则覆盖范围有重叠，前序规则优先。智能推荐会优先匹配继承入口，再匹配安装目录。",
    "ignored": "引擎忽略或停用了子进程继承，请检查应用范围和配置。",
    "broad_root": "子进程继承的入口范围过宽，请切换到具体应用程序。",
    "chain_cut": "排除项匹配了继承入口或终端，子进程继承链可能中断。",
    "dns_drop": "引擎报告 DNS 阻断或丢包，请检查代理和地址族。",
    "log_error": "ProxiFyre 报告错误，请在本机检查引擎日志。",
    "log_warning": "ProxiFyre 报告警告，请在本机检查引擎日志。",
    "log_unavailable": "无法读取本轮引擎日志。",
    "log_limited": "日志已轮换或超过读取上限，仅展示近期记录。",
}


def log_cursor(engine):
    """An identity and offset, never a path supplied by a client."""
    try:
        base = Path(engine) / "logs"
        file = base / "logfile.txt"
        for path in (base, file):
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                return None
        if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            return None
        return info.st_ino, info.st_size
    except FileNotFoundError:
        return 0, 0
    except OSError:
        return None


def read_epoch(engine, cursor):
    current = log_cursor(engine)
    if not current or cursor is None or not current[1]:
        return "", {"log_unavailable"}
    start = cursor[1] if cursor[0] == current[0] and cursor[1] <= current[1] else 0
    limited = current[1] - start > MAX_TAIL or (start == 0 and cursor[1] > 0)
    try:
        with (Path(engine) / "logs/logfile.txt").open("rb") as file:
            file.seek(max(start, current[1] - MAX_TAIL))
            return file.read(MAX_TAIL).decode("utf-8", "replace"), ({"log_limited"} if limited else set())
    except OSError:
        return "", {"log_unavailable"}


def trace_session():
    """ControlTraceW with EVENT_TRACE_CONTROL_QUERY only. Never start/stop ETW."""
    class Properties(ctypes.Structure):
        _fields_ = [("wnode", ctypes.c_uint64 * 6)] + [
            (key, ctypes.c_uint32) for key in (
                "buffer", "minimum", "maximum", "file_size", "mode", "flush", "enable", "age",
                "buffers", "free", "events_lost", "written", "log_lost", "realtime_lost")
        ] + [("thread", wintypes.HANDLE), ("log_offset", ctypes.c_uint32), ("name_offset", ctypes.c_uint32)]
    if os.name != "nt":
        return {"state": "unknown"}
    try:
        query = ctypes.WinDLL("advapi32", use_last_error=True).ControlTraceW
        query.argtypes = [ctypes.c_uint64, wintypes.LPCWSTR, ctypes.POINTER(Properties), ctypes.c_uint32]
        query.restype = ctypes.c_uint32
        size = ctypes.sizeof(Properties)
        buffer = ctypes.create_string_buffer(size + 8192)
        properties = Properties.from_buffer(buffer)
        properties.wnode[0] = len(buffer)
        properties.name_offset = size
        properties.log_offset = size + 4096
        code = query(0, "ProxiFyreProcessTree", ctypes.byref(properties), 0)
        if code:
            return {"state": "missing" if code == 4201 else "unknown", "code": code}
        return {"state": "running", "events_lost": properties.events_lost,
                "buffers_lost": properties.realtime_lost + properties.log_lost}
    except (AttributeError, OSError):
        return {"state": "unknown"}


def parse_log(text, *, deep=False):
    flags, redirects, blocked = set(), [], set()
    for line in text.splitlines():
        lowered = line.lower()
        if ("includechildren is disabled" in lowered or "process tracking could not start" in lowered
                or "process tree tracking failed to start" in lowered
                or ("etw" in lowered and any(word in lowered for word in
                    ("failed to start", "not started", "unexpectedly", "could not start", "already in use")))):
            flags.add("etw_off")
        elif "lost events" in lowered or "lost real-time buffers" in lowered:
            flags.add("etw_loss")
        elif (("process tree:" in lowered and ("size limit" in lowered or "snapshot failed" in lowered))
              or "child-process inheritance skipped" in lowered):
            flags.add("etw_limit")
        elif ("include_children_may_be_shadowed" in lowered or
              ("app_match_shadowed" in lowered and "includechildren on this rule" in lowered)):
            flags.add("shadow")
        elif "app_match_shadowed" in lowered:
            # 2.11 reports *any* intersection, even when the first rule
            # correctly owns inheritance and the later one is a fallback.
            flags.add("overlap")
        elif any(word in lowered for word in ("include_children_ignored", "include_children_no_effect",
                                              "include_children_rule_disabled")):
            flags.add("ignored")
        elif "include_children_broad_root" in lowered:
            flags.add("broad_root")
        elif "include_children_exclusion_breaks_chain" in lowered or "include_children_app_excluded" in lowered:
            flags.add("chain_cut")
        elif "blocking ipv6" in lowered and "matched process" in lowered:
            blocked.add("UDP" if "udp" in lowered else "TCP")
        elif "dns" in lowered and ("dropped" in lowered or "blocked" in lowered):
            flags.add("dns_drop")
        elif "|error|" in lowered or "|fatal|" in lowered or "[error]" in lowered:
            flags.add("log_error")
        elif "|warn|" in lowered or "[warning]" in lowered or "|warning|" in lowered:
            flags.add("log_warning")
        if not deep:
            continue
        match = _REDIRECT.search(line)
        dns = _DNS_REDIRECT.search(line)
        if match:
            try:
                item = {"network": match[1].lower(), "local": str(ipaddress.ip_address(match[2])),
                        "local_port": int(match[3]), "remote": str(ipaddress.ip_address(match[4])),
                        "remote_port": int(match[5])}
            except ValueError:
                continue
            if 0 < item["local_port"] <= 65535 and 0 < item["remote_port"] <= 65535:
                redirects.append(item)
        elif dns and 0 < int(dns[2]) <= 65535:
            redirects.append({"network": dns[1].lower(), "local_port": int(dns[2]), "dns": True})
    return flags, redirects[-MAX_ROWS:], sorted(blocked)


def engine_report(engine, cursor, *, children, deep=False):
    text, flags = read_epoch(engine, cursor)
    warnings, redirects, blocked = parse_log(text, deep=deep)
    flags.update(warnings)
    etw = trace_session() if children else {"state": "off"}
    if etw["state"] == "missing":
        flags.add("etw_off")
    elif etw["state"] == "unknown":
        flags.add("etw_unknown")
    if etw.get("events_lost") or etw.get("buffers_lost"):
        flags.add("etw_loss")
    return {"etw": etw, "alerts": sorted(flags), "warnings": [_ALERTS[k] for k in sorted(flags)], "redirects": redirects,
            "blocked_ipv6": blocked}


def _udp_endpoints(family):
    class Row4(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint32) for name in ("address", "port", "pid")]

    class Row6(ctypes.Structure):
        _fields_ = [("address", ctypes.c_ubyte * 16), ("scope", ctypes.c_uint32),
                    ("port", ctypes.c_uint32), ("pid", ctypes.c_uint32)]

    row_type = Row4 if family == socket.AF_INET else Row6
    query = ctypes.WinDLL("iphlpapi", use_last_error=True).GetExtendedUdpTable
    query.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.DWORD), wintypes.BOOL,
                      wintypes.ULONG, ctypes.c_int, wintypes.ULONG]
    query.restype = wintypes.DWORD
    size = wintypes.DWORD()
    buffer = None
    for _ in range(4):
        code = query(buffer, ctypes.byref(size), False, family, 1, 0)  # UDP_TABLE_OWNER_PID
        if code == 122 and 4 <= size.value <= 8 * 1024**2:
            buffer = ctypes.create_string_buffer(size.value)
            continue
        if code or buffer is None:
            raise OSError("GetExtendedUdpTable failed")
        count = ctypes.c_uint32.from_buffer(buffer).value
        width = ctypes.sizeof(row_type)
        if count > 65536 or count * width + 4 > len(buffer):
            raise ValueError("Invalid endpoint table")
        rows = []
        for i in range(count):
            row = row_type.from_buffer_copy(buffer, 4 + i * width)
            data = row.address.to_bytes(4, "little") if family == socket.AF_INET else bytes(row.address)
            rows.append({"network": "udp", "local": socket.inet_ntop(family, data),
                         "local_port": socket.ntohs(row.port & 0xffff), "pid": row.pid})
        return rows
    raise OSError("Unstable UDP table")


def _parents():
    class Entry(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
                    ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                    ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
                    ("name", wintypes.WCHAR * 260)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    for fn in (kernel.Process32FirstW, kernel.Process32NextW):
        fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        fn.restype = wintypes.BOOL
    handle = kernel.CreateToolhelp32Snapshot(2, 0)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        row = Entry()
        row.size = ctypes.sizeof(row)
        result = {}
        ok = kernel.Process32FirstW(handle, ctypes.byref(row))
        while ok and len(result) < 65536:
            result[row.pid] = row.parent
            ok = kernel.Process32NextW(handle, ctypes.byref(row))
        if ok or ctypes.get_last_error() != 18:
            raise OSError("Incomplete process snapshot")
        return result
    finally:
        kernel.CloseHandle(handle)


def native_snapshot(owner_sid):
    from .windows_proxy_service import ProcessLease, _tcp_connections
    rows, warnings = [], []
    if os.name != "nt":
        return [], {}, ["Windows 连接表不可用。"]
    observed = time.time_ns() // 100 + _FILETIME_EPOCH
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            rows.extend(dict(row, network="tcp") for row in _tcp_connections(family)
                        if row["state"] in (3, 5))  # SYN_SENT, ESTABLISHED
        except (OSError, ValueError, RuntimeError):
            warnings.append("TCP 连接表不完整。")
        try:
            rows.extend(_udp_endpoints(family))
        except (OSError, ValueError, RuntimeError):
            warnings.append("UDP 端点表不完整。")
    try:
        parents = _parents()
    except OSError:
        parents = {}
        warnings.append("进程树不可用。")
    processes, seen = {}, set()
    for row in rows:
        pid = row["pid"]
        for _ in range(257):
            if not pid or pid in seen or len(seen) >= 4096:
                break
            seen.add(pid)
            try:
                lease = ProcessLease(pid, owner_sid)
                try:
                    started = lease.creation_time()
                    if started > observed or not lease.alive():
                        break
                    processes[pid] = {"path": lease.image_path(), "created": started,
                                      "parent": parents.get(pid)}
                finally:
                    lease.close()
            except (OSError, RuntimeError):
                break
            pid = parents.get(pid)
    if len(seen) >= 4096:
        warnings.append("进程较多，已限制本次检查范围。")
    return rows, processes, warnings


def _tracked(pid, processes, images, folders, versioned):
    current = processes.get(pid)
    for depth in range(257):
        if not current:
            break
        key = ntpath.normcase(current["path"])
        if key in images or any(key.startswith(root) for root in folders):
            return depth
        folder, exe = ntpath.split(key)
        root, version = ntpath.split(folder)
        if version.startswith("app-") and (root, exe) in versioned:
            return depth
        parent = processes.get(current.get("parent"))
        if not parent or not 0 < parent.get("created", 0) < current.get("created", 0):
            break
        current = parent
    return None


def _ip(value):
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value)
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    except (TypeError, ValueError):
        return None


def _port(value):
    if type(value) in (str, int) and re.fullmatch("[0-9]{1,5}", str(value)):
        number = int(value)
        if 0 < number <= 65535:
            return number
    return None


def _controller_index(payload):
    index = {}
    if not isinstance(payload, dict) or not isinstance(payload.get("connections"), list):
        return index
    # Truncating can discard a second owner of the same endpoint and turn
    # an ambiguous match into a false confirmation.
    if len(payload["connections"]) > 16384:
        return index
    for item in payload["connections"]:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata")
        if not isinstance(meta, dict) or meta.get("network") not in ("tcp", "udp"):
            continue
        key = (meta["network"], _ip(meta.get("sourceIP")), _port(meta.get("sourcePort")))
        if all(key):
            index.setdefault(key, []).append(item)
    return index


def _chain_state(item, selected):
    chains = item.get("chains")
    if not isinstance(chains, list) or not chains or not all(isinstance(c, str) and c for c in chains):
        return "unknown"
    if chains[0] in ("REJECT", "REJECT-DROP"):
        return "blocked"
    if chains[0] == "DIRECT":
        return "direct"
    if selected and chains[0] == selected and not any(c in ("DIRECT", "REJECT", "REJECT-DROP", "PASS")
                                                       for c in chains):
        return "proxied"
    return "unknown"


def _destination(row):
    return row["network"], _ip(row.get("remote")), _port(row.get("remote_port"))


def _source(row):
    return row["network"], _ip(row.get("local")), _port(row.get("local_port"))


def _is_loopback(address):
    value = _ip(address)
    return value is not None and ipaddress.ip_address(value).is_loopback


def _excluded(path, excludes):
    key = ntpath.normcase(path)
    for item in map(ntpath.normcase, excludes):
        if item.startswith("**\\"):
            if ntpath.basename(key) == item[3:]:
                return True
        elif item[1:4] == ":*\\" and item[:2] + item[3:] == key:
            return True
    return False


def correlate(rows, processes, payload, engine, selected_node):
    """Join unambiguous socket identities only. A destination alone is not proof."""
    images = {ntpath.normcase(p) for p in engine.get("paths", ())}
    folders = tuple(ntpath.normcase(p[:-2]) for p in engine.get("patterns", ()) if p.endswith("\\**"))
    versioned = {(ntpath.dirname(ntpath.dirname(key)), ntpath.basename(key))
                 for key in map(ntpath.normcase, engine.get("patterns", ()))
                 if ntpath.basename(ntpath.dirname(key)) == "app-*"}
    index = _controller_index(payload)
    redirects = engine.get("redirects", []) if engine.get("sample", {}).get("active") else []
    source_counts = Counter(_source(row) for row in rows)
    remote_counts = Counter(_destination(row) for row in rows if row.get("remote_port"))
    outlet = engine.get("proxy_port")
    running = engine.get("running") is True
    via_engine = {}
    for row in rows:
        if (not running or row["pid"] != engine.get("engine_pid") or row["network"] != "tcp"
                or row.get("state") != 5 or row.get("remote_port") != outlet
                or not _is_loopback(row.get("remote")) or not _is_loopback(row.get("local"))):
            continue
        hits = index.get(_source(row), [])
        if len(hits) == 1 and source_counts[_source(row)] == 1:
            meta = hits[0]["metadata"]
            reported = meta.get("processPath")
            if reported and (not isinstance(reported, str) or
                             ntpath.normcase(reported) != ntpath.normcase(engine.get("engine_image", ""))):
                continue
            target = (row["network"], _ip(meta.get("destinationIP")), _port(meta.get("destinationPort")))
            if all(target):
                via_engine.setdefault(target, []).append(hits[0])
    output = []
    for row in rows:
        pid = row["pid"]
        depth = _tracked(pid, processes, images, folders, versioned)
        if depth is None:
            continue
        info = processes[pid]
        name = ntpath.basename(info["path"])
        source, dest = _source(row), _destination(row)
        state, reason = "unknown", "没有可唯一关联的路由证据"
        traces = [t for t in redirects if _source(t) == source
                  and (not row.get("remote_port") or _destination(t) == dest)]
        established = row["network"] == "tcp" and row.get("state") == 5
        fresh = info.get("created", 0) > engine.get("started", 2**63)
        if row["network"] == "udp":
            reason = "UDP 端点表不提供远端或交付结果"
        elif established and _is_loopback(row.get("remote")) and row.get("remote_port") == outlet:
            hits = index.get(source, [])
            if running and len(hits) == 1 and source_counts[source] == 1:
                meta = hits[0]["metadata"]
                process_path = meta.get("processPath")
                if (not process_path or (isinstance(process_path, str) and
                        ntpath.normcase(process_path) == ntpath.normcase(info["path"]))):
                    state = _chain_state(hits[0], selected_node)
                    if state != "unknown":
                        reason = "本机套接字与 Mihomo 连接及出口链一致"
        elif established and not _is_loopback(row.get("remote")) and all(dest):
            if (len(traces) == 1 and len(via_engine.get(dest, [])) == 1 and remote_counts[dest] == 1
                    and source_counts[source] == 1 and fresh):
                state = _chain_state(via_engine[dest][0], selected_node)
                if state != "unknown":
                    reason = "重定向四元组、引擎套接字与 Mihomo 出口链一致"
            elif running and fresh and not traces:
                if dest[2] == 53 and engine.get("dns_mode") == "Direct":
                    state, reason = "direct", "本轮已建立外部 TCP/53，DNS 直连"
                elif dest[2] != 53 and _excluded(info["path"], engine.get("excludes", ())):
                    state, reason = "direct", "本轮已排除进程建立了外部 TCP 连接"
        if traces and state == "unknown":
            reason = "已记录重定向，尚未确认实际出口"
        output.append({"pid": pid, "process": name, "depth": depth, "protocol": row["network"].upper(),
                       "port": row["local_port"], "remote": dest[1], "remote_port": dest[2],
                       "state": state, "label": STATES[state], "reason": reason})
        if len(output) >= MAX_ROWS:
            break
    # The upstream block message identifies only protocol/family. Do not
    # fabricate a process attribution or infer a block from a timeout.
    for protocol in engine.get("blocked_ipv6", []):
        output.append({"protocol": protocol, "state": "blocked", "label": STATES["blocked"],
                       "reason": "引擎已阻断匹配应用的 IPv6，日志未指明进程"})
    counts = Counter(row["state"] for row in output)
    return {"rows": output, "counts": {key: counts[key] for key in STATES},
            "state": next((key for key in ("direct", "blocked", "unknown", "proxied") if counts[key]), "unknown")}


def panel_report(engine, owner_sid, controller, selected_node):
    rows, processes, warnings = native_snapshot(owner_sid)
    try:
        payload = controller("GET", "/connections")
    except (OSError, ValueError, RuntimeError):
        payload = None
    # Mihomo's empty Go slice serializes as null. Require the snapshot
    # envelope so a missing key or arbitrary null response is still invalid.
    if (isinstance(payload, dict) and "connections" in payload and payload["connections"] is None
            and all(type(payload.get(k)) is int and payload[k] >= 0
                    for k in ("downloadTotal", "uploadTotal", "memory"))):
        payload = {**payload, "connections": []}
    available = (isinstance(payload, dict) and isinstance(payload.get("connections"), list)
                 and len(payload["connections"]) <= 16384)
    if not available:
        warnings.append("无法读取 Mihomo 连接，不能据此确认代理。")
    if not engine.get("running"):
        warnings.append("ProxiFyre 未运行或未由当前面板接管。")
    report = correlate(rows, processes, payload, engine, selected_node)
    sample = engine.get("sample", {})
    return {**report, "label": STATES[report["state"]], "running": engine.get("running") is True,
            "sample": sample, "etw": engine.get("etw", {"state": "unknown"}), "alerts": engine.get("alerts", []),
            "warnings": list(dict.fromkeys([*warnings, *engine.get("warnings", [])])),
            "controller_available": available,
            "decisions": engine.get("redirects", [])[-MAX_ROWS:],
            "captured_at": int(time.time())}
