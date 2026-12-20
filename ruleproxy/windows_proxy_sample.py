"""Confine the upstream Debug text log and packet capture to one short session."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat

from .windows_proxy_policy import ProxyError


def _private_file(path):
    """Exclusive create with a protected DACL before the engine sees a filename."""
    if os.name != "nt":
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        return
    class Security(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("descriptor", wintypes.LPVOID), ("inherit", wintypes.BOOL)]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), wintypes.LPVOID]
    descriptor = wintypes.LPVOID()
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                   ctypes.POINTER(Security), wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.LocalFree.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    if not convert("D:P(A;;FA;;;SY)(A;;FA;;;BA)", 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        attributes = Security(ctypes.sizeof(Security), descriptor, False)
        handle = kernel.CreateFileW(str(path), 0x40000000, 0, ctypes.byref(attributes), 1, 0x100, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        kernel.CloseHandle(handle)
    finally:
        kernel.LocalFree(descriptor)


def _identity(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or info.st_nlink != 1 or not info.st_ino):
        raise ProxyError("unsafe_installation", "采样文件类型或链接数异常，已拒绝操作。")
    return [info.st_dev, info.st_ino]


def _trusted(path, *, private=False):
    if os.name == "nt":
        from .windows_proxy_service import protected_path
        protected_path(path, private=private)
    elif path.is_symlink():
        raise ProxyError("unsafe_installation", "采样路径不能是符号链接。")


class SampleFiles:
    """Never adopt an existing capture. Preserve the pre-sample log byte-for-byte."""
    def __init__(self, engine: Path, receipt: dict):
        if (not isinstance(receipt, dict) or not isinstance(receipt.get("nonce"), str)
                or not re.fullmatch("[a-f0-9]{32}", receipt["nonce"])
                or not all(isinstance(receipt.get(key), str) and re.fullmatch("[a-f0-9]{64}", receipt[key])
                           for key in ("debug", "info"))):
            raise ProxyError("invalid_deployment", "采样恢复记录无效，请检查安装。")
        self.receipt = receipt
        self.root = engine
        self.logs = engine / "logs"
        prefix = ".ruleproxy-" + receipt["nonce"]
        self.original = self.logs / (prefix + ".info")
        self.pcap = engine / "proxifyre_log.pcap"
        self.text = self.logs / "logfile.txt"
        self.targets = {"pcap": self.pcap, "text": self.text}
        self.reserved = {key: path.with_name(prefix + "." + key) for key, path in self.targets.items()}

    @classmethod
    def reserve(cls, engine, debug, info, save):
        receipt = {"nonce": secrets.token_hex(16), "debug": hashlib.sha256(debug).hexdigest(),
                   "info": hashlib.sha256(info).hexdigest()}
        files = cls(engine, receipt)
        _trusted(engine)
        files.logs.mkdir(exist_ok=True)
        _trusted(files.logs)
        if _identity(files.pcap) or _identity(files.original):
            raise ProxyError("sample_conflict", "发现已有抓包文件，不能覆盖。请先在本机检查 ProxiFyre 安装目录。")
        receipt["previous"] = _identity(files.text)
        if receipt["previous"]:
            _trusted(files.text)
        # Reserve empty files under random names. Publish their Windows file
        # IDs before changing the names used by the engine.
        try:
            for key, path in files.reserved.items():
                _private_file(path)
                receipt[key] = _identity(path)
                _trusted(path, private=True)
            save(json.dumps(receipt, sort_keys=True).encode("ascii"))
        except BaseException:
            for key, path in files.reserved.items():
                if receipt.get(key) and _identity(path) == receipt[key]:
                    path.unlink()
            raise
        if receipt["previous"]:
            files.text.rename(files.original)
        for key, target in files.targets.items():
            if _identity(target):
                raise ProxyError("sample_conflict", "采样文件已被占用。")
            files.reserved[key].rename(target)
            _trusted(target, private=True)
        return files

    def full(self):
        # End early on a busy machine before normal text-log rotation (50 MiB).
        try:
            return (self.pcap.lstat().st_size >= 64 * 1024**2 or self.text.lstat().st_size >= 16 * 1024**2)
        except OSError:
            return True

    def cleanup(self):
        _trusted(self.root)
        _trusted(self.logs)
        for key, target in self.targets.items():
            expected = self.receipt.get(key)
            if not isinstance(expected, list) or len(expected) != 2:
                raise ProxyError("invalid_deployment", "采样文件标识无效，无法安全清理。")
            for path in (target, self.reserved[key]):
                found = _identity(path)
                if found is None:
                    continue
                if found == expected:
                    _trusted(path, private=True)
                    path.unlink()
                elif path != self.text or found != self.receipt.get("previous"):
                    raise ProxyError("cleanup_incomplete", "采样文件身份已变化，拒绝删除未知文件。")
        previous = self.receipt.get("previous")
        if previous and _identity(self.original) == previous and _identity(self.text) is None:
            self.original.rename(self.text)
        if _identity(self.text) != previous or _identity(self.original) is not None:
            raise ProxyError("cleanup_incomplete", "无法确认原日志已恢复。")
