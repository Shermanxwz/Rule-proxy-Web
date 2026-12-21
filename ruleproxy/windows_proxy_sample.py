"""Verify and recover interrupted debug sessions from previous releases."""
from __future__ import annotations

import os
from pathlib import Path
import re
import stat

from .windows_proxy_policy import ProxyError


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
