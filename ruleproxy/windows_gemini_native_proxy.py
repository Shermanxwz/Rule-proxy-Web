"""Retry old Gemini preference receipts only. New launches never write the profile."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path

from .windows_gemini_preferences import recover, _Lock


def require_idle():
    """Fail closed if any Gemini-named process exists; never terminate it.

    Conservatively includes other installations with the same executable name.
    Enumeration failures are errors, not an empty process list.
    """
    class Entry(ctypes.Structure):
        _fields_ = [('dwSize', wintypes.DWORD), ('cntUsage', wintypes.DWORD),
                    ('th32ProcessID', wintypes.DWORD), ('th32DefaultHeapID', ctypes.c_size_t),
                    ('th32ModuleID', wintypes.DWORD), ('cntThreads', wintypes.DWORD),
                    ('th32ParentProcessID', wintypes.DWORD), ('pcPriClassBase', wintypes.LONG),
                    ('dwFlags', wintypes.DWORD), ('szExeFile', wintypes.WCHAR * 260)]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for name in ('Process32FirstW', 'Process32NextW'):
        call = getattr(kernel, name)
        call.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
        call.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.CreateToolhelp32Snapshot(2, 0)
    if handle == ctypes.c_void_p(-1).value:
        raise OSError('Gemini process inventory failed')
    try:
        row = Entry(); row.dwSize = ctypes.sizeof(row)
        ok = kernel.Process32FirstW(handle, ctypes.byref(row))
        while ok:
            if row.szExeFile.casefold() in ('gemini.exe', 'geminiapplauncher.exe'):
                raise ValueError('请先关闭仍在运行的 Gemini 窗口，再启动或恢复其代理资料。')
            ok = kernel.Process32NextW(handle, ctypes.byref(row))
        if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
            raise OSError('Gemini process inventory incomplete')
    finally:
        kernel.CloseHandle(handle)


def pending_receipt():
    roaming = os.environ.get('APPDATA')
    if not roaming or not Path(roaming).is_absolute():
        return None
    receipt = Path(roaming) / 'Gemini' / '.ruleproxy-proxy-recovery.json'
    return receipt if receipt.exists() else None


def recover_pending():
    receipt = pending_receipt()
    if receipt is not None:
        lock = _Lock(receipt)
        try:
            require_idle()
            recover(receipt.parent, receipt)
        finally:
            lock.close()

