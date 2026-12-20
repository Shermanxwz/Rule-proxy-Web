"""Ordinary-user client for the installed RuleProxy named-pipe broker."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
import time
import uuid

from .windows_proxy_policy import MAX_MESSAGE, SCHEMA_VERSION, SERVICE_NAME, POLICY_OPS, ProxyError

_READ_ONLY_OPS = frozenset({"status", "global_status"})
_TRANSIENT_PIPE_WINERRORS = frozenset({2, 109, 121, 231, 232, 233})


def current_user_sid() -> str:
    if os.name != "nt":
        raise ProxyError("unsupported_platform", "Windows 后端仅适用于 Windows。")
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                          wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.restype = wintypes.HANDLE
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        needed = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi.GetTokenInformation(token, 1, buffer, needed, ctypes.byref(needed)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid_pointer = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID))[0]
        text = wintypes.LPWSTR()
        if not advapi.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return text.value
        finally:
            kernel.LocalFree(ctypes.cast(text, wintypes.HANDLE))
    finally:
        kernel.CloseHandle(token)


class Client:
    def __init__(self, pipe: str):
        if not isinstance(pipe, str) or not pipe.startswith("RuleProxyControl-v1-") or "\\" in pipe:
            raise ProxyError("invalid_deployment", "控制管道名称无效。")
        self.pipe = "\\\\.\\pipe\\" + pipe

    def _open_pipe(self, api, timeout=45):
        """Retry only connection acquisition, before any request is sent."""
        from .windows_proxy_service import ServiceControl, _advance_active_elapsed
        kernel = api.kernel
        elapsed, last = 0.0, time.monotonic()
        last_error = 2
        while True:
            remaining = timeout - elapsed
            if remaining <= 0:
                raise ProxyError("backend_unavailable", "等待 Windows 代理控制管道超时。错误码：" + str(last_error))
            # No pipe instances makes WaitNamedPipe fail immediately, ignoring
            # its timeout. Slice busy waits and clamp monotonic jumps across sleep.
            if kernel.WaitNamedPipeW(self.pipe, max(1, min(250, int(remaining * 1000)))):
                handle = kernel.CreateFileW(self.pipe, 0xC0000000, 0, None, 3, 0x40000000, None)
                if handle != ctypes.c_void_p(-1).value:
                    return handle
                last_error = ctypes.get_last_error()
            else:
                last_error = ctypes.get_last_error()
            elapsed, last = _advance_active_elapsed(elapsed, last, time.monotonic())
            if last_error not in {2, 3, 121, 231}:
                raise ProxyError("backend_unavailable", "无法打开 Windows 代理控制管道。错误码：" + str(last_error))
            try:
                status = ServiceControl().status(SERVICE_NAME)
            except OSError as exc:
                raise ProxyError("backend_unavailable", "Windows 代理控制服务不可用，请运行安装或修复。") from exc
            if status["state"] not in {2, 4}:  # START_PENDING or RUNNING
                raise ProxyError("backend_unavailable", "Windows 代理控制服务未运行，请运行安装或修复。")
            pause = min(.05, max(0.0, timeout - elapsed))
            if pause > 0:
                time.sleep(pause)
                elapsed, last = _advance_active_elapsed(elapsed, last, time.monotonic())

    @staticmethod
    def _is_transient_read_error(exc: BaseException) -> bool:
        if isinstance(exc, ProxyError):
            return exc.code == "request_timeout"
        if isinstance(exc, OSError):
            return getattr(exc, "winerror", None) in _TRANSIENT_PIPE_WINERRORS
        return False

    def _request_once(self, api, service_control_cls, operation: str, request_id: str, raw: bytes) -> dict:
        kernel = api.kernel
        handle = self._open_pipe(api)
        try:
            server_pid = wintypes.ULONG()
            if not kernel.GetNamedPipeServerProcessId(handle, ctypes.byref(server_pid)):
                raise ctypes.WinError(ctypes.get_last_error())
            # Authenticated users can query SCM status; they need not open the
            # LocalSystem server's access token to authenticate this pipe.
            registered = service_control_cls().status(SERVICE_NAME)
            if registered["state"] != 4 or registered["pid"] != server_pid.value:
                raise ProxyError("access_denied", "控制管道不属于已安装的 Windows 服务。")
            mode = wintypes.DWORD(2)
            if not kernel.SetNamedPipeHandleState(handle, ctypes.byref(mode), None, None):
                raise ctypes.WinError(ctypes.get_last_error())
            api.operation(handle, "write", buffer=ctypes.create_string_buffer(raw, len(raw)), timeout=45)
            output = ctypes.create_string_buffer(MAX_MESSAGE)
            returned = api.operation(handle, "read", buffer=output,
                                     timeout=90 if operation in {"global_start", "apply", "sample_start", "sample_cancel"} else 45)
            # The broker waits for this bounded ACK before disconnecting, so a
            # completed write cannot discard a response still in the pipe.
            api.operation(handle, "write", buffer=ctypes.create_string_buffer(b"1", 1), timeout=5)
        finally:
            kernel.CloseHandle(handle)
        try:
            response = json.loads(output.raw[:returned].decode("utf-8"))
        except (ValueError, UnicodeError) as exc:
            raise ProxyError("invalid_response", "Windows 控制服务返回无效响应。") from exc
        version = SCHEMA_VERSION if operation in POLICY_OPS else 1
        if version > 1 and isinstance(response, dict) and response.get("schema_version") == 1:
            raise ProxyError("setup_required", "控制服务协议过旧或策略无效，请运行新版 Setup-Windows.cmd 修复安装。")
        if (not isinstance(response, dict) or response.get("schema_version") != version
                or response.get("request_id") != request_id):
            raise ProxyError("invalid_response", "Windows 控制服务响应身份不匹配。")
        if response.get("ok") is not True:
            raise ProxyError(str(response.get("code", "backend_error")),
                             str(response.get("message", "Windows 代理操作失败。")))
        result = response.get("result")
        if not isinstance(result, dict):
            raise ProxyError("invalid_response", "Windows 控制服务状态无效。")
        return result

    def request(self, operation: str, **fields) -> dict:
        if os.name != "nt":
            raise ProxyError("unsupported_platform", "Windows 后端仅适用于 Windows。")

        def build_frame():
            request_id = uuid.uuid4().hex
            version = SCHEMA_VERSION if operation in POLICY_OPS else 1
            request = {"schema_version": version, "request_id": request_id,
                       "op": operation, "client_pid": os.getpid(), **fields}
            encoded = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(encoded) > MAX_MESSAGE:
                raise ProxyError("invalid_request", "控制请求过大。")
            return request_id, encoded

        request_id, raw = build_frame()
        from .windows_proxy_service import PipeAPI, ServiceControl
        api = PipeAPI()
        kernel = api.kernel
        kernel.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
        kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel.CreateFileW.restype = wintypes.HANDLE
        kernel.SetNamedPipeHandleState.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD),
                                                  wintypes.LPVOID, wintypes.LPVOID]
        kernel.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
        # Only pure read-only status probes retry transient sleep/pipe errors;
        # mutating requests are never replayed after transport uncertainty.
        backoffs = (0.25, 0.5) if operation in _READ_ONLY_OPS else ()
        for attempt in range(len(backoffs) + 1):
            try:
                return self._request_once(api, ServiceControl, operation, request_id, raw)
            except (ProxyError, OSError) as exc:
                if attempt >= len(backoffs) or not self._is_transient_read_error(exc):
                    raise
                time.sleep(backoffs[attempt])
                request_id, raw = build_frame()
