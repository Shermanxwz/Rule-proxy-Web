"""Product-facing Windows application-routing runtime; no fallback backend."""
from __future__ import annotations

import os
from pathlib import Path
import threading

from .windows_proxy_client import Client, current_user_sid
from .windows_proxy_policy import (APP_GUARD_LIMITATIONS, LIMITATIONS, SCHEMA_VERSION,
                                   ProxyError, build_policy, normalize_ipc_groups)
from .windows_proxy_service import load_deployment


class Runtime:
    def __init__(self, root: Path):
        self.root = Path(root)
        self._metadata = None
        self._client = None
        self._generation = 0
        self._lock = threading.RLock()

    def _connect(self):
        if os.name != "nt":
            raise ProxyError("setup_required", "Windows 后端需要在 Windows 中安装。")
        if self._metadata is None:
            metadata = load_deployment(self.root)
            if current_user_sid() != metadata["owner_sid"]:
                raise ProxyError("different_installation_user", "请使用安装此工具的 Windows 用户。")
            self._metadata = metadata
            self._client = Client(metadata["pipe_name"])
        return self._client

    @staticmethod
    def _require_protocol(status):
        if status.get("policy_protocol") != SCHEMA_VERSION:
            raise ProxyError("setup_required", "控制服务版本不兼容，请运行新版 Setup-Windows.cmd 升级后再启动。")

    def probe(self) -> dict:
        with self._lock:
            try:
                status = self._connect().request("status")
                self._require_protocol(status)
                self._generation = status["generation"]
                available = status.get("state") in {"idle", "running"}
                guarded = isinstance(status.get("app_guard"), dict) and status["app_guard"].get("active") is True
                return {"supported": available, "backend": "ProxiFyre + Mihomo",
                        "mode": "application_proxy",
                        "strict_isolation": False, "state": status.get("state", "failed"),
                        "detail": ("Windows 应用路径代理可用，出站守卫已启用。" if guarded else
                                   "Windows 应用路径代理可用。") if available else (
                            "另一程序正在管理 ProxiFyre，请先停止该程序的代理。" if
                            status.get("state") == "external_conflict" else "Windows 代理后端异常，请停止后重试。"),
                        "limitations": list(APP_GUARD_LIMITATIONS if guarded else LIMITATIONS), "status": status}
            except (OSError, ValueError, ProxyError) as exc:
                return {"supported": False, "backend": "ProxiFyre + Mihomo", "mode": "application_proxy",
                        "strict_isolation": False, "code": getattr(exc, "code", "backend_unavailable"),
                        "state": "setup_required" if getattr(exc, "code", None) == "setup_required" else "failed",
                        "detail": str(exc), "limitations": list(LIMITATIONS)}

    def apply(self, paths: list[str], proxy_port: int, mihomo_pid: int, *, routing=None) -> dict:
        with self._lock:
            client = self._connect()
            routing = {} if routing is None else routing
            build_policy(paths, proxy_port, routing=routing, root=self._metadata["root"],
                         proxifyre_root=self._metadata["proxifyre_root"],
                         windows_root=os.environ.get("SystemRoot", r"C:\Windows"))
            state = client.request("status")
            self._require_protocol(state)
            result = client.request("apply", paths=paths, proxy_port=proxy_port, routing=routing,
                                    mihomo_pid=mihomo_pid, generation=state["generation"] + 1)
            self._generation = result["generation"]
            return result

    def diagnostics(self, action, confirmed, controller, selected_node):
        from .windows_proxy_diagnostics import panel_report
        with self._lock:
            client = self._connect()
            self._require_protocol(client.request("status"))
            if action == "start" and confirmed is True:
                engine = client.request("sample_start", confirmed=True)
            elif action == "cancel":
                engine = client.request("sample_cancel")
            elif action == "inspect":
                engine = client.request("route_diagnostics")
            else:
                raise ValueError("请先确认短暂重启 ProxiFyre 的影响。")
            owner = self._metadata["owner_sid"]
        return panel_report(engine, owner, controller, selected_node)

    def antigravity_ipc(self, enabled: bool) -> dict:
        if type(enabled) is not bool:
            raise ValueError('IPC enabled must be a boolean')
        with self._lock:
            client = self._connect()
            state = client.request('status').get('antigravity_ipc', {})
            if state.get('supported') is not True:
                if not enabled:
                    return {'supported': False, 'active': False, 'enabled': False}
                raise ProxyError('ipc_unsupported', 'Antigravity IPC broker component is unavailable')
            return client.request('antigravity_ipc', enabled=enabled)

    def app_guard_apply(self, proxy_port: int) -> dict:
        with self._lock:
            return self._connect().request("app_guard_apply", proxy_port=proxy_port)

    def local_ipc(self, groups: list[list[str]]) -> dict:
        """Reconcile automatic local IPC membership; the broker discovers ports."""
        normalized = normalize_ipc_groups(groups)
        with self._lock:
            client = self._connect()
            state = client.request('status').get('local_ipc', {})
            if state.get('supported') is not True:
                return {'supported': False, 'enabled': False, 'active': False,
                        'state': 'unsupported', 'endpoint_count': 0, 'waiting_restart_count': 0,
                        'strict_isolation': False, 'error': None}
            return client.request('local_ipc', groups=normalized)

    def app_guard_revoke(self) -> dict:
        with self._lock:
            return self._connect().request("app_guard_revoke")

    def container_allow(self, container: str, proxy_port: int) -> dict:
        with self._lock:
            return self._connect().request("container_allow", container=container, proxy_port=proxy_port)

    def container_revoke(self, container: str) -> dict:
        with self._lock:
            return self._connect().request("container_revoke", container=container)

    def stop(self, *, retain_app_guard=False) -> dict:
        with self._lock:
            if self._client is None:
                return {"stopped": True, "not_connected": True}
            # Never downgrade a rejected fault-cleanup request to ordinary stop:
            # older brokers must fail visibly rather than revoke protection.
            return self._client.request("stop_retain_guard" if retain_app_guard else "stop")

    def snapshot(self) -> dict:
        try:
            return self._connect().request("status")
        except (OSError, ValueError, ProxyError) as exc:
            return {"running": False, "backend": "ProxiFyre", "mode": "application_proxy",
                    "strict_isolation": False, "code": getattr(exc, "code", "backend_unavailable"),
                    "state": "setup_required" if getattr(exc, "code", None) == "setup_required" else "failed",
                    "detail": str(exc), "limitations": list(LIMITATIONS)}
