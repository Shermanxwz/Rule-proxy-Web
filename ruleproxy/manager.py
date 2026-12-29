"""Own only this panel's core and contained application instances."""
from __future__ import annotations

import json
import copy
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
import uuid

from . import __version__, autostart
from .webdav import Sync
from .app_routes import check_listeners, launch_record, reserve_ports
from .config import CAPTURE_MODES, MAX_SOURCE_BYTES, compile_config
from .launcher import app_identity, app_profile_directory, discover_apps, validate_app, prepare_app
from .shortcuts import create_shortcut_files, remove_shortcut_files


ROOT = Path(__file__).resolve().parent.parent
# Installed apps are rescanned in the background when the last scan is older than this.
APP_SCAN_SECONDS = 30.0
MAX_APPS = 128
MAX_SETTINGS_BYTES = 32 * 1024 * 1024
_APP_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


def valid_text(value, limit):
    if not isinstance(value, str) or "\0" in value or len(value) > limit:
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def read_saved_text(path: Path, limit: int):
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except FileNotFoundError:
        return None
    if len(data) > limit:
        raise ValueError("saved file exceeds its size limit")
    return data.decode("utf-8")


def close_resource(resource):
    if resource:
        if hasattr(resource, "close"):
            resource.close()
        else:
            resource.cleanup()


def state_directory() -> Path:
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "RuleProxyWebSafe"
    return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local/share"))) / "ruleproxy-web-safe"


def write_private(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("x", encoding="utf-8") as output:
            if os.name != "nt":
                os.fchmod(output.fileno(), 0o600)
            output.write(text)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def stop_process(process: subprocess.Popen):
    if process.poll() is not None:
        return
    if os.name == "nt":
        # Popen retains the owned core's kernel handle. Never kill by image name
        # or re-open a PID after it might have been recycled.
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT)
            process.wait(timeout=5)
            return
        except (OSError, subprocess.TimeoutExpired):
            pass
        process.terminate()
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
    try:
        process.wait(timeout=4)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
        process.wait(timeout=4)


class Manager:
    def __init__(
        self,
        directory: Path,
        panel_port: int,
        *,
        mixed_port: int = 10809,
        controller_port: int = 19097,
    ):
        ports = {
            "panel_port": panel_port,
            "mixed_port": mixed_port,
            "controller_port": controller_port,
        }
        if any(
            isinstance(port, bool) or not isinstance(port, int) or not 1025 <= port <= 65535
            for port in ports.values()
        ):
            raise ValueError("panel, proxy, and controller ports must be between 1025 and 65535")
        if len(set(ports.values())) != len(ports):
            raise ValueError("panel, proxy, and controller ports must be different")
        self.directory = directory.resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            self.directory.chmod(0o700)
        self.lock = threading.RLock()
        self.token = secrets.token_urlsafe(32)
        self.secret = secrets.token_urlsafe(32)
        self.panel_port = panel_port
        self.mixed_port = mixed_port
        self.controller_port = controller_port
        self.core: subprocess.Popen | None = None
        self.core_log = None
        self._core_job = None
        self._speedtest_lock = threading.Lock()
        self._speedtest_port: int | None = None
        self._speedtest_auth: tuple[str, str] | None = None
        self._proxy_watchdog = None
        self._proxy_watchdog_armed = False
        self.error = ""
        self.active = {}
        self._aux_processes = {}
        self._node_ports: dict[str, int] = {}
        self._profile_preparing: set[str] = set()
        self._windows_backend = None
        self._windows_paths = []
        self._windows_path_groups = []
        self._windows_family_paths = {}
        self._ipv6_probe_key = None
        self._ipv6_available = False
        self._global_backend = None
        self._global_fault = False
        self._legacy_recovered = False
        self._restore_pending = False
        self._restore_retry_at = 0.0
        self.quitting = False
        # bwrap --die-with-parent follows the creating THREAD on Linux. HTTP
        # request threads are short lived; all launches must have a stable owner.
        self.launch_owner = ThreadPoolExecutor(max_workers=1, thread_name_prefix="RuleProxyLaunchOwner")
        self.settings = {"core_path": "", "runtime_path": "", "selected_node": None,
                         "capture_mode": "applications",
                         "apps": []}
        self.storage_warnings = []
        self._settings_need_backup = False
        self._restore_settings()
        self.sync = Sync(self)
        self.measurement_id = uuid.uuid4().hex
        self._network = None
        try:
            self.source = read_saved_text(self.directory / "source.yaml", MAX_SOURCE_BYTES)
        except (OSError, ValueError, UnicodeError):
            self.source = None
            self.error = "已保存的 YAML 无法读取或过大，请重新导入；原文件仍保留在数据目录中。"
        self.compiled = None
        if self.source:
            self._load_saved_config()
        self._probe_lock = threading.Lock()
        self._probe_cache = None
        # Installed-app discovery can take seconds on Windows, so it runs in the background.
        self._apps_lock = threading.Lock()
        self._apps: list | None = None
        self._apps_time = 0.0
        self._apps_scan: threading.Thread | None = None
        self.closed = threading.Event()
        self._autostart_core_cancelled = threading.Event()
        from .system_proxy import BACKUP
        gemini_pending = False
        if sys.platform == 'win32':
            from .windows_gemini_native_proxy import pending_receipt
            gemini_pending = pending_receipt() is not None
        if (self.directory / BACKUP).exists() or self._legacy_artifacts_present() or gemini_pending:
            # Recovery is independent of the newly selected capture mode.
            # start() also waits for/retries it before launching any core.
            threading.Thread(target=self._recover_global, daemon=True).start()
        threading.Thread(target=self._watch, daemon=True).start()

    def _legacy_artifacts_present(self):
        if sys.platform == 'win32':
            return (ROOT / 'deployment.json').exists()
        if sys.platform == 'linux':
            from .linux_global_runtime import INSTALL_ROOT, RUN_ROOT
            return INSTALL_ROOT.exists() or (RUN_ROOT / ('lease-' + str(os.getuid()) + '.json')).exists()
        return False

    def _recover_global(self, *, raise_errors=False):
        """Undo whatever a crashed panel or an older TUN version left behind."""
        with self.lock:
            if self.core is not None:
                return
            self._proxy_watchdog_armed = False
            errors = []
            try:
                from . import system_proxy
                system_proxy.restore(self.directory)
            except Exception as exc:
                errors.append(f'上次的系统代理设置未能自动恢复：{exc}')
                self._restore_pending = True
            if sys.platform == 'win32':
                try:
                    from .windows_gemini_native_proxy import recover_pending
                    recover_pending()
                except Exception as exc:
                    errors.append(f'Gemini 原代理偏好尚未恢复：{exc}')
                    self._restore_pending = True
            try:
                self._release_legacy_tun()
            except Exception as exc:
                errors.append(str(exc))
            if errors:
                self._global_fault = True
                self.error = '；'.join(errors)
                if raise_errors:
                    raise ValueError(self.error)
            else:
                self._global_fault = self._restore_pending = False

    def _release_legacy_tun(self):
        # Up to 0.3.0-rc.14 global mode was a privileged TUN whose guard kept
        # blocking after a failure. That mode is gone; only its cleanup stays.
        if self._legacy_recovered or sys.platform not in ('win32', 'linux'):
            return
        status = self.global_status()
        active = (status.get('running') or status.get('protection_active')
                or (status.get('guard') or {}).get('active')
                or (status.get('dns') or {}).get('active')
                or status.get('state') in {'blocked', 'unknown'})
        if (not active and not self._legacy_artifacts_present() and status.get('supported') is False):
            self._legacy_recovered = True
            return
        def clean(value):
            if not isinstance(value, dict) or value.get('running') is not False:
                return False
            if value.get('state') not in {'idle', 'stopped'}:
                return False
            if 'guard' in value or 'dns' in value:
                return all(isinstance(value.get(name), dict) and value[name].get('active') is False
                           and value[name].get('supported') is not False for name in ('guard', 'dns'))
            return value.get('protection_active') is False
        try:
            if not clean(status):
                # Checking/unavailable or incomplete WFP status is not proof
                # that the old rules are gone. The fixed recovery operation
                # reads them synchronously and confirms removal.
                result = self.global_backend().stop()
                if not clean(result):
                    raise ValueError('旧版网络保护尚未确认完全撤销。')
        except Exception as exc:
            self._global_fault = True
            self.error = (f'旧版全局 TUN 留下的网络规则未能自动清除：{exc}。'
                          '请点击停止重试，或运行卸载脚本恢复网络。')
            raise ValueError(self.error) from exc
        self._legacy_recovered = True

    def _restore_settings(self):
        """Restore bounded records without losing profiles for temporarily missing apps."""
        invalid = False
        try:
            raw = read_saved_text(self.directory / "settings.json", MAX_SETTINGS_BYTES)
            if raw is None:
                return
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("settings must be an object")
        except (OSError, ValueError, UnicodeError, RecursionError):
            data = {}
            invalid = True
        for key in ("core_path", "runtime_path", "selected_node"):
            if key not in data:
                continue
            value = data[key]
            if key == "selected_node" and value is None:
                continue
            if valid_text(value, 4096):
                self.settings[key] = value
            else:
                invalid = True
        order = data.get("node_order")
        if isinstance(order, list) and all(valid_text(k, 200) for k in order):
            self.settings["node_order"] = order
        mode = data.get("capture_mode", "applications")
        if isinstance(mode, str) and mode in CAPTURE_MODES:
            self.settings["capture_mode"] = mode
        else:
            invalid = True
        if "windows_network" in data:
            from .windows_proxy_policy import ProxyError, normalize_network
            previous = data["windows_network"]
            try:
                if not isinstance(previous, dict):
                    raise ValueError()
                self.settings["windows_network"] = normalize_network({"ipv6": previous.get("ipv6", "auto")})
                if previous.get("excludes") or previous.get("dns", {}).get("mode") == "Proxy":
                    self.storage_warnings.append("旧版全机 DNS 和手动排除已停用，保留 IPv6 策略。")
            except (ProxyError, ValueError, AttributeError):
                invalid = True
                self.storage_warnings.append("旧版网络设置无效，已恢复 IPv6 自动检测。")
        if data.get("windows_app_guard") is True:
            self.storage_warnings.append("旧版出站守卫已退役。Windows 路径转发停止后，应用可能直连。")
        # Old compatibility toggles no longer control networking. In particular,
        # never silently turn an application-scoped installation into global mode.
        # Startup recovery above still restores any legacy system-proxy receipt.
        if data.get("system_proxy_compat") is True:
            self.storage_warnings.append("旧版系统代理兼容已移除；需要系统代理时，请在接管范围选择全局（系统代理）。")
        if "system_proxy_compat" in data or "antigravity_ipc_compat" in data:
            self._settings_need_backup = True
        records = data.get("apps", [])
        if not isinstance(records, list):
            records = []
            invalid = True
        ids, identities = set(), set()
        for record in records[:MAX_APPS]:
            try:
                if not isinstance(record, dict):
                    raise ValueError("app must be an object")
                ident = record.get("id")
                enabled = record.get("enabled", True)
                if not isinstance(ident, str) or not _APP_ID_RE.fullmatch(ident) or not isinstance(enabled, bool):
                    raise ValueError("invalid app id or enabled state")
                app = validate_app(record, check_exists=False)
                identity = app_identity(app)
                if ident in ids or identity in identities:
                    raise ValueError("duplicate app")
                app.update(id=ident, enabled=enabled)
                shortcuts = record.get("shortcuts", [])
                if not isinstance(shortcuts, list) or len(shortcuts) > 4 or any(not valid_text(item, 4096) for item in shortcuts):
                    invalid = True
                elif shortcuts:
                    app["shortcuts"] = shortcuts
                self.settings["apps"].append(app)
                ids.add(ident)
                identities.add(identity)
            except (OSError, ValueError, UnicodeError, RuntimeError):
                invalid = True
        if sys.platform == "win32":
            # Before per-card nodes only one record might name a shared image's
            # scope. Keep it stable when that PWA is later disabled or removed.
            import ntpath
            scopes = {}
            for app in self.settings["apps"]:
                if app["enabled"] and app.get("windows_scope"):
                    scopes.setdefault(ntpath.normcase(app["path"]), set()).add(app["windows_scope"])
            for app in self.settings["apps"]:
                shared = scopes.get(ntpath.normcase(app["path"]))
                if shared and len(shared) == 1:
                    app.setdefault("windows_scope", next(iter(shared)))
        if len(records) > MAX_APPS:
            invalid = True
        if invalid:
            self._settings_need_backup = True
            self.storage_warnings.append("已忽略无法使用的设置或应用记录；原 settings.json 保留，首次保存时会另存备份。")

    def _save(self):
        path = self.directory / "settings.json"
        backup = None
        if self._settings_need_backup:
            backup = path.with_name(f"settings.recovery-{uuid.uuid4().hex}.json")
            try:
                path.replace(backup)
            except FileNotFoundError:
                backup = None
            self._settings_need_backup = False
        try:
            write_private(path, json.dumps(self.settings, ensure_ascii=False, indent=2))
        except Exception:
            if backup is not None:
                backup.replace(path)
                self._settings_need_backup = True
            raise
        if backup is not None:
            self.storage_warnings = [f"旧版或不可用的设置已处理，原文件备份为 {backup.name}。"]

    def _load_saved_config(self):
        """Compile the saved YAML. One that no longer compiles must not keep the panel from opening."""
        try:
            self.compiled = self._compile(self.source)
            return
        except ValueError:
            pass
        try:
            # The saved node may have gone; fall back to the first node of the same config.
            self.compiled = compile_config(self.source, secret=self.secret, mixed_port=self.mixed_port, controller_port=self.controller_port, allow_udp=sys.platform == "win32", capture_mode=self.capture_mode)
            self.settings["selected_node"] = self.compiled.selected_node
        except ValueError as exc:
            self.error = f"已保存的配置无法使用，请重新导入：{exc}"

    def _compile(self, source, selected=None):
        extra = {}
        if getattr(self, "_node_ports", None):
            extra["node_ports"] = self._node_ports
            if sys.platform == "win32" and self.uses_system_proxy:
                from .windows_proxy_selection import system_routes
                extra["system_routes"] = system_routes(self)
        probe_port = getattr(self, "_speedtest_port", None)
        probe_auth = getattr(self, "_speedtest_auth", None)
        if probe_port is not None and probe_auth is not None:
            extra.update(probe_port=probe_port, probe_auth=probe_auth)
        return compile_config(
            source,
            secret=self.secret,
            mixed_port=self.mixed_port,
            controller_port=self.controller_port,
            selected_node=selected if selected is not None else self.settings.get("selected_node"),
            allow_udp=sys.platform == "win32",
            capture_mode=self.capture_mode,
            **extra,
        )

    @property
    def capture_mode(self):
        return self.settings.get("capture_mode", "applications")

    @property
    def uses_system_proxy(self):
        """Requested desktop proxy lifecycle, not proof of application connectivity."""
        return self.capture_mode == 'global'

    def _proxy_watchdog_healthy(self):
        """An acknowledged arm and a live child are both required."""
        if not self._proxy_watchdog_armed or self._proxy_watchdog is None:
            return False
        try:
            return self._proxy_watchdog.process.poll() is None
        except Exception:
            return False

    def _require_proxy_ready(self):
        if self._restore_pending or self._global_fault:
            raise ValueError(self.error or "系统代理恢复尚未完成，请先点击停止重试。")
        if self.core and self.core.poll() is None and self.uses_system_proxy:
            if not self._proxy_watchdog_healthy():
                self._global_fault = True
                self.error = "系统代理独立恢复进程未就绪，请先点击停止恢复。"
                raise ValueError(self.error)

    def global_backend(self):
        if self._global_backend is None:
            if sys.platform == 'win32':
                from .windows_global_runtime import Runtime
                self._global_backend = Runtime(ROOT)
            elif sys.platform == 'linux':
                from .linux_global_runtime import Runtime
                self._global_backend = Runtime()
            else:
                raise ValueError('当前系统不支持全局接管。')
        return self._global_backend

    def global_status(self):
        try:
            status = self.global_backend().status()
            if not isinstance(status, dict):
                raise ValueError('Invalid global helper status')
            return status
        except Exception as exc:
            return {'supported': False, 'running': False, 'state': 'unavailable',
                    'detail': str(exc), 'backend': 'Mihomo TUN', 'strict_isolation': False,
                    'guard': {'active': None}, 'limitations': []}

    def set_capture_mode(self, mode):
        if not isinstance(mode, str) or mode not in CAPTURE_MODES:
            raise ValueError('请选择按应用或全局接管。')
        with self.lock:
            if self.quitting or self.closed.is_set():
                raise ValueError('面板正在退出，不能切换接管模式。')
            if self.core or self.active or self._aux_processes or self._profile_preparing:
                raise ValueError('请先关闭本工具启动的应用并停止核心，再切换接管模式。')
            if self._global_fault or self._restore_pending:
                raise ValueError('上次网络恢复尚未完成，请先点击停止重试。')
            if mode == self.capture_mode:
                return
            previous, previous_compiled = self.capture_mode, self.compiled
            self.settings['capture_mode'] = mode
            try:
                if self.source:
                    self.compiled = self._compile(self.source)
                self._save()
            except BaseException:
                self.settings['capture_mode'], self.compiled = previous, previous_compiled
                raise
            self._probe_cache = None

    def windows_backend(self):
        if self._windows_backend is None:
            from .windows_proxy_runtime import Runtime
            self._windows_backend = Runtime(ROOT)
        return self._windows_backend

    def _selected_windows_paths(self):
        paths, seen = [], set()
        path_groups = []
        families, updates, retained = {}, [], {}
        from .windows_proxy_selection import routed_apps
        for saved_app in routed_apps(self):
            app = copy.deepcopy(saved_app)
            self._bind_store_app(app)
            if not app.get('store_binding'):
                from .windows_proxy_selection import current_image
                app['path'] = current_image(app['path'], app.get('windows_scope'))
            selected = [app["path"], *app.get("related_paths", [])]
            binding = app.get('store_binding')
            if binding:
                from .windows_app_family import resolve_store_family
                identity = (binding['package_family_name'], binding['application_id'])
                if identity not in families:
                    families[identity] = resolve_store_family(binding)
                family = families[identity]
                # Routing includes the current package's helpers. Retain an
                # extant old entry while it may still own a running instance.
                selected = [*family.paths, *app.get('related_paths', [])]
                previous = self._windows_family_paths.get(app['id'], ())
                selected.extend(path for path in previous if path not in selected and Path(path).is_file())
                if app['path'] != family.entry_path and Path(app['path']).is_file():
                    selected.append(app['path'])
                if app.get("windows_scope") in ("exact", "children"):
                    selected = [family.entry_path, *app.get("related_paths", [])]
                retained[app['id']] = tuple(dict.fromkeys(selected))
                app['path'] = str(family.entry_path)
            path_groups.append(list(dict.fromkeys(selected)))
            updates.append((saved_app, app))
            for path in selected:
                key = path.replace("/", "\\").casefold()
                if key not in seen:
                    seen.add(key)
                    paths.append(path)
        if len(paths) > 128:
            raise ValueError("启用的程序与相关程序合计不能超过 128 个路径。")
        # A later ambiguous or unavailable package must not partially migrate
        # earlier saved records while the complete policy is being resolved.
        for saved_app, app in updates:
            saved_app.update(app)
        self._windows_family_paths = retained
        self._windows_path_groups = path_groups
        return paths

    @staticmethod
    def _bind_store_app(app):
        if not app.get('store_binding') and any(
                part.casefold() == 'windowsapps' for part in Path(app['path']).parts):
            from .windows_app_family import binding_for_path
            binding = binding_for_path(app['path'])
            if binding:
                app['store_binding'] = binding

    def _sync_windows_policy(self):
        if sys.platform != "win32" or not self.core or self.core.poll() is not None:
            return
        from .windows_proxy_selection import routed_apps
        if self.uses_system_proxy and not routed_apps(self):
            if not self._windows_paths:
                return
            # Last override removed. Retire any prior image rules without
            # rebuilding the application selection or touching WinINet.
            paths = []
            self._windows_path_groups = []
            self._windows_family_paths = {}
        else:
            paths = self._selected_windows_paths()
        backend = self.windows_backend()
        if paths:
            from .windows_proxy_selection import routing_options
            routing = routing_options(self, live=True)
            backend.apply(paths, self.mixed_port, self.core.pid, **({"routing": routing} if routing else {}))
        else:
            backend.stop()
        self._windows_paths = paths
        self._probe_cache = None

    def _validate_windows_policy(self):
        from .windows_proxy_policy import build_policy
        from .windows_proxy_selection import routing_options
        paths = self._selected_windows_paths()
        if paths:
            # An offline edit can be validated without sending a probe.
            options = routing_options(self, live=False)
            options["ipv6_available"] = True
            build_policy(paths, self.mixed_port, routing=options, root=str(ROOT))

    def _require_windows_apps(self):
        if sys.platform != "win32":
            raise ValueError("此功能只适用于 Windows。")

    def windows_diagnostics(self):
        with self.lock:
            self._require_windows_apps()
            if not self.core or self.core.poll() is not None or not self._windows_paths:
                raise ValueError("请先启动核心，并启用至少一个应用。")
            backend = self.windows_backend()
            node = self.compiled.selected_node
            core = self.core
            routes = {port: name for name, port in self._node_ports.items()}
        result = backend.diagnostics(self._controller, node, routes)
        with self.lock:
            if (self.core is not core or core.poll() is not None or node != self.compiled.selected_node
                    or routes != {port: name for name, port in self._node_ports.items()}):
                raise ValueError("核心或节点发生变化，请重新查看诊断。")
        return result

    def set_windows_scope(self, ident, scope):
        from .windows_proxy_policy import SCOPES, install_root
        with self.lock:
            self._require_windows_apps()
            app = self.app(ident)
            if not app or (scope is not None and scope not in SCOPES):
                raise ValueError("请选择有效的应用和接管范围。")
            if scope in ("children", "directory"):
                install_root(app["path"])
            previous = copy.deepcopy(self.settings["apps"])
            # A browser and all of its PWA cards share one image rule.
            import ntpath
            for other in self.settings["apps"]:
                if ntpath.normcase(other["path"]) == ntpath.normcase(app["path"]):
                    if scope is None:
                        other.pop("windows_scope", None)
                    else:
                        other["windows_scope"] = scope
            self._save_app_changes(previous)

    def set_windows_network(self, value):
        from .windows_proxy_policy import normalize_network
        with self.lock:
            self._require_windows_apps()
            updated = normalize_network(value)
            previous = copy.deepcopy(self.settings)
            self.settings["windows_network"] = updated
            self._ipv6_probe_key = None
            try:
                self._validate_windows_policy()
                self._sync_windows_policy()
                self._save()
            except Exception:
                self.settings = previous
                try:
                    self._sync_windows_policy()
                except Exception:
                    self.error = "无法恢复原 IPv6 策略，请停止核心后重试。"
                    self.stop()
                raise

    def _validate_pin(self, node):
        if (not isinstance(node, str) or not self.compiled
                or node not in {item["name"] for item in self.compiled.nodes}):
            raise ValueError("固定的代理节点已不可用，请从当前配置重新选择，或改为跟随主节点。")

    def set_app_node(self, ident, node):
        with self.lock:
            app = self.app(ident)
            if app is None:
                raise ValueError("应用不存在。")
            if node is not None:
                self._validate_pin(node)
            if app.get("proxy_node") == node:
                return
            if ident in self._profile_preparing or self.active.get(ident) is not None or self._aux_processes.get(ident):
                raise ValueError("请先关闭该应用的运行实例，再切换独立节点。")
            previous = copy.deepcopy(self.settings["apps"])
            if node is None:
                app.pop("proxy_node", None)
            else:
                app["proxy_node"] = node
            self._save_app_changes(previous)

    def _plan_ports(self, current):
        return reserve_ports(self.settings["apps"], current,
                             (self.panel_port, self.mixed_port, self.controller_port, self._speedtest_port))

    def _load_routes(self, compiled, ports):
        # Reload a locally compiled payload without replacing the core process,
        # resetting the system proxy or widening any listening address.
        self._controller("PUT", "/configs", {"payload": compiled.text}, timeout=12)
        check_listeners(ports, self.core)
        self._controller("PUT", "/proxies/" + urllib.parse.quote(compiled.primary_group, safe=""),
                         {"name": compiled.selected_node})
        self.compiled = compiled

    def _save_app_changes(self, previous):
        old_ports, old_config = getattr(self, "_node_ports", {}), getattr(self, 'compiled', None)
        reloaded = False
        try:
            if sys.platform == "win32":
                self._validate_windows_policy()
            if getattr(self, "core", None) and self.core.poll() is None and (
                    old_ports or any(a.get("proxy_node") for a in self.settings["apps"])):
                ports = self._plan_ports(old_ports)
                # A WinINet client can move between two already open ports.
                # Update its generated PROCESS-PATH rule on such edits too.
                revise_images = (sys.platform == "win32" and self.uses_system_proxy
                                 and self.settings["apps"] != previous)
                if ports != old_ports or revise_images:
                    self._node_ports = ports
                    compiled = self._compile(self.source, old_config.selected_node)
                    if compiled.text != old_config.text:
                        if self._speedtest_lock.locked():
                            raise ValueError("节点测速中，请在测速结束后修改固定节点。")
                        reloaded = True
                        self._load_routes(compiled, ports)
            self._sync_windows_policy()
            self._save()
        except Exception:
            self.settings["apps"] = previous
            self._node_ports, self.compiled = old_ports, old_config
            try:
                if reloaded:
                    self._load_routes(old_config, old_ports)
                self._sync_windows_policy()
            except Exception:
                self.error = "应用规则更新失败，旧规则未能恢复，已请求停止核心。"
                self.stop()
            raise

    def protection(self):
        """The isolation check, run once. It can take seconds, so callers hold no other lock."""
        with self._probe_lock:
            if self.capture_mode == 'global':
                from .system_proxy import available
                supported, detail = available()
                return {'supported': supported, 'backend': '系统代理', 'detail': detail,
                        'limitations': ['系统代理覆盖遵循此设置的程序。未另行接管且忽略系统代理的程序可能直连。',
                                        '面板意外退出时系统代理会暂时指向已停止的端口，下次打开面板或点击停止即恢复。']}
            if sys.platform == "win32":
                return self._check_isolation()
            if self._probe_cache is None:
                self._probe_cache = self._check_isolation()
            return self._probe_cache

    def _check_isolation(self):
        try:
            if sys.platform == "linux":
                from .linux_runtime import probe
                return probe()
            if sys.platform == "win32":
                return self.windows_backend().probe()
            return {"supported": False, "backend": "不支持的系统", "detail": "当前仅支持 Windows 和 Linux。", "limitations": []}
        except Exception as exc:  # an unexpected failure means "not protected"; it must not take the panel down
            traceback.print_exc()
            return {"supported": False, "backend": None, "detail": f"隔离能力检查出错，受保护启动已禁用：{exc}", "limitations": []}

    def ports(self) -> tuple[int, int, int]:
        return (self.panel_port, self.mixed_port, self.controller_port)

    def autostart_status(self) -> str:
        try:
            return autostart.status(self.directory, self.ports())
        except OSError:
            return "off"

    def autostart_info(self) -> dict[str, object]:
        try:
            info = autostart.inspect(self.directory, self.ports())
        except OSError:
            return {"status": "off", "start_core": False}
        status_val = info.get("status", "off") if isinstance(info, dict) else "off"
        start_core = bool(info.get("start_core", False)) if isinstance(info, dict) and status_val == "on" else False
        return {"status": status_val, "start_core": start_core}

    def cancel_autostart_core(self) -> None:
        cancelled = getattr(self, "_autostart_core_cancelled", None)
        if cancelled is not None:
            cancelled.set()

    def set_autostart(self, enabled, *, start_core: bool = False) -> None:
        """Start this panel, quietly and with its ports and data folder, when the user logs in."""
        if not isinstance(enabled, bool) or not isinstance(start_core, bool):
            raise ValueError("请求无效。")
        if not enabled and start_core:
            raise ValueError("关闭登录后自动启动时不能同时开启自动启动核心。")
        try:
            if enabled:
                autostart.enable(self.directory, self.ports(), start_core=start_core)
            else:
                autostart.disable()
        except OSError as exc:
            raise ValueError(f"无法更改登录后自动启动：{exc}") from exc

    def runtime_path(self):
        return self.settings.get("runtime_path") or str(ROOT / "bin/windows-amd64/wxc-exec.exe")

    def files_dir(self):
        """The folder isolated apps can read and write, shown in the panel; None when they get none."""
        if sys.platform != "linux":
            return None
        from .linux_runtime import downloads_folder
        folder = downloads_folder(self.directory)
        return str(folder[1]) if folder else None

    def _scan_apps(self):
        try:
            apps = discover_apps(refresh=True)
        except (OSError, ValueError, UnicodeError):
            apps = []  # a broken desktop entry or unreadable folder must not break the panel
        with self._apps_lock:
            self._apps, self._apps_time = apps, time.monotonic()

    def available_apps(self, *, refresh=False):
        """Installed apps for the add list, and whether a scan is still running.

        A state read never waits for a slow scan: it gets the last result while a
        background scan refreshes it. Only an explicit rescan waits.
        """
        if refresh:
            self._scan_apps()
        with self._apps_lock:
            stale = self._apps is None or time.monotonic() - self._apps_time > APP_SCAN_SECONDS
            if stale and (self._apps_scan is None or not self._apps_scan.is_alive()):
                self._apps_scan = threading.Thread(target=self._scan_apps, name="RuleProxyAppScan", daemon=True)
                self._apps_scan.start()
            scanning = self._apps_scan is not None and self._apps_scan.is_alive()
            return list(self._apps or []), scanning

    @property
    def node_order(self):
        names = [n["name"] for n in self.compiled.nodes] if self.compiled else []
        existing = set(names)
        saved = [k for k in self.settings.get("node_order", []) if k in existing]
        return list(dict.fromkeys(saved + names))

    def reorder(self, names):
        with self.lock:
            if (not isinstance(names, list) or not all(isinstance(k, str) for k in names)
                    or sorted(names) != sorted(self.node_order)):
                raise ValueError("排序必须包含所有节点各一次。")
            self.settings["node_order"] = names
            self._save()

    def measurement_epoch(self, running):
        # UDP connect only looks up the route. It does not transmit a probe.
        network = []
        if running:
            for family, address in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
                try:
                    with socket.socket(family, socket.SOCK_DGRAM) as route:
                        route.connect((address, 443))
                        network.append(route.getsockname()[0])
                except OSError:
                    network.append(None)
        if self._network != network:
            self._network = network
            self.measurement_id = uuid.uuid4().hex
        return self.measurement_id

    def state(self, *, refresh_apps=False):
        # Both reads below touch the disk, so they stay outside the manager lock.
        available, scanning = self.available_apps(refresh=refresh_apps)
        files_dir = self.files_dir()
        protection = self.protection()
        starts_at_login = self.autostart_status()
        if starts_at_login == "on":
            info_fn = getattr(self, "autostart_info", None)
            autostart_core = bool(info_fn().get("start_core", False)) if callable(info_fn) else False
        else:
            autostart_core = False
        with self.lock:
            running = bool(self.core and self.core.poll() is None)
            apps = []
            leaves = {n["name"] for n in self.compiled.nodes} if self.compiled else set()
            routed_paths = {path.replace('/', '\\').casefold() for path in self._windows_paths}
            shared_scopes = {app["path"].replace("/", "\\").casefold(): app["windows_scope"]
                             for app in self.settings["apps"] if app["enabled"] and "windows_scope" in app}
            for app in self.settings["apps"]:
                owned = self.active.get(app["id"])
                alive = bool(owned and owned[0].poll() is None)
                pending = bool(owned and ((not alive and owned[1] is not None) or
                               (alive and getattr(owned[1], "failed_process", None) is not None)))
                record = {**app, "active": alive and not pending, "cleanup_pending": pending,
                          "profile_preparing": app["id"] in self._profile_preparing}
                if sys.platform == "win32" or self.capture_mode == 'global':
                    # Different PWA selections share one Windows image rule.
                    # A disabled row can still share a currently routed exe.
                    record["routed"] = running and (self.capture_mode == 'global' or
                        app['path'].replace('/', '\\').casefold() in routed_paths)
                if sys.platform == "win32":
                    from .windows_proxy_policy import recommended_scope
                    record["recommended_scope"] = recommended_scope(app["path"])
                    shared = shared_scopes.get(app["path"].replace("/", "\\").casefold())
                    if shared and "windows_scope" not in app and app["enabled"]:
                        record["shared_scope"] = True
                    record["effective_scope"] = app.get("windows_scope", shared if record.get("shared_scope")
                                                        else record["recommended_scope"])
                node = app.get("proxy_node")
                record["node_missing"] = bool(node and node not in leaves)
                record["effective_node"] = node or (self.compiled.selected_node if self.compiled else "")
                record["private_for_node"] = launch_record(app) is not app
                apps.append(record)
            compiled = self.compiled
            return {
                "token": self.token,
                "platform": "Windows" if sys.platform == "win32" else "Linux" if sys.platform == "linux" else sys.platform,
                "version": __version__,
                "imported": bool(compiled),
                "running": running,
                "capture_mode": self.capture_mode,
                "windows_network": copy.deepcopy(self.settings.get("windows_network", {
                    "dns": {"mode": "Direct"}, "ipv6": "auto", "excludes": []})),
                "ipv6_available": self._ipv6_available if running and getattr(self, "_ipv6_probe_key", None) else None,
                "uses_system_proxy": self.uses_system_proxy,
                # This is lifecycle state, not a network-success assertion or
                # a fresh read of user settings (which may be changed externally).
                "system_proxy_managed": bool(running and self.uses_system_proxy
                                             and self._proxy_watchdog_healthy()
                                             and not self._restore_pending and not self._global_fault),
                "system_proxy_scope": "current_user" if self.uses_system_proxy else None,
                "effective_capture_mode": self.capture_mode if running else None,
                "global_fault": self._global_fault,
                "error": self.error,
                "core_path": self.settings["core_path"] if sys.platform != "win32" else "",
                "runtime_path": self.settings["runtime_path"] if sys.platform != "win32" else "",
                "selected_node": compiled.selected_node if compiled else "",
                "nodes": compiled.nodes if compiled else [],
                "node_order": self.node_order,
                "measurement_id": self.measurement_epoch(running),
                "webdav": self.sync.public(),
                "primary_group": compiled.primary_group if compiled else "",
                "apps": apps,
                "available_apps": available,
                "apps_scanning": scanning,
                "files_dir": files_dir,
                "proxy_url": f"http://127.0.0.1:{self.mixed_port}",
                "ports": {"mixed": self.mixed_port, "panel": self.panel_port},
                "protection": protection,
                "autostart": starts_at_login,
                "autostart_core": autostart_core,
                "warnings": [*self.storage_warnings, *(compiled.warnings if compiled else [])],
            }

    def import_yaml(self, source, *, order=None, selected=None):
        with self.lock:
            if self.core and self.core.poll() is None:
                raise ValueError("请先停止代理，再导入新配置。")
            compiled = compile_config(source, secret=self.secret, mixed_port=self.mixed_port, controller_port=self.controller_port, allow_udp=sys.platform == "win32", capture_mode=self.capture_mode)
            if selected in {n["name"] for n in compiled.nodes}:
                compiled = self._compile(source, selected)
            write_private(self.directory / "source.yaml", source)
            self.measurement_id = uuid.uuid4().hex
            self.settings["node_order"] = order or []
            self.source, self.compiled = source, compiled
            self.settings["selected_node"] = compiled.selected_node
            self.error = ""
            self._save()

    def save_settings(self, data):
        with self.lock:
            if self.core and self.core.poll() is None:
                raise ValueError("请先停止代理，再修改程序路径。")
            for key in ("core_path", "runtime_path"):
                if key not in data:
                    continue
                value = data[key]
                if not valid_text(value, 4096):
                    raise ValueError("程序路径无效。")
                if sys.platform == "win32" and value.strip():
                    raise ValueError("Windows 使用安装包固定的 Mihomo 与 ProxiFyre 组件，请运行 Setup-Windows.cmd 安装或修复。")
                self.settings[key] = value.strip()
            self._probe_cache = None
            self._save()

    def core_path(self):
        supplied = self.settings["core_path"] if sys.platform != "win32" else ""
        bundled = ROOT / "bin" / ("windows-amd64/mihomo.exe" if sys.platform == "win32" else "linux-amd64/mihomo")
        path = bundled if sys.platform == "win32" else Path(supplied or (str(bundled) if bundled.is_file() else shutil.which("mihomo") or ""))
        if not path.is_file():
            raise ValueError("找不到 Mihomo。请先安装运行组件，或填写程序路径。")
        if os.name != "nt" and not os.access(path, os.X_OK):
            raise ValueError("Mihomo 文件没有执行权限。")
        return path.resolve()

    def _controller(self, method, path, data=None, *, timeout=2):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(f"http://127.0.0.1:{self.controller_port}" + path, data=json.dumps(data).encode() if data is not None else None, method=method, headers={"Authorization": "Bearer " + self.secret, "Content-Type": "application/json"})
        with opener.open(req, timeout=timeout) as response:
            body = response.read(2 * 1024 * 1024)
        return json.loads(body) if body else None

    def start(self):
        with self.lock:
            if self.quitting or self.closed.is_set():
                raise ValueError("面板正在退出，不能启动核心。")
            self._require_proxy_ready()
            if self.core and self.core.poll() is None:
                return
            if self.core is not None:
                self.stop()
            if not self.compiled:
                raise ValueError("请先导入 YAML。")
            self._recover_global(raise_errors=True)
            if sys.platform == "win32" and self.capture_mode != 'global':
                capability = self.protection()
                if not capability["supported"]:
                    raise ValueError(capability["detail"])
            # Refuse occupied ports before spawning. No existing process is stopped.
            # Also pick a private ephemeral loopback port for isolated node speedtests.
            reservations = []
            probe_port = None
            try:
                for port in (self.mixed_port, self.controller_port):
                    reservation = socket.socket()
                    if sys.platform == "linux":
                        # A stopped local core can leave TCP TIME_WAIT sockets.
                        # Linux reuse permits these, while an active listener
                        # still makes this reservation fail.
                        reservation.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    reservation.bind(("127.0.0.1", port))
                    reservations.append(reservation)
                try:
                    probe_sock = socket.socket()
                    probe_sock.bind(("127.0.0.1", 0))
                    addr = probe_sock.getsockname()
                    if (
                        isinstance(addr, tuple)
                        and len(addr) >= 2
                        and isinstance(addr[1], int)
                        and 1025 <= addr[1] <= 65535
                        and addr[1] not in {getattr(self, "panel_port", None), self.mixed_port, self.controller_port}
                    ):
                        probe_port = addr[1]
                        reservations.append(probe_sock)
                    else:
                        probe_sock.close()
                except (OSError, TypeError, ValueError):
                    probe_port = None
            except OSError as exc:
                raise ValueError("本地代理端口已被占用，请关闭占用程序后重试。") from exc
            finally:
                for reservation in reservations:
                    reservation.close()
            if probe_port is not None:
                import secrets as _secrets
                self._speedtest_port = probe_port
                self._speedtest_auth = ("rpprobe", _secrets.token_urlsafe(24))
            else:
                self._speedtest_port = None
                self._speedtest_auth = None
                self._node_ports = {}
            if sys.platform == "win32" and self.uses_system_proxy and any(
                    a.get("proxy_node") and a["enabled"] and not a.get("web_app") for a in self.settings["apps"]):
                self._selected_windows_paths()
            self._node_ports = self._plan_ports({}) if any(
                a.get("proxy_node") for a in self.settings["apps"]) else {}
            self.compiled = self._compile(self.source)
            self.measurement_id = uuid.uuid4().hex
            core = self.core_path()
            config = self.directory / "core/config.yaml"
            write_private(config, self.compiled.text)
            args = [str(core), "-d", str(config.parent), "-f", str(config)]
            self.core_log = (self.directory / "core.log").open("w", encoding="utf-8")
            if os.name != "nt":
                os.fchmod(self.core_log.fileno(), 0o600)
            try:
                hidden = {'creationflags': getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)} if os.name == 'nt' else {}
                validation = subprocess.run([str(core), "-t", *args[1:]], stdout=self.core_log,
                                            stderr=subprocess.STDOUT, timeout=30, **hidden)
                if validation.returncode:
                    raise ValueError("Mihomo 配置校验未通过，应用未启动。详情保存在本机 core.log。")
                options = {"start_new_session": True} if os.name != "nt" else {
                    'creationflags': getattr(subprocess, 'CREATE_NEW_PROCESS_GROUP', 0x00000200)
                    | getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)}
                command = args
                if sys.platform == 'linux' and self.capture_mode == 'global':
                    from .linux_core_process import command_for_parent
                    command = command_for_parent(args)
                    # PR_SET_PDEATHSIG follows the creating thread. The HTTP
                    # request thread ends after start(); this owner survives
                    # until all cores/apps have been stopped by close().
                    self.core = self.launch_owner.submit(
                        subprocess.Popen, command, stdin=subprocess.DEVNULL,
                        stdout=self.core_log, stderr=subprocess.STDOUT, **options).result()
                else:
                    self.core = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=self.core_log, stderr=subprocess.STDOUT, **options)
                if sys.platform == "win32":
                    from .windows_core_process import CoreJob
                    self._core_job = CoreJob(self.core)
                for _ in range(50):
                    if self.core.poll() is not None:
                        break
                    try:
                        self._controller("GET", "/version")
                    except Exception:
                        time.sleep(0.1)
                        continue
                    check_listeners(self._node_ports, self.core)
                    self._ipv6_probe_key = None
                    self._sync_windows_policy()
                    if self.uses_system_proxy:
                        from . import system_proxy
                        from .system_proxy_watchdog import start as watch_proxy
                        self._proxy_watchdog_armed = False
                        self._proxy_watchdog = watch_proxy(self.directory, self.core.pid)
                        system_proxy.enable(self.directory, self.mixed_port,
                                            watchdog_session=self._proxy_watchdog.nonce)
                        self._proxy_watchdog.arm()
                        self._proxy_watchdog_armed = True
                        if not self._proxy_watchdog_healthy():
                            raise ValueError("系统代理独立恢复进程已退出。")
                    self.error = ""
                    return
                raise ValueError("Mihomo 未能启动；未启动任何应用。请查看本机 core.log。")
            except Exception as original:
                self._proxy_watchdog_armed = False
                proxy_failed = False
                try:
                    from . import system_proxy
                    system_proxy.restore(self.directory)
                except Exception as exc:
                    proxy_failed = self._restore_pending = self._global_fault = True
                    self._restore_retry_at = time.monotonic() + 2
                    self.error = f'启动未完成，系统代理恢复失败；核心与恢复记录已保留，请点击停止重试：{exc}'
                if not proxy_failed and self._proxy_watchdog is not None:
                    try:
                        self._proxy_watchdog.close()
                        self._proxy_watchdog = None
                    except Exception:
                        traceback.print_exc()
                if sys.platform == "win32" and self._windows_backend is not None:
                    try:
                        self._windows_backend.stop()
                    except Exception:
                        traceback.print_exc()
                    self._windows_paths = []
                if self.core and (not proxy_failed or self.core.poll() is not None):
                    stop_process(self.core)
                    self.core = None
                if self.core is None:
                    self._speedtest_port = None
                    self._speedtest_auth = None
                    self._node_ports = {}
                    close_resource(self._core_job)
                    self._core_job = None
                    self.core_log.close()
                    self.core_log = None
                if proxy_failed:
                    raise ValueError(self.error) from original
                raise

    def select_node(self, name):
        with self.lock:
            if not isinstance(name, str) or not name:
                raise ValueError("请选择有效的代理节点。")
            if not self.source:
                raise ValueError("请先导入 YAML。")
            compiled = self._compile(self.source, name)
            if self.core and self.core.poll() is None:
                try:
                    self._controller("PUT", "/proxies/" + urllib.parse.quote(compiled.primary_group, safe=""), {"name": name})
                except (OSError, ValueError, RuntimeError) as exc:
                    raise ValueError("切换节点失败：核心没有响应，请稍后重试。") from exc
            previous = self.compiled
            self.compiled = compiled
            self.settings["selected_node"] = name
            try:
                if (sys.platform == "win32" and self._windows_paths
                        and self.settings.get("windows_network", {}).get("ipv6", "auto") == "auto"):
                    self._sync_windows_policy()
                self._save()
            except Exception:
                self.compiled = previous
                self.settings["selected_node"] = previous.selected_node if previous else None
                if previous and self.core and self.core.poll() is None:
                    try:
                        self._controller("PUT", "/proxies/" + urllib.parse.quote(previous.primary_group, safe=""),
                                         {"name": previous.selected_node})
                        self._sync_windows_policy()
                    except Exception:
                        self.stop()
                raise

    def test_node(self, name):
        """Probe one configured node through Mihomo without changing selection."""
        with self.lock:
            if not isinstance(name, str) or not self.compiled or name not in {
                    node['name'] for node in self.compiled.nodes}:
                raise ValueError("请选择配置中有效的代理节点。")
            if not self.core or self.core.poll() is not None:
                raise ValueError("请先启动核心，再测试节点。")
            core = self.core
        path = '/proxies/' + urllib.parse.quote(name, safe='') + '/delay?'
        path += urllib.parse.urlencode({'url': 'https://www.gstatic.com/generate_204',
                                       'timeout': 5000, 'expected': '204'})
        try:
            result = self._controller('GET', path, timeout=6)
        except (OSError, ValueError, RuntimeError):
            return {'name': name, 'reachable': False, 'delay': None}
        with self.lock:
            if self.core is not core or core.poll() is not None:
                raise ValueError("核心已停止或重启，请重新测试。")
        delay = result.get('delay') if isinstance(result, dict) else None
        if isinstance(delay, bool) or not isinstance(delay, int) or delay <= 0:
            return {'name': name, 'reachable': False, 'delay': None}
        return {'name': name, 'reachable': True, 'delay': delay}

    def speedtest_node(self, name):
        """Measure latency, packet loss/jitter, peak download, and peak upload through the isolated speedtest listener."""
        from .config import SPEEDTEST_GROUP
        from .speedtest import probe_node_stability, run_speedtest

        lock = getattr(self, "_speedtest_lock", None)
        if lock is None:
            lock = self.__dict__.setdefault("_speedtest_lock", threading.Lock())
        with lock:
            with self.lock:
                if not isinstance(name, str) or not self.compiled or name not in {
                        node['name'] for node in self.compiled.nodes}:
                    raise ValueError("请选择配置中有效的代理节点。")
                if not self.core or self.core.poll() is not None:
                    raise ValueError("请先启动核心，再测速。")
                probe_port = getattr(self, "_speedtest_port", None)
                probe_auth = getattr(self, "_speedtest_auth", None)
                if probe_port is None or probe_auth is None:
                    raise ValueError("当前核心未启用独立测速通道，请停止后重新启动核心。")
                proxy_entry = next(
                    (
                        p for p in (self.compiled.config.get("proxies") or [])
                        if isinstance(p, dict) and p.get("name") == name
                    ),
                    None,
                )
                core = self.core

            delay_info = self.test_node(name)
            if not delay_info.get("reachable"):
                time.sleep(0.15)
                with self.lock:
                    if self.core is not core or core.poll() is not None:
                        raise ValueError("核心已停止或重启，请重新测速。")
                delay_info = self.test_node(name)
            if not delay_info.get("reachable"):
                return {
                    "name": name,
                    "reachable": False,
                    "delay": None,
                    "loss_pct": None,
                    "jitter_ms": None,
                    "probe_kind": None,
                    "download_peak_mbps": None,
                    "upload_peak_mbps": None,
                    "download_avg_mbps": None,
                    "upload_avg_mbps": None,
                    "download_source": None,
                    "upload_source": None,
                    "download_error": None,
                    "upload_error": None,
                    "error_kind": "node_unreachable",
                }

            try:
                self._controller(
                    "PUT",
                    "/proxies/" + urllib.parse.quote(SPEEDTEST_GROUP, safe=""),
                    {"name": name},
                    timeout=3,
                )
            except (OSError, ValueError, RuntimeError) as exc:
                raise ValueError("切换独立测速通道节点失败，请重试。") from exc

            # Probe packet loss & jitter before bandwidth streams so throughput
            # saturation (bufferbloat) does not distort clean RTT samples.
            try:
                stability = probe_node_stability(proxy_entry, probe_port, probe_auth) or {}
            except Exception:
                stability = {}
            result = run_speedtest(probe_port, probe_auth)
            with self.lock:
                if self.core is not core or core.poll() is not None:
                    raise ValueError("核心已停止或重启，请重新测速。")
            reachable = bool(result.get("reachable"))
            return {
                "name": name,
                "reachable": reachable,
                "delay": delay_info.get("delay"),
                "loss_pct": stability.get("loss_pct"),
                "jitter_ms": stability.get("jitter_ms"),
                "probe_kind": stability.get("probe_kind"),
                "download_peak_mbps": result.get("download_peak_mbps"),
                "upload_peak_mbps": result.get("upload_peak_mbps"),
                "download_avg_mbps": result.get("download_avg_mbps"),
                "upload_avg_mbps": result.get("upload_avg_mbps"),
                "download_source": result.get("download_source"),
                "upload_source": result.get("upload_source"),
                "download_error": result.get("download_error"),
                "upload_error": result.get("upload_error"),
                "error_kind": None if reachable else "speedtest_failed",
            }

    def add_app(self, data):
        with self.lock:
            if len(self.settings["apps"]) >= MAX_APPS:
                raise ValueError(f"最多保存 {MAX_APPS} 个应用，请先删除不再使用的应用。")
        # Executable/profile I/O must not prevent core cleanup. Recheck list
        # capacity and identity under the lock after these potentially slow reads.
        normalized = validate_app(data)
        if sys.platform.startswith('linux') and normalized.get('web_app') and normalized.get('use_original_data'):
            from .app_profile_data import original_profile_source
            original_profile_source(normalized)
        with self.lock:
            if len(self.settings["apps"]) >= MAX_APPS:
                raise ValueError(f"最多保存 {MAX_APPS} 个应用，请先删除不再使用的应用。")
            if sys.platform == 'win32':
                self._bind_store_app(normalized)
            if any(app_identity(app) == app_identity(normalized) for app in self.settings["apps"]):
                raise ValueError("这个应用已在列表中。")
            if "proxy_node" in normalized:
                self._validate_pin(normalized["proxy_node"])
            if sys.platform == "win32":
                import ntpath
                for other in self.settings["apps"]:
                    if (ntpath.normcase(other["path"]) == ntpath.normcase(normalized["path"])
                            and other.get("windows_scope")):
                        if normalized.get("windows_scope", other["windows_scope"]) != other["windows_scope"]:
                            raise ValueError("同一程序的接管范围需要一致，请在应用卡片上调整。")
                        normalized["windows_scope"] = other["windows_scope"]
                        break
            normalized.update(id=uuid.uuid4().hex, enabled=data.get("enabled", True) is True)
            previous = copy.deepcopy(self.settings["apps"])
            self.settings["apps"].append(normalized)
            self._save_app_changes(previous)

    def app(self, ident):
        return next((app for app in self.settings["apps"] if app["id"] == ident), None)

    def change_app(self, ident, enabled=None, delete=False):
        with self.lock:
            app = self.app(ident)
            if app is None:
                raise ValueError("应用不存在。")
            if ident in self._profile_preparing:
                raise ValueError("正在准备此应用的原有资料，请完成后再修改应用。")
            if not delete and not isinstance(enabled, bool):
                raise ValueError("enabled 必须是布尔值。")
            previous = copy.deepcopy(self.settings["apps"])
            if delete or enabled is False:
                self.stop_app(ident)
            if delete:
                self.settings["apps"].remove(app)
            else:
                if not isinstance(enabled, bool):
                    raise ValueError("enabled 必须是布尔值。")
                app["enabled"] = enabled
            self._save_app_changes(previous)
            if delete:
                remove_shortcut_files(app)

    def set_app_profile(self, ident, use_original_data):
        """Select shared browser data without holding the manager lock during path checks."""
        if not isinstance(use_original_data, bool):
            raise ValueError("use_original_data 必须是布尔值。")
        with self.lock:
            app = self.app(ident)
            if app is None:
                raise ValueError("应用不存在。")
            if ident in self._profile_preparing:
                raise ValueError("正在准备此应用的原有资料，请稍候。")
            if ident in self.active and self.active[ident][0].poll() is None:
                raise ValueError("请先关闭此工具启动的应用，再切换资料模式。")
            candidate = validate_app({**app, "use_original_data": use_original_data}, check_exists=False)
            candidate["id"] = ident
            self._profile_preparing.add(ident)
        try:
            if use_original_data and sys.platform.startswith('linux'):
                from .app_profile_data import original_profile_source
                original_profile_source(candidate)
            elif use_original_data and sys.platform == 'win32' and 'web_app' in candidate:
                from .windows_web_apps import original_profile_directory
                original_profile_directory(candidate['web_app'], Path(candidate['path']))
            with self.lock:
                if self.app(ident) is not app or self.quitting or self.closed.is_set():
                    raise ValueError("应用或面板状态已改变，请重新操作。")
                old = dict(app)
                app["use_original_data"] = use_original_data
                if 'web_app' in candidate:
                    app['compatibility'] = candidate['compatibility']
                try:
                    self._save()
                except BaseException:
                    app.clear()
                    app.update(old)
                    raise
        finally:
            with self.lock:
                self._profile_preparing.discard(ident)

    def create_shortcuts(self, ident):
        """Write launcher files that start this app headlessly; returns their paths."""
        with self.lock:
            app = self.app(ident)
            if app is None:
                raise ValueError("应用不存在。")
            shortcut_app = app
            if app.get('web_app') and app.get('source') != 'linux-web-app':
                # Windows shortcut filenames used to be label-only. Two PWA
                # profiles can have the same label; don't overwrite/delete each
                # other's launcher. Linux uses the saved id in its filename and
                # keeps the installed label available for desktop icon lookup.
                web_app = app['web_app']
                shortcut_app = {**app, 'label': (f"{app['label'][:72]} "
                    f"[{web_app['browser']} - {web_app['profile_directory']} - {ident}]")}
            created = create_shortcut_files(shortcut_app, state_dir=self.directory, ports=(self.panel_port, self.mixed_port, self.controller_port))
            app["shortcuts"] = [str(path) for path in created]
            self._save()
            return list(app["shortcuts"])

    def launch(self, ident, *, new_window: bool = False):
        if not isinstance(new_window, bool):
            raise ValueError("new_window 必须是布尔值。")
        with self.lock:
            if self.quitting or self.closed.is_set():
                raise ValueError("面板正在退出，不能启动应用。")
            self._require_proxy_ready()
            if ident in self._profile_preparing:
                raise ValueError("正在检查此应用的原有资料，请完成后再启动。")
            app = self.app(ident)
            if not app or not app["enabled"]:
                raise ValueError("请先将应用加入待保护列表。")
            if not self.core or self.core.poll() is not None:
                raise ValueError("请先启动代理。")
            if not self.protection()["supported"]:
                raise ValueError(self.protection()["detail"])
            # Pinned cards keep their own route in both capture modes.
            global_mode = self.uses_system_proxy and not app.get("proxy_node")
            port = self.mixed_port
            if app.get("proxy_node"):
                node = app["proxy_node"]
                self._validate_pin(node)
                if node not in self._node_ports:
                    raise ValueError("独立节点入口未就绪，请停止核心后重试。")
                port = self._node_ports[node]
            original = app
            app = launch_record(app)
            can_multi_window = (sys.platform in ('win32', 'linux') or global_mode) and app['adapter'] == 'chromium'
            if new_window and not can_multi_window:
                raise ValueError("当前应用或运行模式不支持新开窗口。")

            def launch_detail() -> str:
                text = ('全局系统代理已启用；应用同时继承本机代理设置。' if global_mode else
                        '兼容模式的程序及辅助路径代理已启用；支持原生代理的应用同时使用本机代理。' if sys.platform == 'win32' else
                        '仅此隔离实例受保护。不支持的流量阻断，不会直连。')
                if sys.platform == 'win32' and app.get('web_app') and app.get('use_original_data'):
                    text = ('全局系统代理已启用；' if global_mode else '兼容模式的程序及辅助路径代理已启用；')
                    text += '本次启动请求附带本机代理设置。'
                if app.get('web_app'):
                    if sys.platform == 'win32':
                        from .windows_web_apps import WEB_APP_DETAIL, WEB_APP_ORIGINAL_DETAIL
                        web_detail = WEB_APP_ORIGINAL_DETAIL if app.get('use_original_data') else WEB_APP_DETAIL
                    else:
                        from .linux_web_apps import web_app_detail
                        web_detail = web_app_detail(app.get('use_original_data', False), global_mode=global_mode)
                    text += ' ' + web_detail
                if app.get("use_original_data") and not app.get('web_app'):
                    text += (" 使用原应用资料；启动请求可能交给已有窗口，已有进程不会由面板接管或关闭。"
                             if sys.platform == "win32" else " 直接共用原应用资料；修改会同步到原应用，请勿同时启动原应用。")
                if app.get("proxy_node"):
                    text += " 已指定独立节点。"
                if app is not original:
                    text += " 固定节点使用独立资料，原资料已保留。"
                return text

            if ident in self.active and self.active[ident][0].poll() is None:
                if getattr(self.active[ident][1], "failed_process", None) is not None:
                    raise ValueError("上次启动的隔离实例尚未完成清理，请先点击重试清理。")
                auto_relaunch_web_app = (
                    sys.platform == 'win32' or (sys.platform == 'linux' and not global_mode)
                ) and bool(app.get('web_app'))
                if (auto_relaunch_web_app or new_window) and can_multi_window:
                    if sys.platform == 'linux' and not global_mode:
                        command, _env, _detail = prepare_app(app, port, self.directory / "profiles", new_window=True)
                        launch_extra = getattr(self.active[ident][1], "launch_extra", None)
                        if callable(launch_extra) and launch_extra(command):
                            self.error = ""
                            detail = launch_detail()
                            return {"pid": self.active[ident][0].pid, "adapter": app["adapter"], "new_window": True,
                                    "detail": f"已请求新开应用窗口。 {detail}"}
                        if new_window:
                            raise ValueError("当前隔离实例不支持新开窗口，请关闭后重新启动应用。")
                    else:
                        if sys.platform == 'win32' and not global_mode:
                            routed = {path.replace('/', '\\').casefold() for path in self._windows_paths}
                            if app['path'].replace('/', '\\').casefold() not in routed:
                                self._sync_windows_policy()
                        options = {'transparent': True, 'native_proxy': True,
                                   'system_proxy': self.uses_system_proxy, 'new_window': True}
                        command, env, _detail = prepare_app(app, port, self.directory / "profiles", **options)
                        if sys.platform == "win32":
                            from .windows_app_process import launch
                            extra = launch(command, env, native_proxy_port=port)
                        else:
                            extra = subprocess.Popen(command, env=env, start_new_session=True)
                        aux_map = self.__dict__.setdefault('_aux_processes', {})
                        live = [proc for proc in aux_map.get(ident, ()) if proc.poll() is None]
                        live.append(extra)
                        aux_map[ident] = live
                        self.error = ""
                        detail = launch_detail()
                        return {"pid": extra.pid, "adapter": app["adapter"], "new_window": True,
                                "detail": f"已请求新开应用窗口。 {detail}"}
                isolated = sys.platform != 'win32' and not global_mode
                return {"pid": self.active[ident][0].pid, "adapter": app["adapter"],
                        "detail": "这个应用已经在隔离中运行。" if isolated else "这个应用已经在运行。"}
            if ident in self.active:
                self.stop_app(ident)
            if sys.platform == 'win32':
                if global_mode:
                    self._bind_store_app(app)
                    if app.get('store_binding'):
                        from .windows_app_family import resolve_store_family
                        app['path'] = resolve_store_family(app['store_binding']).entry_path
                else:
                    # Resolve current Store versions and cover package helpers
                    # before validating/starting the selected executable.
                    self._sync_windows_policy()
            profile = self.directory / "profiles" / ident
            options = ({'transparent': True, 'native_proxy': True, 'system_proxy': self.uses_system_proxy}
                       if sys.platform == 'win32' or global_mode else {})
            if new_window:
                options['new_window'] = True
            command, env, _detail = prepare_app(app, port, self.directory / "profiles", **options)
            if sys.platform == "linux" and not global_mode:
                from .linux_runtime import downloads_folder, launch
                downloads = downloads_folder(self.directory)
                options = ({"original_profile": app_profile_directory(self.directory / "profiles", app),
                            "profile_adapter": app["adapter"]} if app.get("use_original_data") else {})
                process, resource = self.launch_owner.submit(launch, command, env, profile,
                                                            port, downloads, **options).result()
            elif sys.platform == "win32":
                from .windows_app_process import launch
                # Native proxy inheritance must be an explicit launch option;
                # the Windows launcher distrusts all proxy values in ``env``.
                resource = None
                process = launch(command, env, native_proxy_port=port)
            elif sys.platform == 'linux' and global_mode:
                process = subprocess.Popen(command, env=env, start_new_session=True)
                resource = None
            else:
                raise ValueError("系统不支持应用隔离。")
            self.active[ident] = (process, resource)
            self.error = ""
            detail = launch_detail()
            if new_window:
                return {"pid": process.pid, "adapter": app["adapter"], "new_window": True,
                        "detail": f"已请求新开应用窗口。 {detail}"}
            return {"pid": process.pid, "adapter": app["adapter"], "detail": detail}

    def stop_app(self, ident):
        with self.lock:
            aux_map = getattr(self, '_aux_processes', None)
            aux_error = None
            if aux_map and ident in aux_map:
                remaining = []
                for extra in list(aux_map.get(ident, ())):
                    if extra.poll() is not None:
                        continue
                    try:
                        if sys.platform == "win32":
                            extra.terminate()
                            extra.wait(timeout=10)
                        elif sys.platform == "linux" and (not self.uses_system_proxy or (self.app(ident) or {}).get("proxy_node")):
                            from .linux_runtime import stop as stop_sandboxed_app
                            stop_sandboxed_app(extra)
                        else:
                            stop_process(extra)
                    except Exception as exc:
                        remaining.append(extra)
                        if aux_error is None:
                            aux_error = exc
                if remaining:
                    aux_map[ident] = remaining
                else:
                    aux_map.pop(ident, None)
            owned = self.active.get(ident)
            if owned:
                process, resource = owned
                if sys.platform == "win32":
                    process.terminate()
                    process.wait(timeout=10)
                elif sys.platform == "linux" and (not self.uses_system_proxy or (self.app(ident) or {}).get("proxy_node")):
                    from .linux_runtime import stop as stop_sandboxed_app
                    stop_sandboxed_app(process)
                else:
                    stop_process(process)
                close_resource(resource)
                self.active.pop(ident, None)
            if aux_error is not None:
                raise aux_error

    def has_active_apps(self):
        """True while any instance this panel started is still running."""
        with self.lock:
            if any(process.poll() is None for process, _resource in self.active.values()):
                return True
            aux_map = getattr(self, '_aux_processes', None)
            return bool(aux_map and any(proc.poll() is None for procs in aux_map.values() for proc in procs))

    def stop(self):
        """Stop owned apps and restore desktop state before stopping the core."""
        cancelled = getattr(self, "_autostart_core_cancelled", None)
        if cancelled is not None:
            cancelled.set()
        with self.lock:
            self._proxy_watchdog_armed = False
            errors = []
            app_errors = []
            aux_map = getattr(self, '_aux_processes', {})
            for ident in list(dict.fromkeys([*self.active, *aux_map])):
                try:
                    self.stop_app(ident)
                except Exception as exc:
                    errors.append(f'应用未能关闭：{exc}')
                    app_errors.append(exc)
            # App cleanup cannot prevent desktop restoration. A saved journal
            # can belong to a previous mode, so recover it unconditionally.
            from . import system_proxy
            proxy_failed = False
            try:
                system_proxy.restore(self.directory)
                self._restore_pending = False
            except Exception as exc:
                proxy_failed = self._restore_pending = True
                self._restore_retry_at = time.monotonic() + 2
                errors.append(f'原系统代理未能恢复，记录已保留，请点击停止重试：{exc}')
            if sys.platform == 'win32':
                try:
                    from .windows_gemini_native_proxy import recover_pending
                    recover_pending()
                except Exception as exc:
                    proxy_failed = self._restore_pending = True
                    self._restore_retry_at = time.monotonic() + 2
                    errors.append(f'Gemini 原代理偏好尚未恢复，记录已保留：{exc}')
            if not proxy_failed and self._proxy_watchdog is not None:
                try:
                    self._proxy_watchdog.close()
                    self._proxy_watchdog = None
                except Exception as exc:
                    errors.append(f'独立恢复进程尚未退出：{exc}')
            try:
                self._release_legacy_tun()
            except Exception as exc:
                errors.append(str(exc))
            keep_app_protection = bool(app_errors) and (not self.uses_system_proxy or bool(self._node_ports))
            if sys.platform == "win32" and self._windows_backend is not None and not keep_app_protection:
                try:
                    self._windows_backend.stop()
                    self._windows_paths = []
                except Exception as exc:
                    errors.append(f'Windows 应用代理未能停止：{exc}')
            # If restoration failed while the core is still healthy, retain
            # it rather than deliberately turning the desktop proxy into a
            # dead port. The panel stays usable and the watcher retries.
            if self.core and not keep_app_protection and (not proxy_failed or self.core.poll() is not None):
                try:
                    stop_process(self.core)
                    self.core = None
                except Exception as exc:
                    errors.append(f'代理核心未能停止：{exc}')
            if self.core is None:
                self._speedtest_port = None
                self._speedtest_auth = None
                self._node_ports = {}
                try:
                    close_resource(self._core_job)
                    self._core_job = None
                    if self.core_log:
                        self.core_log.close()
                        self.core_log = None
                except Exception as exc:
                    errors.append(f'核心资源未能释放：{exc}')
            self._global_fault = bool(errors)
            if errors:
                self.error = '；'.join(errors)
                if keep_app_protection and not proxy_failed and len(errors) == len(app_errors):
                    raise app_errors[0]
                raise ValueError(self.error)

    def begin_quit(self):
        """Stop safely before preventing new launches; failures keep the panel usable."""
        cancelled = getattr(self, "_autostart_core_cancelled", None)
        if cancelled is not None:
            cancelled.set()
        with self.lock:
            self.stop()
            self.quitting = True

    def _watch(self):
        last_tick = None
        last_backend_check = None
        resume_grace_until = 0.0
        timeout_streak = 0
        while not self.closed.wait(0.5):
            now = time.monotonic()
            if last_tick is not None and now - last_tick > 5.0:
                # Monotonic jump across system sleep/hibernate or severe stall:
                # allow a short wake-up grace window before treating timeouts as faults.
                resume_grace_until = max(resume_grace_until, now + 8.0)
                timeout_streak = 0
            last_tick = now
            with self.lock:
                if (self.core and self.core.poll() is None and self.uses_system_proxy
                        and not self._restore_pending and not self._proxy_watchdog_healthy()):
                    self._global_fault = True
                    try:
                        self.stop()
                        self.error = '系统代理独立恢复进程未就绪，原系统代理已恢复。'
                    except Exception as exc:
                        self.error = f'系统代理独立恢复进程未就绪；恢复尚未完成：{exc}'
                if self.core and self.core.poll() is not None:
                    try:
                        self.stop()
                        self.error = '代理核心已退出，原系统代理已恢复；本工具启动的应用已关闭。'
                    except Exception as exc:
                        self.error = f'代理核心已退出；网络或应用恢复尚未完成：{exc}'
                if self._restore_pending and time.monotonic() >= self._restore_retry_at:
                    try:
                        self.stop()
                    except Exception:
                        pass  # stop() retains the journal and its precise error.
                if sys.platform == "win32" and self._windows_paths and self.core:
                    due = (
                        last_backend_check is None
                        or timeout_streak > 0
                        or (now < resume_grace_until and now - last_backend_check >= 1.0)
                        or now - last_backend_check >= 2.0
                    )
                    if due:
                        try:
                            status = self.windows_backend().snapshot()
                            post_now = time.monotonic()
                            if post_now - now > 5.0:
                                resume_grace_until = max(resume_grace_until, post_now + 8.0)
                                timeout_streak = 0
                            last_tick = post_now
                            last_backend_check = post_now
                            if status.get("state") in {"running", "active"}:
                                timeout_streak = 0
                            elif status.get("code") == "request_timeout":
                                if post_now < resume_grace_until:
                                    timeout_streak = 0
                                else:
                                    timeout_streak += 1
                                    if timeout_streak >= 3:
                                        timeout_streak = 0
                                        self.error = "Windows 应用代理后端连续超时，正在关闭此面板启动的应用。"
                                        self.stop()
                            else:
                                timeout_streak = 0
                                self.error = "Windows 应用代理后端异常，正在关闭此面板启动的应用。"
                                self.stop()
                        except Exception as exc:
                            post_now = time.monotonic()
                            if post_now - now > 5.0:
                                resume_grace_until = max(resume_grace_until, post_now + 8.0)
                                timeout_streak = 0
                            last_tick = post_now
                            last_backend_check = post_now
                            if getattr(exc, "code", None) == "request_timeout":
                                if post_now < resume_grace_until:
                                    timeout_streak = 0
                                else:
                                    timeout_streak += 1
                                    if timeout_streak >= 3:
                                        timeout_streak = 0
                                        self.error = "Windows 代理服务状态读取连续超时，正在关闭此面板启动的应用。"
                                        try:
                                            self.stop()
                                        except Exception:
                                            traceback.print_exc()
                            else:
                                timeout_streak = 0
                                self.error = "Windows 代理服务状态读取或故障清理失败，正在关闭此面板启动的应用。"
                                try:
                                    self.stop()
                                except Exception:
                                    traceback.print_exc()
                else:
                    last_backend_check = None
                    timeout_streak = 0
                aux_map = getattr(self, '_aux_processes', None)
                if aux_map:
                    for ident in list(aux_map):
                        live = [proc for proc in aux_map[ident] if proc.poll() is None]
                        if live:
                            aux_map[ident] = live
                        else:
                            aux_map.pop(ident, None)
                for ident, (process, resource) in list(self.active.items()):
                    if process.poll() is not None:
                        live_aux = aux_map.get(ident) if aux_map else None
                        if live_aux:
                            promoted = live_aux.pop(0)
                            if not live_aux:
                                aux_map.pop(ident, None)
                            self.active[ident] = (promoted, resource)
                            continue
                        try:
                            close_resource(resource)
                        except Exception as exc:
                            self.error = f'应用已退出，保护规则尚待回收，请点击停止重试：{exc}'
                            self._global_fault = True
                            continue
                        self.active.pop(ident, None)

    def close(self, *, restore_global=True):
        cancelled = getattr(self, "_autostart_core_cancelled", None)
        if cancelled is not None:
            cancelled.set()
        self.stop()
        self.closed.set()
        self.launch_owner.shutdown(wait=True)
