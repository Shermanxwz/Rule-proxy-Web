"""Regressions for sleep/wake resilience, broker throttling, hosted promotion, alerts, and multi-window web apps."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import ctypes
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import urllib.error
import urllib.request

from ruleproxy import launcher, manager as manager_module, server, shortcut_launcher
from ruleproxy import windows_proxy_client as client
from ruleproxy import windows_proxy_policy as policy
from ruleproxy import windows_proxy_service as service
from ruleproxy.manager import Manager
from ruleproxy.panel_client import PanelError, panel_state
from ruleproxy.windows_proxy_runtime import Runtime
import test_windows_proxy_service as broker_fixtures


OWNER_SID = "S-1-5-21-1-2-3-1001"
APP_ID = "a" * 32


class StepClock:
    def __init__(self, initial: float = 100.0):
        self.now = initial

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class Function:
    def __init__(self, callback):
        self.callback = callback

    def __call__(self, *args):
        return self.callback(*args)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_until(predicate, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


class SleepWakeAndThrottleTests(unittest.TestCase):
    def test_advance_active_elapsed_clamps_sleep_jumps_and_preserves_normal_steps(self):
        elapsed, last = service._advance_active_elapsed(0.0, 100.0, 100.2)
        self.assertAlmostEqual(elapsed, 0.2)
        self.assertEqual(last, 100.2)
        # Simulated 30-minute S3 sleep jump clamps to max_step (0.5s).
        elapsed, last = service._advance_active_elapsed(elapsed, last, 1900.2)
        self.assertAlmostEqual(elapsed, 0.7)
        self.assertEqual(last, 1900.2)
        # Negative clock delta never reduces elapsed time.
        elapsed, last = service._advance_active_elapsed(elapsed, last, 1899.0)
        self.assertAlmostEqual(elapsed, 0.7)
        self.assertEqual(last, 1899.0)

    def test_pipe_operation_survives_sleep_jump_and_still_times_out_when_stuck(self):
        clock = StepClock(1000.0)
        wait_results = [258, 0]

        def fake_wait(_event, _ms):
            result = wait_results.pop(0)
            clock.now += 1800.0 if result == 258 else 0.05
            return result

        def fake_overlapped(_handle, _ov, count_ptr, _wait):
            count_ptr._obj.value = 12
            return True

        api = service.PipeAPI.__new__(service.PipeAPI)
        api.kernel = SimpleNamespace(
            CreateEventW=Function(lambda *_args: 77),
            CloseHandle=Function(lambda *_args: True),
            ReadFile=Function(lambda *_args: False),
            WaitForSingleObject=Function(fake_wait),
            CancelIoEx=Function(lambda *_args: True),
            GetOverlappedResult=Function(fake_overlapped),
        )
        with patch.object(service, "time", clock), patch.object(ctypes, "get_last_error", lambda: 997, create=True):
            count = api.operation(10, "read", buffer=ctypes.create_string_buffer(32), timeout=5)
        self.assertEqual(count, 12)

        # Now confirm a genuinely stuck pipe still cancels I/O and raises request_timeout.
        cancelled = []

        def stuck_wait(_event, _ms):
            clock.now += 0.2
            return 258

        api.kernel.WaitForSingleObject = Function(stuck_wait)
        api.kernel.CancelIoEx = Function(lambda handle, _ov: cancelled.append(handle) or True)
        with patch.object(service, "time", clock), patch.object(ctypes, "get_last_error", lambda: 997, create=True):
            with self.assertRaises(policy.ProxyError) as failure:
                api.operation(10, "read", buffer=ctypes.create_string_buffer(32), timeout=0.5)
        self.assertEqual(failure.exception.code, "request_timeout")
        self.assertEqual(cancelled, [10])

    def test_service_control_set_running_survives_sleep_jump(self):
        clock = StepClock(500.0)
        states = [{"state": 1}, {"state": 2}, {"state": 4}]
        sleep_calls = 0

        def fake_sleep(seconds):
            nonlocal sleep_calls
            sleep_calls += 1
            # First sleep crosses a 40-minute suspend/resume jump.
            clock.now += 2400.0 if sleep_calls == 1 else seconds

        clock.sleep = fake_sleep
        control = service.ServiceControl.__new__(service.ServiceControl)
        control.api = SimpleNamespace(
            StartServiceW=Function(lambda *_args: True),
            CloseServiceHandle=Function(lambda *_args: True),
        )
        control._open = Mock(return_value=99)
        control.status = Mock(side_effect=lambda *_args: states.pop(0) if len(states) > 1 else states[0])
        with patch.object(service, "time", clock):
            result = control.set_running(True, timeout=2)
        self.assertEqual(result["state"], 4)

    def test_client_open_pipe_survives_sleep_jump_without_premature_timeout(self):
        clock = StepClock(200.0)
        attempts = [0]

        def fake_wait(_name, _ms):
            attempts[0] += 1
            if attempts[0] == 1:
                clock.now += 3600.0  # Simulate 1-hour sleep across first wait.
                return False
            clock.now += 0.05
            return True

        api = SimpleNamespace(
            kernel=SimpleNamespace(
                WaitNamedPipeW=Function(fake_wait),
                CreateFileW=Function(lambda *_args: 0x1234),
            )
        )
        connection = client.Client(policy.pipe_name(OWNER_SID))
        with patch.object(client, "time", clock), \
                patch.object(service, "ServiceControl") as control, \
                patch.object(ctypes, "get_last_error", lambda: 231, create=True):
            control.return_value.status.return_value = {"state": 4}
            handle = connection._open_pipe(api, timeout=5)
        self.assertEqual(handle, 0x1234)
        self.assertEqual(attempts[0], 2)

    def test_client_request_retries_read_only_transient_errors_with_fresh_request_id(self):
        clock = StepClock(10.0)
        sleeps = []
        clock.sleep = lambda seconds: sleeps.append(seconds)
        broken = OSError("broken pipe")
        broken.winerror = 109
        seen_ids = []

        def fake_once(_api, _svc, operation, request_id, _raw):
            seen_ids.append(request_id)
            if len(seen_ids) == 1:
                raise policy.ProxyError("request_timeout", "sleep timeout")
            if len(seen_ids) == 2:
                raise broken
            return {"state": "running", "op": operation}

        fake_api = SimpleNamespace(kernel=SimpleNamespace(
            WaitNamedPipeW=Function(lambda *a: True),
            CreateFileW=Function(lambda *a: 1),
            SetNamedPipeHandleState=Function(lambda *a: True),
            GetNamedPipeServerProcessId=Function(lambda *a: True),
        ))
        connection = client.Client(policy.pipe_name(OWNER_SID))
        with patch.object(client, "os", SimpleNamespace(name="nt", getpid=lambda: 123)), \
                patch.object(client, "time", clock), \
                patch.object(service, "PipeAPI", return_value=fake_api) as factory, \
                patch.object(connection, "_request_once", side_effect=fake_once):
            for op in ("status", "global_status"):
                seen_ids.clear()
                sleeps.clear()
                result = connection.request(op)
                self.assertEqual(result, {"state": "running", "op": op})
                self.assertEqual(len(seen_ids), 3)
                self.assertEqual(len(set(seen_ids)), 3)
                self.assertEqual(sleeps, [0.25, 0.5])
        self.assertEqual(factory.call_count, 2)

    def test_client_request_never_retries_mutations_or_non_transient_errors(self):
        clock = StepClock(10.0)
        sleeps = []
        clock.sleep = lambda seconds: sleeps.append(seconds)
        fake_api = SimpleNamespace(kernel=SimpleNamespace(
            WaitNamedPipeW=Function(lambda *a: True),
            CreateFileW=Function(lambda *a: 1),
            SetNamedPipeHandleState=Function(lambda *a: True),
            GetNamedPipeServerProcessId=Function(lambda *a: True),
        ))
        connection = client.Client(policy.pipe_name(OWNER_SID))
        with patch.object(client, "os", SimpleNamespace(name="nt", getpid=lambda: 123)), \
                patch.object(client, "time", clock), \
                patch.object(service, "PipeAPI", return_value=fake_api):
            with patch.object(connection, "_request_once",
                              side_effect=policy.ProxyError("request_timeout", "timeout")) as once:
                with self.assertRaises(policy.ProxyError):
                    connection.request("apply", paths=[r"C:\Apps\A.exe"], proxy_port=10809, mihomo_pid=456, generation=1)
                self.assertEqual(once.call_count, 1)
            for code in ("access_denied", "backend_unavailable"):
                with patch.object(connection, "_request_once", side_effect=policy.ProxyError(code, "hard")) as once:
                    with self.assertRaises(policy.ProxyError):
                        connection.request("status")
                    self.assertEqual(once.call_count, 1)
        self.assertEqual(sleeps, [])

    def test_broker_check_lease_throttles_ipc_refresh_and_status_reuses_recent_refresh(self):
        fixture = broker_fixtures.BrokerTests("setUp")
        fixture.setUp()
        self.addCleanup(fixture.temp.cleanup)
        main = r"c:\apps\main.exe"
        fixture.handle(paths=[main])
        guard = Mock()
        guard.status.return_value = {"supported": True, "active": True}
        guard.purge.return_value = {"active": False}
        fixture.broker.app_guard_gate, fixture.broker.app_guard_intent = guard, True
        tracker = Mock(records=(), waiting_restart_count=0)
        fixture.broker.local_ipc_factory = Mock(return_value=tracker)
        fixture.broker._verify_ipc_base = Mock()

        clock = StepClock(100.0)
        with patch.object(service, "time", clock):
            clock.time_ns = time.time_ns
            fixture.handle("local_ipc", groups=[[main]])
            self.assertEqual(tracker.refresh.call_count, 1)
            # Skipping IPC refresh on non-refresh ticks does not touch tracker.
            fixture.broker.check_lease(refresh_ipc=False)
            self.assertEqual(tracker.refresh.call_count, 1)
            # Read-only status within 2s reuses the recent refresh.
            clock.now += 0.5
            fixture.handle("status")
            self.assertEqual(tracker.refresh.call_count, 1)
            # After 2.0s, status refreshes again.
            clock.now += 2.0
            fixture.handle("status")
            self.assertEqual(tracker.refresh.call_count, 2)
            # Direct check_lease() defaults to refresh_ipc=True.
            fixture.broker.check_lease()
            self.assertEqual(tracker.refresh.call_count, 3)
            # Even with refresh_ipc=False, process death closes IPC immediately.
            fixture.broker.core.live = False
            fixture.broker.check_lease(refresh_ipc=False)
            tracker.close.assert_called_once()


class WatcherResilienceTests(unittest.TestCase):
    def _make_manager(self, ticks: int, clock: StepClock):
        class TickLimiter:
            def __init__(self, limit: int):
                self.limit = limit
                self.calls = 0

            def wait(self, _timeout):
                self.calls += 1
                if self.calls > self.limit:
                    return True
                clock.now += 0.5
                return False

        mgr = Manager.__new__(Manager)
        mgr.lock = threading.RLock()
        mgr.closed = TickLimiter(ticks)
        mgr.directory = Path("unused")
        mgr.settings = {"capture_mode": "applications", "apps": []}
        mgr.active = {}
        mgr._aux_processes = {}
        mgr.core = Mock(pid=102, poll=Mock(return_value=None))
        mgr.core_log = mgr._core_job = None
        mgr._proxy_watchdog = None
        mgr._proxy_watchdog_armed = False
        mgr._restore_pending = False
        mgr._restore_retry_at = 0.0
        mgr._windows_backend = Mock()
        mgr._windows_paths = [r"C:\Apps\chrome.exe"]
        mgr._global_fault = False
        mgr.error = ""
        mgr.stop = Mock()
        return mgr

    def test_watch_ignores_request_timeout_during_resume_grace_window(self):
        clock = StepClock(100.0)
        mgr = self._make_manager(4, clock)
        call_num = [0]

        def snapshot():
            call_num[0] += 1
            if call_num[0] == 1:
                return {"state": "running"}
            if call_num[0] == 2:
                return {"state": "failed", "code": "request_timeout"}
            return {"state": "running"}

        orig_wait = mgr.closed.wait

        def wait_with_sleep(timeout):
            result = orig_wait(timeout)
            if not result and mgr.closed.calls == 2:
                clock.now += 600.0  # Simulate 10-minute S3 sleep before tick 2.
            return result

        mgr.closed.wait = wait_with_sleep
        mgr._windows_backend.snapshot.side_effect = snapshot
        with patch.object(sys, "platform", "win32"), patch.object(manager_module, "time", clock):
            mgr._watch()
        mgr.stop.assert_not_called()

    def test_watch_ignores_sleep_jump_inside_snapshot_call(self):
        clock = StepClock(100.0)
        mgr = self._make_manager(2, clock)

        def snapshot():
            clock.now += 900.0  # System slept while waiting on pipe response.
            return {"state": "failed", "code": "request_timeout"}

        mgr._windows_backend.snapshot.side_effect = snapshot
        with patch.object(sys, "platform", "win32"), patch.object(manager_module, "time", clock):
            mgr._watch()
        mgr.stop.assert_not_called()

    def test_watch_requires_three_consecutive_timeouts_and_resets_on_recovery(self):
        clock = StepClock(100.0)
        mgr = self._make_manager(5, clock)
        # 2 timeouts then recovery -> no stop.
        mgr._windows_backend.snapshot.side_effect = [
            {"state": "failed", "code": "request_timeout"},
            {"state": "failed", "code": "request_timeout"},
            {"state": "running"},
            {"state": "running"},
        ]
        with patch.object(sys, "platform", "win32"), patch.object(manager_module, "time", clock):
            mgr._watch()
        mgr.stop.assert_not_called()

        # 3 consecutive timeouts -> fail closed with retain_app_guard=True.
        clock2 = StepClock(200.0)
        mgr2 = self._make_manager(3, clock2)
        mgr2._windows_backend.snapshot.side_effect = [
            {"state": "failed", "code": "request_timeout"},
            {"state": "failed", "code": "request_timeout"},
            {"state": "failed", "code": "request_timeout"},
        ]
        with patch.object(sys, "platform", "win32"), patch.object(manager_module, "time", clock2):
            mgr2._watch()
        mgr2.stop.assert_called_once_with(retain_app_guard=True)
        self.assertIn("连续超时", mgr2.error)

    def test_watch_reaps_dead_aux_and_promotes_live_aux_when_primary_exits(self):
        clock = StepClock(100.0)
        mgr = self._make_manager(1, clock)
        mgr._windows_paths = []
        primary = Mock(pid=10, poll=Mock(return_value=0))
        dead_aux = Mock(pid=11, poll=Mock(return_value=0))
        live_aux = Mock(pid=12, poll=Mock(return_value=None))
        resource = Mock()
        mgr.active["app1"] = (primary, resource)
        mgr._aux_processes["app1"] = [dead_aux, live_aux]
        with patch.object(manager_module, "time", clock):
            mgr._watch()
        self.assertIs(mgr.active["app1"][0], live_aux)
        self.assertIs(mgr.active["app1"][1], resource)
        self.assertNotIn("app1", mgr._aux_processes)
        resource.close.assert_not_called()


class HostedPromotionAndAlertTests(unittest.TestCase):
    def test_promote_endpoint_makes_hosted_panel_resident_and_rejects_extra_fields(self):
        class TrackedManager:
            token = "promote-token"

            def __init__(self, *_args, **_kwargs):
                self.launched = []
                self.running = False
                self.released = threading.Event()
                self.close_calls = []
                self.error = ""
                self._global_fault = False

            def app(self, ident):
                return {"id": ident} if ident == "abc" else None

            def start(self):
                self.running = True

            def launch(self, ident):
                self.launched.append(ident)
                return {"pid": 1, "adapter": "chromium", "detail": "ok"}

            def has_active_apps(self):
                return bool(self.launched) and not self.released.is_set()

            def state(self, refresh_apps=False):
                return {"token": self.token, "version": "test", "running": self.running, "apps": []}

            def begin_quit(self):
                self.released.set()
                self.running = False

            def close(self, *, restore_global=True):
                self.close_calls.append(restore_global)

        port = free_port()
        manager_instance = TrackedManager()
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            out = io.StringIO()
            with patch("ruleproxy.manager.Manager", return_value=manager_instance), \
                    patch.object(shortcut_launcher, "PANEL_IDLE_SECONDS", 0.2), \
                    patch.object(shortcut_launcher, "_stop_on_signal"), \
                    patch.object(shortcut_launcher, "_notify"), \
                    redirect_stderr(err), redirect_stdout(out):
                result = {}
                thread = threading.Thread(
                    target=lambda: result.setdefault(
                        "code",
                        shortcut_launcher.run("abc", state_dir=Path(tmp), panel_port=port, mixed_port=10809, controller_port=19097),
                    ),
                    daemon=True,
                )
                thread.start()
                self.assertTrue(wait_until(lambda: manager_instance.launched == ["abc"]))
                state = panel_state(port)
                self.assertTrue(state["hosted"])

                # Reject unknown fields on /api/promote.
                bad = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/promote", data=b'{"extra":1}', method="POST",
                    headers={"Content-Type": "application/json", "X-RuleProxy-Token": TrackedManager.token},
                )
                with self.assertRaises(urllib.error.HTTPError) as http_err:
                    urllib.request.urlopen(bad, timeout=5)
                self.assertEqual(http_err.exception.code, 400)

                # Promote via _open_running_panel (simulating login autostart winning late).
                args = SimpleNamespace(port=port, start_core=False, no_browser=True)
                self.assertTrue(server._open_running_panel(args, f"http://127.0.0.1:{port}", state))
                after = panel_state(port)
                self.assertFalse(after["hosted"])

                # Release all apps and wait past PANEL_IDLE_SECONDS: promoted panel must stay alive!
                manager_instance.released.set()
                time.sleep(0.8)
                self.assertTrue(thread.is_alive())

                # Explicit quit ends it cleanly with restore_global=True.
                quit_req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/quit", data=b"{}", method="POST",
                    headers={"Content-Type": "application/json", "X-RuleProxy-Token": TrackedManager.token},
                )
                with urllib.request.urlopen(quit_req, timeout=5) as resp:
                    self.assertEqual(json.load(resp), {"quitting": True})
                thread.join(10)
                self.assertFalse(thread.is_alive())
                self.assertEqual(result["code"], 0)
                self.assertEqual(manager_instance.close_calls, [True])

    def test_open_running_panel_returns_false_when_hosted_panel_disappears_during_promotion(self):
        args = SimpleNamespace(port=8879, start_core=False, no_browser=True)
        with patch.object(server, "post", side_effect=PanelError("gone")), \
                patch.object(server, "panel_state", return_value=None):
            self.assertFalse(server._open_running_panel(args, "http://127.0.0.1:8879", {"hosted": True, "token": "t"}))

    def test_clean_idle_exit_revokes_guard_while_fault_idle_exit_retains_guard(self):
        for label, fault, error_text, expected_restore in (
            ("clean_idle", False, "", True),
            ("fault_flag", True, "", False),
            ("error_text", False, "backend failed", False),
        ):
            with self.subTest(label=label):
                close_args = []

                class IdleManager:
                    token = "idle-token"

                    def __init__(self, *_a, **_kw):
                        self._global_fault = fault
                        self.error = error_text

                    def app(self, ident):
                        return {"id": ident}

                    def start(self):
                        pass

                    def launch(self, _ident):
                        return {"pid": 1, "adapter": "chromium", "detail": "ok"}

                    def has_active_apps(self):
                        return False

                    def state(self, refresh_apps=False):
                        return {"token": self.token, "running": True, "apps": []}

                    def close(self, *, restore_global=True):
                        close_args.append(restore_global)

                port = free_port()
                with tempfile.TemporaryDirectory() as tmp, \
                        patch("ruleproxy.manager.Manager", IdleManager), \
                        patch.object(shortcut_launcher, "PANEL_IDLE_SECONDS", 0.1), \
                        patch.object(shortcut_launcher, "_stop_on_signal"), \
                        patch.object(shortcut_launcher, "_notify"):
                    code = shortcut_launcher.run(
                        "abc", state_dir=Path(tmp), panel_port=port, mixed_port=10809, controller_port=19097
                    )
                self.assertEqual(code, 0)
                self.assertEqual(close_args, [expected_restore])

    def test_windows_shortcut_alert_only_when_windowless_and_interactive_without_subprocesses(self):
        err = io.StringIO()
        with patch.object(sys, "platform", "win32"), redirect_stderr(err), \
                patch.object(shortcut_launcher, "_windows_alert") as alert, \
                patch.object(shortcut_launcher.shutil, "which") as which, \
                patch.object(shortcut_launcher.subprocess, "run") as subrun:
            # Default show_dialog=False never shows dialog.
            self.assertEqual(shortcut_launcher._report("hidden error"), 1)
            alert.assert_not_called()
            # Windowless shortcut sets show_dialog=True -> calls native _windows_alert.
            self.assertEqual(shortcut_launcher._report("visible error", show_dialog=True), 1)
            alert.assert_called_once_with("RuleProxy 无法启动应用", "visible error")
            which.assert_not_called()
            subrun.assert_not_called()
        # Non-interactive desktop suppresses MessageBoxTimeoutW safely.
        with patch.object(shortcut_launcher, "_windows_interactive_desktop", return_value=False):
            self.assertFalse(shortcut_launcher._windows_alert("title", "msg"))


class MultiWindowWebAppTests(unittest.TestCase):
    def _windows_pwa(self, exe: Path, *, original: bool) -> dict:
        return {
            "id": "codex-pwa",
            "label": "Codex Web",
            "path": str(exe),
            "adapter": "chromium",
            "args": [],
            "enabled": True,
            "use_original_data": original,
            "source": "windows-web-app",
            "category": "web-app",
            "launchable": True,
            "web_app": {
                "browser": "chrome",
                "profile_directory": "Profile 1",
                "app_id": APP_ID,
                "start_url": "https://codex.example.test/app",
                "launch_mode": "isolated_url",
            },
        }

    def test_prepare_app_new_window_flags_for_original_isolated_and_ordinary_chromium(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "chrome.exe"
            exe.write_bytes(b"not-console")
            exe.chmod(0o755)
            profiles = Path(tmp) / "profiles"
            with patch.object(sys, "platform", "win32"), \
                    patch("ruleproxy.windows_web_apps.original_profile_directory", return_value=Path(tmp)):
                orig_app = self._windows_pwa(exe, original=True)
                first_cmd, _, _ = launcher.prepare_app(orig_app, 10809, profiles, transparent=True, native_proxy=True)
                self.assertIn("--profile-directory=Profile 1", first_cmd)
                self.assertIn("--app-id=" + APP_ID, first_cmd)
                self.assertNotIn("--new-window", first_cmd)

                second_cmd, _, _ = launcher.prepare_app(
                    orig_app, 10809, profiles, transparent=True, native_proxy=True, new_window=True
                )
                self.assertIn("--profile-directory=Profile 1", second_cmd)
                self.assertIn("--new-window", second_cmd)
                self.assertIn("--app=https://codex.example.test/app", second_cmd)
                self.assertNotIn("--app-id=" + APP_ID, second_cmd)

                iso_app = self._windows_pwa(exe, original=False)
                iso_first, _, _ = launcher.prepare_app(iso_app, 10809, profiles, transparent=True, native_proxy=True)
                self.assertIn("--app=https://codex.example.test/app", iso_first)
                self.assertIn("--restore-last-session", iso_first)
                self.assertNotIn("--new-window", iso_first)

                iso_second, _, _ = launcher.prepare_app(
                    iso_app, 10809, profiles, transparent=True, native_proxy=True, new_window=True
                )
                self.assertIn("--new-window", iso_second)
                self.assertIn("--app=https://codex.example.test/app", iso_second)
                self.assertNotIn("--restore-last-session", iso_second)

                plain = {"id": "chrome", "label": "Chrome", "path": str(exe), "adapter": "chromium", "args": []}
                plain_second, _, _ = launcher.prepare_app(
                    plain, 10809, profiles, transparent=True, native_proxy=True, new_window=True
                )
                self.assertIn("--new-window", plain_second)
                self.assertNotIn("--restore-last-session", plain_second)

    def test_windows_web_app_relaunch_and_new_window_track_aux_and_stop_all(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "chrome.exe"
            exe.write_bytes(b"not-console")
            exe.chmod(0o755)
            state_dir = Path(tmp) / "state"
            app = self._windows_pwa(exe, original=True)
            mgr = Manager.__new__(Manager)
            mgr.lock = threading.RLock()
            mgr.quitting = False
            mgr.closed = threading.Event()
            mgr.directory = state_dir
            mgr.mixed_port = 10809
            mgr.settings = {"capture_mode": "applications", "windows_app_guard": False, "apps": [app]}
            mgr.active = {}
            mgr._aux_processes = {}
            mgr._antigravity_recovery = {}
            mgr._profile_preparing = set()
            mgr._restore_pending = False
            mgr._global_fault = False
            mgr._proxy_watchdog = None
            mgr._proxy_watchdog_armed = False
            mgr.core = Mock(pid=500, poll=Mock(return_value=None))
            mgr.error = ""
            mgr._windows_paths = [str(exe)]
            mgr._sync_windows_policy = Mock()
            mgr.protection = Mock(return_value={"supported": True})

            p1 = Mock(pid=1001, poll=Mock(return_value=None))
            p2 = Mock(pid=1002, poll=Mock(return_value=None))
            p3 = Mock(pid=1003, poll=Mock(return_value=None))
            launched_cmds = []

            def fake_win_launch(command, _env, native_proxy_port=None):
                launched_cmds.append(list(command))
                return [p1, p2, p3][len(launched_cmds) - 1]

            with patch.object(sys, "platform", "win32"), \
                    patch("ruleproxy.windows_web_apps.original_profile_directory", return_value=Path(tmp)), \
                    patch.dict(sys.modules, {
                        "ruleproxy.windows_app_process": SimpleNamespace(launch=fake_win_launch),
                        "ruleproxy.windows_gemini_native_proxy": SimpleNamespace(prepare=Mock(return_value=None)),
                    }):
                # First launch -> primary process with --app-id.
                r1 = mgr.launch("codex-pwa")
                self.assertEqual(r1["pid"], 1001)
                self.assertNotIn("new_window", r1)
                self.assertIn("--app-id=" + APP_ID, launched_cmds[0])
                self.assertIs(mgr.active["codex-pwa"][0], p1)

                # Re-clicking taskbar shortcut while primary is still alive -> opens new window!
                r2 = mgr.launch("codex-pwa")
                self.assertEqual(r2["pid"], 1002)
                self.assertIs(r2["new_window"], True)
                self.assertIn("--new-window", launched_cmds[1])
                self.assertIn("--app=https://codex.example.test/app", launched_cmds[1])
                self.assertIs(mgr.active["codex-pwa"][0], p1)
                self.assertEqual(mgr._aux_processes["codex-pwa"], [p2])

                # Explicit new_window=True opens a 3rd window!
                r3 = mgr.launch("codex-pwa", new_window=True)
                self.assertEqual(r3["pid"], 1003)
                self.assertIs(r3["new_window"], True)
                self.assertEqual(mgr._aux_processes["codex-pwa"], [p2, p3])
                self.assertTrue(mgr.has_active_apps())

                # Stopping the app terminates primary AND all aux windows!
                mgr.stop_app("codex-pwa")
                p1.terminate.assert_called_once()
                p2.terminate.assert_called_once()
                p3.terminate.assert_called_once()
                self.assertEqual(mgr.active, {})
                self.assertEqual(mgr._aux_processes, {})

    def test_server_launch_endpoint_validates_new_window_payload(self):
        calls = []

        class StubManager:
            token = "tok"

            def launch(self, ident, **kwargs):
                calls.append((ident, kwargs))
                return {"pid": 77, "adapter": "chromium", "detail": "ok", **({"new_window": True} if kwargs.get("new_window") else {})}

            def state(self, refresh_apps=False):
                return {"token": self.token, "apps": []}

        srv = server.PanelServer(0, StubManager())
        self.addCleanup(srv.server_close)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        self.addCleanup(srv.shutdown)

        def post_launch(payload: dict):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/apps/abc/launch",
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json", "X-RuleProxy-Token": "tok"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.load(resp)

        self.assertEqual(post_launch({})[0], 200)
        self.assertEqual(post_launch({"new_window": False})[0], 200)
        status, body = post_launch({"new_window": True})
        self.assertEqual(status, 200)
        self.assertTrue(body["new_window"])
        self.assertEqual(calls, [("abc", {}), ("abc", {}), ("abc", {"new_window": True})])

        for bad in ({"new_window": "yes"}, {"new_window": 1}, {"extra": True}):
            with self.assertRaises(urllib.error.HTTPError) as http_err:
                post_launch(bad)
            self.assertEqual(http_err.exception.code, 400)

    def test_linux_web_app_isolated_and_global_relaunch_and_helper_allowlist(self):
        import io
        from types import SimpleNamespace
        from ruleproxy import linux_runtime, namespace_helper

        # 1. namespace_helper control loop executes ONLY exact allowed executable
        policy = {"command": ["/opt/google/chrome/chrome", "--app=https://a.invalid"], "env": {"NO_PROXY": ""}, "port": 10809, "control": True}
        stream_data = (
            json.dumps(policy) + "\n"
            + json.dumps({"action": "launch", "command": ["/bin/sh", "-c", "id"]}) + "\n"
            + json.dumps({"action": "launch", "command": ["/opt/google/chrome/chrome", "--new-window", "--app=https://a.invalid"]}) + "\n"
        ).encode("utf-8")
        spawned = []
        class FakeProc:
            def __init__(self, cmd, **kw):
                self.cmd = cmd
                self.kw = kw
                spawned.append(cmd)
            def poll(self):
                return None
            def wait(self):
                time.sleep(0.08)
                return 0
            def send_signal(self, sig):
                pass
        listener = Mock()
        listener.accept.side_effect = OSError("stop")
        with patch.object(namespace_helper.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(stream_data))), \
                patch.object(namespace_helper.socket, "if_nameindex", return_value=[(1, "lo")]), \
                patch.object(namespace_helper.socket, "socket", return_value=listener), \
                patch.object(namespace_helper.subprocess, "Popen", side_effect=FakeProc), \
                patch.object(namespace_helper.signal, "signal"), \
                patch("builtins.print"):
            self.assertEqual(namespace_helper.main(), 0)
        self.assertEqual(spawned, [
            ["/opt/google/chrome/chrome", "--app=https://a.invalid"],
            ["/opt/google/chrome/chrome", "--new-window", "--app=https://a.invalid"],
        ])

        # 2. Manager on Linux isolated mode delegates relaunch & new_window via resource.launch_extra
        from ruleproxy import manager as manager_mod
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mgr = manager_mod.Manager(Path(tmp.name), 8879)
        self.addCleanup(mgr.close)
        mgr.core = Mock(poll=Mock(return_value=None))
        mgr.compiled = "ok"
        app = {
            "id": "linux-pwa",
            "label": "Linux PWA",
            "path": "/opt/google/chrome/chrome",
            "adapter": "chromium",
            "args": [],
            "enabled": True,
            "use_original_data": False,
            "web_app": {
                "browser": "chrome",
                "profile_directory": "Default",
                "app_id": "a" * 32,
                "start_url": "https://example.invalid/app",
                "launch_mode": "isolated_url",
            },
        }
        mgr.settings["apps"] = [app]
        p1 = Mock(pid=2001, poll=Mock(return_value=None))
        extra_cmds = []
        res1 = Mock(failed_process=None, launch_extra=Mock(side_effect=lambda cmd: (extra_cmds.append(cmd), True)[1]), close=Mock())
        with patch.object(manager_mod.sys, "platform", "linux"), \
                patch.object(mgr, "protection", return_value={"supported": True, "detail": "ok"}), \
                patch.object(mgr, "_require_proxy_ready"), \
                patch.object(manager_mod, "prepare_app", side_effect=lambda a, port, prof, **kw: (
                    ["/opt/google/chrome/chrome", *(["--new-window"] if kw.get("new_window") else []), "--app=https://example.invalid/app"],
                    {}, "ok",
                )), \
                patch.object(linux_runtime, "downloads_folder", return_value=None), \
                patch.object(linux_runtime, "launch", return_value=(p1, res1)), \
                patch.object(linux_runtime, "stop"):
            r1 = mgr.launch("linux-pwa")
            self.assertEqual(r1["pid"], 2001)
            self.assertNotIn("new_window", r1)
            r2 = mgr.launch("linux-pwa")
            self.assertIs(r2["new_window"], True)
            r3 = mgr.launch("linux-pwa", new_window=True)
            self.assertIs(r3["new_window"], True)
            self.assertEqual(len(extra_cmds), 2)
            self.assertIn("--new-window", extra_cmds[0])
            mgr.stop_app("linux-pwa")
            mgr.core = None


if __name__ == "__main__":
    unittest.main()
