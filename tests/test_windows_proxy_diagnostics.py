"""Route assertions require independent, attributable evidence."""
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

from ruleproxy import windows_proxy_diagnostics as routes
from ruleproxy.windows_proxy_policy import ProxyError, decode_request


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.engine = {"engine_pid": 42, "running": True, "started": 101, "proxy_port": 10809,
                       "paths": [r"C:\Apps\Browser\Main.exe"], "dns_mode": "Direct"}
        self.processes = {
            101: {"path": self.engine["paths"][0], "created": 102},
            102: {"path": r"C:\Apps\Helper\child.exe", "created": 103, "parent": 101},
        }
        self.tcp = dict(network="tcp", pid=102, state=5, local="127.0.0.1", local_port=60000,
                        remote="127.0.0.1", remote_port=10809)
        self.item = {"metadata": {"network": "tcp", "sourceIP": "::ffff:127.0.0.1", "sourcePort": "60000",
                                  "destinationIP": "192.0.2.2", "destinationPort": 443},
                     "chains": ["node", "group"]}

    def report(self, *rows, items=None):
        payload = {"connections": [self.item] if items is None else items}
        return routes.correlate(list(rows) or [self.tcp], self.processes, payload, self.engine, "node")

    def test_only_unambiguous_live_sockets_and_exit_chains_can_confirm(self):
        for chain, state in [(["node", "group"], "proxied"), (["DIRECT"], "direct"),
                             (["REJECT"], "blocked"), (["REJECT-DROP"], "blocked"),
                             (["node", "PASS"], "unknown"), (["other"], "unknown"),
                             ([], "unknown"), ("node", "unknown")]:
            self.item["chains"] = chain
            result = self.report()
            self.assertEqual(result["state"], state)
            self.assertEqual(result["rows"][0]["depth"], 1)
        self.item["chains"] = ["node"]
        self.assertEqual(self.report(items=[])["state"], "unknown")
        self.assertEqual(self.report(items=[self.item, self.item])["state"], "unknown")
        self.assertEqual(self.report(self.tcp, self.tcp)["state"], "unknown")
        self.assertEqual(self.report(dict(self.tcp, state=3))["state"], "unknown")
        self.item["metadata"]["processPath"] = r"C:\Other.exe"
        self.assertEqual(self.report()["state"], "unknown")
        self.item["metadata"].pop("processPath")
        self.engine["running"] = False
        self.assertEqual(self.report()["state"], "unknown")
        self.processes[101]["created"] = 110
        self.assertEqual(self.report()["rows"], [])

    def test_redirect_requires_unique_join_not_matching_destination_alone(self):
        app = dict(self.tcp, remote="192.0.2.2", remote_port=443, local="192.0.2.1", local_port=40100)
        engine = dict(self.tcp, pid=42)
        self.engine.update(sample={"active": True}, redirects=[app])
        self.assertEqual(self.report(app)["state"], "unknown")
        self.assertEqual(self.report(app, engine)["state"], "proxied")
        self.engine["redirects"] = [app, app]
        self.assertEqual(self.report(app, engine)["state"], "unknown")
        self.engine.update(redirects=[app], engine_image=r"C:\Apps\Engine\ProxiFyre.exe")
        self.item["metadata"]["processPath"] = r"C:\Unknown\ProxiFyre.exe"
        self.assertEqual(self.report(app, engine)["state"], "unknown")
        self.item["metadata"]["processPath"] = self.engine["engine_image"]
        self.assertEqual(self.report(app, engine)["state"], "proxied")
        self.item["metadata"].pop("processPath")
        self.assertEqual(self.report(app, engine, dict(app, pid=99, local_port=40999))["state"], "unknown")
        self.engine["sample"]["active"] = False
        self.assertEqual(self.report(app, engine)["state"], "unknown")
        self.engine["excludes"] = [r"**\child.exe"]
        self.assertEqual(self.report(app, engine)["state"], "direct")
        self.engine["excludes"] = []
        dns = dict(app, remote_port=53)
        self.assertEqual(self.report(dns)["state"], "direct")
        self.engine["dns_mode"] = "Proxy"
        self.assertEqual(self.report(dns)["state"], "unknown")

    def test_compiled_full_path_exclusion_does_not_mark_similar_names_direct(self):
        app = dict(self.tcp, remote="192.0.2.2", remote_port=443, local="192.0.2.1", local_port=40100)
        self.engine["excludes"] = [r"C:*\Apps\Helper\Child.exe"]
        self.assertEqual(self.report(app)["state"], "direct")
        for other in (r"D:\Apps\Helper\Child.exe", r"C:\Apps\Helper\Child.exe.other.exe"):
            self.processes[102]["path"] = other
            self.assertEqual(self.report(app)["state"], "unknown")

    def test_tracking_versioned_entry_stays_inside_anchor_and_matches_exact_image(self):
        self.engine["patterns"] = [r"C:\Apps\Browser\app-*\Main.exe"]
        for entry, expected in [(r"C:\Apps\Browser\app-22.5\MAIN.exe", True),
                                (r"C:\Apps\Browser\app-22.5\sub\Main.exe", False),
                                (r"C:\Apps\Browser\app-22.5\Other.exe", False),
                                (r"C:\Apps\Other\app-22.5\Main.exe", False)]:
            self.processes[101]["path"] = entry
            with self.subTest(entry=entry):
                self.assertEqual(bool(self.report()["rows"]), expected)
        self.engine["patterns"] = [r"C:\Apps\Browser\**"]
        self.processes[101]["path"] = r"C:\Apps\BrowserOther\Main.exe"
        self.assertEqual(self.report()["rows"], [])

    def test_udp_port_and_anonymous_warning_are_not_process_attribution(self):
        udp = dict(network="udp", pid=102, local="0.0.0.0", local_port=60000)
        self.assertEqual(self.report(udp)["state"], "unknown")
        self.engine["blocked_ipv6"] = ["UDP"]
        result = self.report(udp)
        self.assertEqual(result["counts"], {"unknown": 1, "blocked": 1, "direct": 0, "proxied": 0})
        self.assertNotIn("pid", result["rows"][-1])
        self.assertEqual(result["rows"][0]["state"], "unknown")

    def test_warn_error_etw_degradation_and_snapshot_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "logs/logfile.txt"
            log.parent.mkdir()
            log.write_bytes(b"|ERROR|stale\n")
            cursor = routes.log_cursor(root)
            with log.open("a", encoding="utf-8") as stream:
                stream.write("""|WARN|INCLUDE_CHILDREN_MAY_BE_SHADOWED
|WARN|Process tree: ETW reports 4 lost events and 1 lost real-time buffers
|WARN|includeChildren is disabled for this run because process tracking could not start
|WARN|Blocking IPv6 TCP traffic for a matched process because IPv6 is disabled
|ERROR|private-text
Redirecting TCP: 192.0.2.1 : 1234 -> 192.0.2.2 : 80
Redirecting UDP6 2001:db8::1 : 60101 -> 2001:db8::2 : 7777
Redirecting DNS over UDP from local port 42000 to resolver via the DNS proxy
""")
            with patch.object(routes, "trace_session", return_value={"state": "missing"}):
                report = routes.engine_report(root, cursor, children=True)
                self.assertEqual(report["redirects"], [])
                report = routes.engine_report(root, cursor, children=True, deep=True)
            self.assertNotIn("private-text", str(report))
            self.assertEqual(report["blocked_ipv6"], ["TCP"])
            self.assertEqual(len(report["redirects"]), 3)
            for word in ("遮蔽", "丢失", "未启动", "错误"):
                self.assertIn(word, str(report["warnings"]))
            with patch.object(routes, "trace_session", return_value={"state": "running", "events_lost": 1}):
                current = routes.engine_report(root, routes.log_cursor(root), children=True)
            self.assertEqual(len(current["warnings"]), 1)
            self.assertIn("丢失", current["warnings"][0])

    def test_intentional_directory_fallback_is_distinct_from_lost_inheritance(self):
        for line, expected in [
            ("APP_MATCH_SHADOWED: earlier rule wins.", "overlap"),
            ("APP_MATCH_SHADOWED: includeChildren on this rule does not apply", "shadow"),
            ("INCLUDE_CHILDREN_MAY_BE_SHADOWED", "shadow"),
            ("INCLUDE_CHILDREN_IGNORED", "ignored"),
            ("INCLUDE_CHILDREN_RULE_DISABLED", "ignored"),
            ("INCLUDE_CHILDREN_BROAD_ROOT", "broad_root"),
            ("INCLUDE_CHILDREN_EXCLUSION_BREAKS_CHAIN", "chain_cut"),
            ("Process tree tracking failed to start", "etw_off"),
            ("Child-process inheritance skipped for PID 1234", "etw_limit"),
        ]:
            with self.subTest(line=line):
                self.assertEqual(routes.parse_log("|WARN|" + line)[0], {expected})

    def test_oversized_controller_snapshot_cannot_hide_a_duplicate_socket(self):
        payload = {"connections": [self.item] + [None] * 16383 + [self.item]}
        with patch.object(routes, "native_snapshot", return_value=([self.tcp], self.processes, [])):
            result = routes.panel_report(self.engine, "test", Mock(return_value=payload), "node")
        self.assertFalse(result["controller_available"])
        self.assertEqual(result["state"], "unknown")

    def test_missing_controller_cannot_prove_proxy(self):
        with patch.object(routes, "native_snapshot", return_value=([self.tcp], self.processes, [])):
            result = routes.panel_report(self.engine, "test", Mock(side_effect=OSError), "node")
        self.assertFalse(result["controller_available"])
        self.assertEqual(result["label"], "无法确认")
        self.assertTrue(result["warnings"])

    def test_empty_mihomo_snapshot_is_available_without_proving_a_proxy(self):
        totals = {"downloadTotal": 0, "uploadTotal": 1, "memory": 2}
        for payload, available in [({**totals, "connections": None}, True), ({"connections": []}, True),
                                   ({"connections": None}, False), (totals, False),
                                   ({**totals, "connections": None, "memory": False}, False), (None, False)]:
            with self.subTest(payload=payload), patch.object(
                    routes, "native_snapshot", return_value=([self.tcp], self.processes, [])):
                result = routes.panel_report(self.engine, "test", Mock(return_value=payload), "node")
                self.assertIs(result["controller_available"], available)
                self.assertEqual(result["counts"]["proxied"], 0)
                self.assertEqual(result["label"], "无法确认")

    def test_wire_requires_v2_and_explicit_confirmation(self):
        request = dict(client_pid=100, op="sample_start", schema_version=2, request_id="a"*32, confirmed=True)
        self.assertEqual(decode_request(json.dumps(request).encode()), request)
        for fields in (dict(confirmed=1), dict(confirmed=False), dict(logLevel="Debug"), dict(schema_version=1)):
            with self.assertRaises(ProxyError):
                decode_request(json.dumps({**request, **fields}).encode())

    @unittest.skipUnless(os.name == "nt", "requires native Windows connection tables")
    def test_real_udp_owner_snapshot(self):
        from ruleproxy.windows_proxy_client import current_user_sid
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            rows, processes, warnings = routes.native_snapshot(current_user_sid())
            self.assertIn(os.getpid(), processes, warnings)
            self.assertIn(os.getpid(), routes._parents())
            self.assertTrue(any(row["network"] == "udp" and row["local_port"] == udp.getsockname()[1]
                                and row["pid"] == os.getpid() for row in rows), warnings)
