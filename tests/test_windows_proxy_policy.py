import json
import unittest

from ruleproxy import windows_proxy_policy as policy


class PolicyTests(unittest.TestCase):
    def test_explicit_paths_and_loopback_only(self):
        value = policy.build_policy([r"C:\Apps\Tool.exe", r"c:\apps\tool.exe"], 10809)
        self.assertEqual(value["proxies"][0]["appNames"], [r"C:*\Apps\Tool.exe"])
        self.assertEqual(value["proxies"][0]["socks5ProxyEndpoint"], "127.0.0.1:10809")
        self.assertEqual(value["proxies"][0]["supportedProtocols"], ["TCP", "UDP"])
        self.assertIn(r"**\mihomo.exe", value["excludes"])
        self.assertEqual(value["dns"], {"mode": "Direct"})
        self.assertEqual(value["logLevel"], "Info")
        self.assertFalse(value["proxies"][0]["includeChildren"])

    def test_reject_ambiguous_or_sensitive_targets(self):
        for target in ("", "tool.exe", r"C:\Apps\*.exe", r"\\server\x.exe", r"C:\Apps\..\x.exe",
                       r"C:\Apps\svchost.exe", r"C:\Windows\System32\services.exe",
                       r"C:\Program Files\RuleProxy-Web\python\python.exe",
                       r"C:\Program Files\ProxiFyre\ProxiFyre.exe", r"C:\Apps\x.exe:evil.exe"):
            with self.subTest(target=target), self.assertRaises(policy.ProxyError):
                policy.build_policy([target], 10809)

    def test_native_curl_is_selectable(self):
        policy.build_policy([r"C:\Windows\System32\curl.exe"], 10809)

    def test_request_allowlist_and_duplicate_keys(self):
        base = {"schema_version": 1, "request_id": "a" * 32, "op": "status", "client_pid": 100}
        self.assertEqual(policy.decode_request(json.dumps(base).encode()), base)
        for value in ({**base, "command": "whoami"}, {**base, "op": "exec"}, {**base, "client_pid": True}):
            with self.assertRaises(policy.ProxyError):
                policy.decode_request(json.dumps(value).encode())
        with self.assertRaises(policy.ProxyError):
            policy.decode_request(b'{"op":"status","op":"stop"}')
        with self.assertRaises(policy.ProxyError):
            policy.decode_request(b"x" * (policy.MAX_MESSAGE + 1))

    def test_rule_order_scopes_and_controlled_version_root(self):
        main = r"C:\Program Files\Example\app-3.4\Editor.exe"
        helper = r"C:\Program Files\Example\helper.exe"
        plain = r"C:\Other\Browser\Viewer.exe"
        routing = {"scopes": {helper: "directory", main: "children", plain: "exact"},
                   "network": {"dns": {"mode": "Proxy", "serverOverride": "1.1.1.1:53"},
                               "excludes": ["RdpSync", "rdpsync.exe"], "ipv6": "dual"}}
        result = policy.build_policy([helper, plain, main], 18080, routing=routing)
        children, exact, directory = result["proxies"]
        self.assertEqual(children["appNames"], [r"C:\Program Files\Example\app-*\Editor.exe"])
        self.assertTrue(children["includeChildren"])
        self.assertEqual(exact["appNames"], [r"C:*\Other\Browser\Viewer.exe"])
        self.assertEqual(directory["appNames"], [r"C:\Program Files\Example\**"])
        self.assertFalse(directory["includeChildren"])
        self.assertEqual(result["dns"], {"mode": "Proxy", "proxyId": children["id"],
                                        "serverOverride": "1.1.1.1:53"})
        self.assertIn(r"**\rdpsync.exe", result["excludes"])
        self.assertTrue(all(r["supportedAddressFamilies"] == ["IPv4", "IPv6"] for r in result["proxies"]))
        again = policy.build_policy([main, plain, helper], 18080, routing=routing)
        self.assertEqual(policy.policy_identity(again), policy.policy_identity(result))
        again["proxies"].reverse()
        self.assertNotEqual(policy.policy_identity(again), policy.policy_identity(result))

    def test_no_unanchored_or_shell_takeover(self):
        for path in [r"C:\app.exe", r"C:\Users\Alice\app.exe", r"C:\Program Files\app.exe",
                     r"C:\Users\Alice\AppData\Local\Programs\app.exe", r"C:\Windows\System32\curl.exe",
                     r"C:\foo\Bar\..\app.exe", r"C:\foo\.\app.exe", r"C:\PROGRA~1\tools\app.exe",
                     r"C:\Program Files\Example.\app.exe", r"C:\Apps\Foo\aux\app.exe",
                     r"C:\Apps\Foo\\app.exe", r"?:\apps\ok\a.exe", r"C:\**\a.exe",
                     r"C:\Apps\Foo\.\a.exe", r"\\?\C:\Apps\Foo\a.exe", r"\\server\Share\App\a.exe",
                     *(r"C:\Program Files\Example" + "\\" + name for name in policy.SHELL_NAMES)]:
            for mode in ("children", "directory"):
                with self.subTest(path=path, mode=mode), self.assertRaises(policy.ProxyError):
                    policy.build_policy([path], 10809, routing={"scopes": {path: mode}})

    def test_fixed_path_and_exclusion_are_bound_to_one_drive_and_the_whole_name(self):
        for drive in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            folder = drive + r":\Apps\Tool"
            image = folder + r"\Tool.exe"
            other = image + ".other.exe"
            result = policy.build_policy([other], 10809, routing={"network": {"excludes": [image]}})
            self.assertIn(drive + r":*\Apps\Tool\Tool.exe", result["excludes"])
            self.assertEqual(result["proxies"][0]["appNames"], [drive + r":*\Apps\Tool\Tool.exe.other.exe"])
            with self.assertRaises(policy.ProxyError):
                policy.normalize_paths(result["proxies"][0]["appNames"])

    def test_exclusions_cannot_break_shell_or_override_selection(self):
        main = r"C:\Program Files\Example\editor.exe"
        for value in ("powershell", "CMD.EXE", r"C:\Shell\explorer.exe", "pwsh", "conhost.exe",
                      "svchost", "windowsterminal", "editor", main, "", "*", "**\\test.exe",
                      "foo/../bar.exe", "a.exe:stream", "bad\npath", None):
            with self.subTest(value=value), self.assertRaises(policy.ProxyError):
                policy.build_policy([main], 10809, routing={"network": {"excludes": [value]}})
        self.assertEqual(policy.normalize_excludes(["RdpSync", "rdpsync.exe"]), ["rdpsync.exe"])

    def test_dns_and_address_family_modes(self):
        main = r"C:\Program Files\Example\editor.exe"
        for mode, capable, expected in [("ipv4", True, ["IPv4"]), ("auto", False, ["IPv4"]),
                                        ("auto", True, ["IPv4", "IPv6"]), ("dual", False, ["IPv4", "IPv6"])]:
            value = policy.build_policy([main], 10809, routing={
                "network": {"ipv6": mode}, "ipv6_available": capable})
            self.assertEqual(value["proxies"][0]["supportedAddressFamilies"], expected)
            self.assertEqual(value["dns"], {"mode": "Direct"})
        for dns in ({"mode": "Direct", "serverOverride": "1.1.1.1"}, {"mode": "Proxy", "proxyId": "other"},
                    {"mode": "unknown"}, *({"mode": "Proxy", "serverOverride": value} for value in
                        ("example.org", "127.0.0.1", "8.8.8.8:65536", "::1", "0.0.0.0", "1.1.1.1:0",
                         "[::1]:53", "fe80::1%2", "[2606:4700:4700::1111]:53", None))):
            with self.subTest(dns=dns), self.assertRaises(policy.ProxyError):
                policy.build_policy([main], 10809, routing={"network": {"dns": dns}})
        for invalid in ("::ffff:127.0.0.1", "[::ffff:192.0.2.3]:53", "255.255.255.255"):
            with self.subTest(server=invalid), self.assertRaises(policy.ProxyError):
                policy.normalize_network({"ipv6": "dual", "dns": {"mode": "Proxy", "serverOverride": invalid}})
        proxy = {"mode": "Proxy", "serverOverride": "[2606:4700:4700::1111]:53"}
        value = policy.build_policy([main], 10809, routing={"network": {"ipv6": "dual", "dns": proxy}})
        self.assertEqual(value["dns"]["serverOverride"], proxy["serverOverride"])

    def test_v2_wire_rejects_untrusted_fields_and_legacy_apply(self):
        value = {"schema_version": 2, "request_id": "b" * 32, "client_pid": 10, "op": "apply",
                 "generation": 1, "mihomo_pid": 22, "paths": [r"C:\Apps\Sample\main.exe"],
                 "proxy_port": 10809, "routing": {}}
        self.assertEqual(policy.decode_request(json.dumps(value).encode()), value)
        for patch in ({"schema_version": 1}, {"routing": None}, {"paths": ["**"]},
                      {"routing": {"logLevel": "Debug"}}, {"routing": {"ipv6_available": 1}},
                      {"routing": {"scopes": {r"C:\Apps\Other.exe": "children"}}},
                      {"routing": {"network": {"dns": {"mode": "Proxy", "proxyId": "other"}}}}):
            with self.subTest(patch=patch), self.assertRaises(policy.ProxyError):
                policy.decode_request(json.dumps({**value, **patch}).encode())

    def test_pipe_is_bound_to_owner_sid(self):
        self.assertNotEqual(policy.pipe_name("S-1-5-21-1-2-3-1000"), policy.pipe_name("S-1-5-21-1-2-3-1001"))


if __name__ == "__main__":
    unittest.main()
