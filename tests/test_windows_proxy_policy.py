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
                   "network": {"ipv6": "dual"}}
        result = policy.build_policy([helper, plain, main], 18080, routing=routing)
        children, exact, directory = result["proxies"]
        self.assertEqual(children["appNames"], [r"C:\Program Files\Example\app-*\Editor.exe"])
        self.assertTrue(children["includeChildren"])
        self.assertEqual(exact["appNames"], [r"C:*\Other\Browser\Viewer.exe"])
        self.assertEqual(directory["appNames"], [r"C:\Program Files\Example\**"])
        self.assertFalse(directory["includeChildren"])
        self.assertEqual(result["dns"], {"mode": "Direct"})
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
            result = policy.build_policy([other], 10809)
            self.assertEqual(result["proxies"][0]["appNames"], [drive + r":*\Apps\Tool\Tool.exe.other.exe"])
            with self.assertRaises(policy.ProxyError):
                policy.normalize_paths(result["proxies"][0]["appNames"])

    def test_retired_global_options_refused(self):
        for network in ({"excludes": ["Helper.exe"]}, {"dns": {"mode": "Proxy"}},
                        {"dns": {"mode": "Direct", "serverOverride": "1.1.1.1"}}):
            with self.assertRaises(policy.ProxyError):
                policy.normalize_network(network)

    def test_ipv6_and_distinct_endpoints_in_every_scope(self):
        first, second = r"C:\Programs\Alpha\a.exe", r"C:\Programs\Beta\b.exe"
        for scope in policy.SCOPES:
            for mode in ("auto", "dual", "ipv4"):
                data = {"scopes": {first: scope, second: scope}, "path_ports": {second: 29000},
                        "dual_ports": [29000], "network": {"ipv6": mode}}
                result = policy.build_policy([first, second], 10809, routing=data)
                one, two = result["proxies"]
                self.assertEqual(one["socks5ProxyEndpoint"], "127.0.0.1:10809")
                self.assertEqual(two["socks5ProxyEndpoint"], "127.0.0.1:29000")
                self.assertNotEqual(one["id"], two["id"])
                self.assertEqual("IPv6" in one["supportedAddressFamilies"], mode == "dual")
                self.assertEqual("IPv6" in two["supportedAddressFamilies"], mode != "ipv4")
                self.assertEqual(result["dns"], {"mode": "Direct"})
                self.assertEqual(set(result["excludes"]), {"**\\" + name for name in policy.DEFAULT_EXCLUDES})

    def test_ambiguous_and_invalid_ports_rejected(self):
        a, b = r"C:\Programs\Demo\a.exe", r"C:\Programs\Demo\b.exe"
        for mapping in ({a: 1}, {a: 65536}, {a: True}, {b: 3000}, {a: "1280"}, {a: 2048, a.upper(): 2048}):
            with self.assertRaises(policy.ProxyError):
                policy.build_policy([a], 10809, routing={"path_ports": mapping})
        with self.assertRaises(policy.ProxyError):
            policy.build_policy([a, b], 10809, routing={"path_ports": {a: 21000}, "scopes":
                                                        {a: "directory", b: "directory"}})

    def test_v3_wire_rejects_untrusted_fields_and_legacy_apply(self):
        value = {"schema_version": 3, "request_id": "b" * 32, "client_pid": 10, "op": "apply",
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
