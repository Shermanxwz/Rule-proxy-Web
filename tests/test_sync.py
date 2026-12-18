from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import yaml

from ruleproxy.config import compile_config
from ruleproxy.manager import Manager
from ruleproxy.webdav import Dav, Sync, decode, encode, merge, source_map

FIXTURE = (Path(__file__).resolve().parents[1] / "sync/ruleproxy.json").read_bytes()
SOURCE = json.loads(FIXTURE)["yaml"]


class Contract(unittest.TestCase):
    def test_shared_fixture_and_unified_delay(self):
        profile = decode(FIXTURE)
        self.assertEqual(profile["order"], ["B", "A"])
        self.assertEqual(profile["selected"], "A")
        self.assertEqual(profile["rules"][0], "DOMAIN-SUFFIX,example.org,DIRECT")
        for prefix, value in [("", True), ("unified-delay: false\n", False)]:
            result = compile_config(prefix + SOURCE, secret="test")
            self.assertIs(result.config["unified-delay"], value)
            self.assertNotIn("unified-delay", str(result.warnings))
        with self.assertRaises(ValueError):
            compile_config("unified-delay: 1\n" + SOURCE, secret="test")

    def test_projection(self):
        source = "secret: do-not-send\nmixed-port: 9876\nmode: global\n" + SOURCE
        data = encode(source_map(source))
        self.assertNotIn("do-not-send", str(data))
        self.assertNotIn("mixed-port", str(data))
        self.assertNotIn("RuleProxySpeedtest", str(data))
        self.assertEqual(decode(json.dumps(data).encode())["dns"]["enable"], True)

    def test_portable_group_bindings_and_special_nodes(self):
        raw = yaml.safe_load(SOURCE)
        raw["proxy-groups"][0].update({"routing-mark": 2345, "interface-name": "local-device"})
        raw["dns"]["listen"] = "127.0.0.1:5555"
        raw["proxies"].append({"type": "direct", "name": "local", "interface-name": "local-device"})
        portable = source_map(yaml.safe_dump(raw))
        doc = encode(portable)
        self.assertNotIn("local-device", doc["yaml"])
        self.assertNotIn("routing-mark", doc["yaml"])
        self.assertNotIn("listen", doc["yaml"])
        self.assertEqual(doc["order"], ["A", "B"])
        for invalid in ({"selected": "local"}, {"order": ["local"]}):
            with self.assertRaises(ValueError):
                decode(json.dumps({**doc, **invalid}).encode())

    def test_optional_values_do_not_overwrite_remote_selection_or_dns(self):
        with tempfile.TemporaryDirectory() as folder:
            m = Manager(Path(folder), 18879)
            try:
                m.import_yaml(SOURCE.replace("1.1.1.1", "8.8.8.8"), selected="B")
                m.sync.run(dict(action="save", url="https://example.org", user="ci", password="fixture",
                                selection=False, dns=False))
                with patch.object(Dav, "request", return_value=(FIXTURE, None)), patch.object(Dav, "write") as write:
                    m.sync.run({"action": "push"})
                    doc = write.call_args.args[0]
                    self.assertEqual(doc["selected"], "A")
                    self.assertIn("1.1.1.1", doc["yaml"])
                    m.sync.run({"action": "pull"})
                    self.assertEqual(m.compiled.selected_node, "B")
                    self.assertIn("8.8.8.8", m.source)
            finally:
                m.close()

    def test_new_account_defaults_and_existing_choices(self):
        with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
            m = Manager(Path(folder), 18879)
            stack.callback(m.close)
            prefs = dict(action="save", url="https://example.org/collection", user="ci", password="fixture")
            m.sync.run(prefs)
            self.assertTrue(m.sync.public()["selection"] and m.sync.public()["dns"])
            m.sync.run(dict(action="options", selection=False, dns=True))
            self.assertFalse(Sync(m).public()["selection"])
            self.assertTrue(Sync(m).public()["dns"])
            with self.assertRaises(ValueError):
                m.sync.run(dict(action="options", selection=1, dns=False))
            with self.assertRaises(ValueError):
                m.sync.run(dict(action="options", user="other", selection=True, dns=False))
            m.sync.run(prefs)
            self.assertFalse(m.sync.public()["selection"])
            self.assertNotIn("fixture", str(m.sync.public()))
            m.sync.run(dict(action="forget"))
            self.assertFalse(m.sync.public()["configured"])
            self.assertTrue(m.sync.public()["dns"] and m.sync.public()["selection"])

    def test_independent_fields_for_pull_and_push(self):
        with tempfile.TemporaryDirectory() as folder:
            m = Manager(Path(folder), 18879)
            try:
                m.sync.run(dict(action="save", url="https://example.org", user="ci", password="fixture"))
                for selection in (False, True):
                    for dns in (False, True):
                        with self.subTest(selection=selection, dns=dns):
                            m.import_yaml(SOURCE.replace("1.1.1.1","8.8.8.8"), selected="B")
                            m.sync.run(dict(action="options", selection=selection, dns=dns))
                            with patch.object(Dav,"request",return_value=(FIXTURE,None)), patch.object(Dav,"write") as write:
                                m.sync.run(dict(action="push"))
                                remote=write.call_args.args[0]
                                self.assertEqual(remote["selected"], "B" if selection else "A")
                                self.assertIn("8.8.8.8" if dns else "1.1.1.1",remote["yaml"])
                                m.sync.run(dict(action="pull"))
                                self.assertEqual(m.compiled.selected_node,"A" if selection else "B")
                                self.assertIn("1.1.1.1" if dns else "8.8.8.8",m.source)
            finally:
                m.close()

    def test_read_only_check_and_http_errors(self):
        dav = Dav(dict(url="https://example.org/files", user="ci", password="fixture"))
        with patch.object(dav,"request", return_value=(FIXTURE,None)) as request:
            self.assertIn("配置有效",dav.check())
            request.assert_called_once_with("GET")
        with patch.object(dav,"request", return_value=(None,None)) as request:
            self.assertIn("暂无配置",dav.check())
            self.assertEqual([c.args[0] for c in request.call_args_list], ["GET","PROPFIND"])
            self.assertEqual(request.call_args.args[2], {"Depth":"0"})
        with patch("http.client.HTTPSConnection") as https:
            conn=https.return_value
            for code in (301,401,403,405,409,412,413,423,429,500,507):
                with self.subTest(code=code):
                    conn.getresponse.return_value.status=code
                    with self.assertRaisesRegex(ValueError, str(code)) as exc:
                        dav.check()
                    self.assertNotIn("fixture",str(exc.exception))
            conn.getresponse.return_value.status=207
            dav.request("PROPFIND", b"", {"Depth":"0"})
            self.assertEqual(conn.request.call_args.args[1],"/files/")

    def test_merge_initial_pull_does_not_write_and_recheck_running(self):
        with tempfile.TemporaryDirectory() as folder:
            m=Manager(Path(folder),18879)
            try:
                m.sync.run(dict(action="save", url="https://example.org", user="ci", password="fixture"))
                with patch.object(Dav,"request",return_value=(FIXTURE,None)), patch.object(Dav,"write") as write:
                    m.sync.run(dict(action="merge"))
                    write.assert_not_called()
                class Running:
                    def poll(self):
                        return None
                def start_during_get(*_):
                    m.core=Running()
                    return FIXTURE,None
                with m.lock, patch.object(Dav,"request",side_effect=start_during_get):
                    try:
                        with self.assertRaisesRegex(ValueError,"核心已启动"):
                            m.sync.run(dict(action="pull"))
                    finally:
                        m.core=None
            finally:
                m.close()

    def test_three_way_merge(self):
        base = decode(FIXTURE)
        left = {**base, "rules": ["MATCH,B"]}
        right = {**base, "selected": "B"}
        result = merge(base, left, right)
        self.assertEqual(result["selected"], "B")
        self.assertEqual(result["rules"], left["rules"])
        with self.assertRaisesRegex(ValueError, "冲突"):
            merge(base, left, {**right, "rules": ["MATCH,A"]})

    def test_reject_invalid_data(self):
        for raw in [b"[]", b"{}", FIXTURE + b"!", FIXTURE.replace(b'"version": 1', b'"version": 2')]:
            with self.assertRaises(ValueError):
                decode(raw)
        for url in ("http://example.org", "https://user@example.org", "https://example.org/?token=1",
                    "https://example.org/ruleproxy.json", "https://example.org:99999/folder"):
            with self.assertRaises(ValueError):
                Dav({"url": url})

    def test_cloud_tail_and_corruption(self):
        dav = Dav({"url": "https://example.org", "user": "test", "password": "test"})
        before = FIXTURE + b" " * 512
        body = json.dumps(json.loads(FIXTURE)).encode().ljust(len(before))
        with patch.object(dav, "request", side_effect=[(b"", None), (body, None)]) as request:
            dav.write(json.loads(FIXTURE), before, '"one"')
            args = request.call_args_list[0].args
            self.assertEqual(args[1], body)
            self.assertEqual(args[2]["If-Match"], '"one"')
        with patch.object(dav, "request", side_effect=[(b"", None), (body + b" ", None)]):
            with self.assertRaisesRegex(ValueError, "回读"):
                dav.write(json.loads(FIXTURE), None, None)

    def test_offline_sync_never_owns_lifecycle_lock(self):
        with tempfile.TemporaryDirectory() as folder, patch("ruleproxy.manager.discover_apps", return_value=[]):
            m = Manager(Path(folder), 18879)
            try:
                m.import_yaml(SOURCE)
                m.reorder(["B", "A"])
                m.sync.run(dict(action="save", url="https://example.org", user="test", password="private-test"))
                self.assertNotIn("private-test", str(m.sync.public()))
                lock_ok = []
                def get(*args):
                    def check():
                        if m.lock.acquire(timeout=1):
                            lock_ok.append(True)
                            m.lock.release()
                    t = threading.Thread(target=check)
                    t.start()
                    t.join()
                    return FIXTURE, None
                with patch.object(Dav, "request", side_effect=get):
                    m.sync.run({"action": "pull"})
                self.assertEqual(lock_ok, [True])
                self.assertEqual(m.node_order, ["B", "A"])
                self.assertEqual(yaml.safe_load(m.source)["dns"], yaml.safe_load(SOURCE)["dns"])
                epoch = m.measurement_epoch(False)
                m.import_yaml(SOURCE)
                self.assertNotEqual(epoch, m.measurement_epoch(False))
                self.assertNotEqual(epoch, m.measurement_epoch(True))
            finally:
                m.close()
