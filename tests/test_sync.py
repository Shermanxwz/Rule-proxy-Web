import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import yaml

from ruleproxy.config import compile_config
from ruleproxy.manager import Manager
from ruleproxy.webdav import Dav, decode, encode, merge, source_map

FIXTURE = (Path(__file__).resolve().parents[1] / "sync/profile.json").read_bytes()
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
        for url in ("http://example.org", "https://user@example.org", "https://example.org/?token=1"):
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
