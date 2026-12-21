import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ruleproxy import windows_gemini_preferences as p


class LegacyRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.profile = Path(self.tmp.name) / 'Gemini'
        self.profile.mkdir()
        self.target = self.profile / 'Preferences'
        self.receipt = self.profile / '.ruleproxy-proxy-recovery.json'
        self.saved = dict(schema=1, path=str(self.target), existed=False, previous=None,
                          installed=p._proxy(10809), port=10809)

    def restore(self):
        self.receipt.write_text(json.dumps(self.saved))
        p.recover(self.profile, self.receipt)

    def test_no_new_receipts_or_preference_install(self):
        from ruleproxy import windows_gemini_native_proxy as legacy
        self.assertFalse(hasattr(legacy, 'prepare'))
        self.assertFalse(hasattr(p, 'acquire'))
        with patch.dict(os.environ, APPDATA=self.tmp.name), patch.object(legacy, 'require_idle') as idle:
            legacy.recover_pending()
            idle.assert_not_called()
        self.assertFalse(self.receipt.exists())
        self.assertFalse(self.target.exists())

    def test_restore_installed_value_once_preserve_other_changes(self):
        for existed, value in ((False, None), (True, None), (True, {'mode': 'system'}), (True, p._proxy(10809))):
            self.saved.update(existed=existed, previous=value)
            self.target.write_text(json.dumps({'proxy': self.saved['installed'], 'keep': 12}))
            self.restore()
            self.assertEqual(json.loads(self.target.read_bytes()), {'keep': 12, **({'proxy': value} if existed else {})})
            self.assertFalse(self.receipt.exists())
            p.recover(self.profile, self.receipt)

    def test_in_use_or_conflict_preserves_original_and_receipt_for_retry(self):
        from ruleproxy import windows_gemini_native_proxy as legacy
        self.target.write_text('{"proxy": "user"}')
        self.receipt.write_text(json.dumps(self.saved))
        with patch.dict(os.environ, APPDATA=self.tmp.name), patch.object(legacy, 'require_idle', side_effect=ValueError):
            with self.assertRaises(ValueError):
                legacy.recover_pending()
        with self.assertRaises(ValueError):
            p.recover(self.profile, self.receipt)
        self.assertTrue(self.receipt.exists())
        self.assertEqual(self.target.read_text(), '{"proxy": "user"}')
        self.target.write_text(json.dumps({'proxy': self.saved['installed']}))
        self.restore()
        self.assertEqual(json.loads(self.target.read_bytes()), {})

    def test_malformed_preference_rejected(self):
        for data in ('[1]', 'bad', '{"proxy":1,"proxy":2}', 'x'*(p.LIMIT+1)):
            self.target.write_text(data)
            with self.assertRaises(ValueError):
                self.restore()
            self.assertEqual(self.target.read_text(), data)
            self.assertTrue(self.receipt.exists())

    def test_bad_path_invalid_receipt_or_port_rejected(self):
        for fields in ({'path': 'other'}, {'installed': {}}, {'schema': 2}, {'port': True}, {'port': 1}):
            initial = self.saved.copy()
            self.saved.update(fields)
            with self.assertRaises(ValueError):
                self.restore()
            self.assertTrue(self.receipt.exists())
            self.saved = initial

    def test_links_and_concurrent_update_rejected(self):
        self.target.write_text('{"keep": 3}')
        with self.assertRaises(ValueError):
            p._atomic(self.target, {}, b'wrong')
        other = self.profile/'other'
        os.link(self.target, other)
        with self.assertRaises(ValueError):
            self.restore()
        self.target.unlink()
        try:
            self.target.symlink_to(other)
        except OSError:
            self.skipTest("symlink privilege unavailable")
        with self.assertRaises(ValueError):
            self.restore()
