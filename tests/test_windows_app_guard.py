"""Legacy WFP cleanup can delete only verified objects in its namespace."""
from contextlib import nullcontext
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from ruleproxy import windows_app_guard as legacy
from ruleproxy import windows_proxy_service as service
from ruleproxy.windows_proxy_policy import ProxyError


class LegacyApplicationCleanup(unittest.TestCase):
    def setUp(self):
        self.metadata = {"root": "/fixture", "owner_sid": "S-1-5-21-1-2-3-1001"}
        self.guard = legacy.AppGuard(self.metadata)
        self.engine = Mock(handle=42, transaction=lambda: nullcontext())
        for name in ("Filter", "SubLayer", "Provider"):
            getattr(self.engine.api, "Fwpm" + name + "DeleteByKey0").return_value = 0
        for patcher in (patch.object(legacy, "_Engine", return_value=nullcontext(self.engine)),
                        patch.object(legacy._shared.Guard, "_restore_authority")):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_no_install_operation_or_foreign_deletion(self):
        self.assertFalse(hasattr(self.guard, "apply"))
        for kind in ("Provider", "SubLayer", "Filter"):
            def read(key, *_args):
                return nullcontext(SimpleNamespace(display=SimpleNamespace(description="foreign"))
                                   if key == kind else None)
            self.engine.get = read
            with self.assertRaises(ProxyError):
                if kind == "Filter":
                    self.guard._read_filter(self.engine, 4, "permit-0")
                else:
                    self.guard.normal_stop()
        self.engine.api.FwpmFilterDeleteByKey0.assert_not_called()
        self.engine.api.FwpmSubLayerDeleteByKey0.assert_not_called()
        self.engine.api.FwpmProviderDeleteByKey0.assert_not_called()

    def test_sparse_owned_keys_cleaned_and_rechecked(self):
        self.guard._owned_provider = Mock(side_effect=[True, False])
        self.guard._owned_sublayer = Mock(side_effect=[True, False])
        self.guard._read_filter = lambda engine, family, name: name in ("block-1", "permit-127")
        self.assertFalse(self.guard.normal_stop()["active"])
        self.assertEqual(self.engine.api.FwpmFilterDeleteByKey0.call_count, 4)
        self.engine.api.FwpmProviderDeleteByKey0.assert_called_once()
        self.engine.api.FwpmSubLayerDeleteByKey0.assert_called_once()

    def test_boot_does_not_accept_unconfirmed_cleanup(self):
        broker = service.Broker(self.metadata, Mock())
        with patch.object(legacy.AppGuard, "normal_stop", return_value={"supported": True, "active": True}):
            with self.assertRaises(ProxyError):
                broker.recover_app_guard()
        with patch.object(legacy.AppGuard, "normal_stop", return_value={"supported": True, "active": False}):
            broker.recover_app_guard()

    def test_cleanup_is_idempotent_when_never_installed(self):
        self.engine.get = lambda *_args: nullcontext(None)
        for _ in range(2):
            self.assertFalse(self.guard.normal_stop()["active"])
        self.engine.api.FwpmFilterDeleteByKey0.assert_not_called()
