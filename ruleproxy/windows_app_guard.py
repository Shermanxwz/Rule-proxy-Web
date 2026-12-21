"""Upgrade/uninstall recovery for legacy RuleProxy-owned application filters."""
from __future__ import annotations

import hashlib
from pathlib import Path
import threading
import uuid

from . import windows_global_guard as _shared
from .windows_global_guard import (
    _GUID, _INDEXED, _LAYERS, _PERSISTENT, _Engine, _Filter, _Provider, _Sublayer, _error,
)
from .windows_proxy_policy import MAX_PATHS, SID_RE, ProxyError


_NAMESPACE = uuid.UUID('3f7c2b1e-9d4a-4e8b-b5c6-1a2d3e4f5a6b')
_SUBLAYER_WEIGHT = 65534  # Below the global guard's sublayer, above defaults.
_KINDS = ('permit', 'block')


class AppGuard:
    def __init__(self, metadata):
        if (not isinstance(metadata, dict) or not isinstance(metadata.get('root'), str)
                or not metadata['root'] or '\0' in metadata['root']
                or not isinstance(metadata.get('owner_sid'), str) or not SID_RE.fullmatch(metadata['owner_sid'])):
            raise ProxyError('invalid_deployment', '出站守卫缺少可信安装身份。')
        self.metadata = metadata
        self.root = Path(metadata['root'])
        self.identity = hashlib.sha256(
            (metadata['owner_sid'] + '\0' + str(self.root).casefold() + '\0app-guard').encode()).hexdigest()
        self.provider = self._key('provider')
        self.sublayer = self._key('sublayer')
        self.marker = 'RuleProxyAppGuard-v1:' + self.identity
        self.lock = threading.RLock()

    def _key(self, name):
        return uuid.uuid5(_NAMESPACE, self.identity + '/' + name)

    def _rule_key(self, family, name):
        return self._key(str(family) + '/' + name)

    def _owned_provider(self, engine):
        with engine.get('Provider', self.provider, _Provider) as value:
            if value is None:
                return False
            if (value.display.description != self.marker or not value.flags & _PERSISTENT
                    or value.service != _shared.SERVICE_NAME):
                raise ProxyError('app_guard_conflict', '出站守卫 WFP 提供程序身份冲突，未修改现有规则。')
        return True

    def _owned_sublayer(self, engine):
        with engine.get('SubLayer', self.sublayer, _Sublayer) as value:
            if value is None:
                return False
            if (value.display.description != self.marker or not value.flags & _PERSISTENT
                    or not value.provider or value.provider.contents.text() != str(self.provider)
                    or value.weight != _SUBLAYER_WEIGHT):
                raise ProxyError('app_guard_conflict', '出站守卫 WFP 子层身份冲突，未修改现有规则。')
        return True

    def _read_filter(self, engine, family, name):
        with engine.get('Filter', self._rule_key(family, name), _Filter) as value:
            if value is None:
                return None
            if (value.display.description != self.marker or not value.provider
                    or value.provider.contents.text() != str(self.provider)
                    or value.sublayer.text() != str(self.sublayer)
                    or value.layer.text() != _LAYERS[family]
                    or (value.flags & ~_INDEXED) != _PERSISTENT or value.count > 16):
                raise ProxyError('app_guard_conflict', '出站守卫 WFP 规则身份冲突，未修改现有规则。')
            return True

    def normal_stop(self) -> dict:
        """Validate ownership in the deletion transaction. Also handle sparse filter keys."""
        _shared.Guard._restore_authority()
        with self.lock, _Engine() as engine:
            with engine.transaction():
                provider = self._owned_provider(engine)
                layer = self._owned_sublayer(engine)
                if layer and not provider:
                    raise ProxyError("app_guard_conflict", "旧出站规则归属缺失，未修改规则。")
                if layer:
                    for family in (4, 6):
                        for kind in _KINDS:
                            for index in range(MAX_PATHS):
                                name = f"{kind}-{index}"
                                if self._read_filter(engine, family, name):
                                    key = _GUID.of(self._rule_key(family, name))
                                    _error(engine.api.FwpmFilterDeleteByKey0(
                                        engine.handle, _shared.C.byref(key)), '清理旧应用规则')
                    # Unexpected references prevent deletion and roll back the transaction.
                    _error(engine.api.FwpmSubLayerDeleteByKey0(
                        engine.handle, _shared.C.byref(_GUID.of(self.sublayer))), '清理旧应用子层')
                if provider:
                    _error(engine.api.FwpmProviderDeleteByKey0(
                        engine.handle, _shared.C.byref(_GUID.of(self.provider))), '清理旧应用提供程序')
            if self._owned_provider(engine) or self._owned_sublayer(engine):
                raise ProxyError("cleanup_incomplete", "旧版应用规则恢复尚未完成。")
        return {"supported": True, "active": False, "stopped": True}
