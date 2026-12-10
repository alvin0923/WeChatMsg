"""Step 2 (Hook Interface): Pluggable KeyProvider abstractions and built-in loaders."""

from __future__ import annotations

import importlib.util
import json
import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterable, Optional

from .models import DatabaseTarget, ProcessStatus


class KeyProvider(ABC):
    """Abstract hook interface for supplying SQLCipher database decryption keys.

    Implement either `get_key` (single-database lookup) or override `get_keys`
    (batch lookup across all discovered databases).
    """

    @abstractmethod
    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        """Return the decryption key for `target`, or None if unavailable.

        Supported key formats:
        - 64-char hex string (32-byte raw AES-256 key)
        - SQLCipher raw literal: ``x'<64hex><32hex_salt>'`` or ``x'<64hex>'``
        - Standard SQLCipher passphrase string
        """

    def get_keys(
        self,
        targets: Iterable[DatabaseTarget],
        process_status: Optional[ProcessStatus] = None,
    ) -> dict[str, str]:
        """Batch lookup mapping ``target.rel_path`` -> key string."""
        resolved: dict[str, str] = {}
        for target in targets:
            if target.is_plaintext:
                continue
            key = self.get_key(target)
            if key:
                resolved[target.rel_path] = key
        return resolved


class DictKeyProvider(KeyProvider):
    """In-memory dictionary key provider (supports rel_path, db_name, salt_hex, or '*' fallback)."""

    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = {
            k: v.strip()
            for k, v in mapping.items()
            if isinstance(k, str) and isinstance(v, str) and v.strip() and not k.startswith("__")
        }

    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        for lookup in (target.rel_path, target.db_name, target.salt_hex, "*"):
            if lookup and lookup in self._mapping:
                return self._mapping[lookup]
        return None


class JsonFileKeyProvider(KeyProvider):
    """Loads keys from a JSON mapping file (e.g. keys.json)."""

    def __init__(self, json_path: Path) -> None:
        self.json_path = json_path
        self._inner: Optional[DictKeyProvider] = None

    def _load(self) -> DictKeyProvider:
        if not self.json_path.exists():
            return DictKeyProvider({})
        data = json.loads(self.json_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Key file {self.json_path} must contain a JSON object.")
        return DictKeyProvider(data)

    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        if self._inner is None:
            self._inner = self._load()
        return self._inner.get_key(target)

    def reload(self) -> None:
        self._inner = self._load()


class EnvKeyProvider(KeyProvider):
    """Loads keys from WECHAT_DB_KEYS_JSON (JSON dict) or WECHAT_DB_KEY (global fallback)."""

    def __init__(self) -> None:
        raw_json = os.environ.get("WECHAT_DB_KEYS_JSON", "").strip()
        single = os.environ.get("WECHAT_DB_KEY", "").strip()
        mapping: dict[str, str] = {}
        if raw_json:
            parsed = json.loads(raw_json)
            if isinstance(parsed, dict):
                mapping.update(parsed)
        if single:
            mapping.setdefault("*", single)
        self._inner = DictKeyProvider(mapping)

    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        return self._inner.get_key(target)


class ChainedKeyProvider(KeyProvider):
    """Tries multiple KeyProviders in order until a non-empty key is returned."""

    def __init__(self, providers: list[KeyProvider]) -> None:
        self.providers = providers

    def get_key(self, target: DatabaseTarget) -> Optional[str]:
        for provider in self.providers:
            key = provider.get_key(target)
            if key:
                return key
        return None

    def get_keys(
        self,
        targets: Iterable[DatabaseTarget],
        process_status: Optional[ProcessStatus] = None,
    ) -> dict[str, str]:
        target_list = list(targets)
        resolved: dict[str, str] = {}
        remaining = [t for t in target_list if not t.is_plaintext]

        for provider in self.providers:
            if not remaining:
                break
            batch = provider.get_keys(remaining, process_status=process_status)
            for rel_path, key in batch.items():
                if key and rel_path not in resolved:
                    resolved[rel_path] = key
            remaining = [t for t in remaining if t.rel_path not in resolved]

        return resolved


def load_custom_key_provider(plugin_path: Path) -> Optional[KeyProvider]:
    """Dynamically load `CustomKeyProvider` from `plugins/custom_key_provider.py`."""
    if not plugin_path.exists():
        return None

    spec = importlib.util.spec_from_file_location("custom_key_provider_plugin", str(plugin_path))
    if spec is None or spec.loader is None:
        return None

    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    provider_cls = getattr(module, "CustomKeyProvider", None)
    if provider_cls is None:
        return None

    instance = provider_cls()
    if not isinstance(instance, KeyProvider):
        raise TypeError("CustomKeyProvider must inherit from wechat_msg.key_provider.KeyProvider")
    return instance
