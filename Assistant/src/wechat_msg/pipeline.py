"""Orchestrates Steps 1 -> 2 (Hook) -> 3 -> 4 -> 5."""

from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from .copier import copy_databases
from .decryptor import DecryptionError, decrypt_database
from .key_provider import (
    ChainedKeyProvider,
    EnvKeyProvider,
    JsonFileKeyProvider,
    KeyProvider,
    load_custom_key_provider,
)
from .locator import detect_wechat_process, discover_accounts
from .models import AccountStorage, PipelineReport
from .parser import WeChatDataReader


def build_default_key_provider(
    keys_file: Optional[Path] = None,
    plugin_file: Optional[Path] = None,
) -> KeyProvider:
    """Assemble the default KeyProvider chain (Custom hook -> keys.json -> env)."""
    providers: list[KeyProvider] = []

    if plugin_file is not None:
        custom = load_custom_key_provider(plugin_file)
        if custom is not None:
            providers.append(custom)

    if keys_file is not None:
        providers.append(JsonFileKeyProvider(keys_file))

    providers.append(EnvKeyProvider())
    return ChainedKeyProvider(providers)


class SyncPipeline:
    """End-to-end controller connecting Locator, KeyProvider, Copier, Decryptor, and Reader."""

    def __init__(
        self,
        work_dir: Path,
        key_provider: KeyProvider,
        custom_db_storage: Optional[Path] = None,
    ) -> None:
        self.work_dir = work_dir.resolve()
        self.copy_root = self.work_dir / "copied"
        self.decrypted_root = self.work_dir / "decrypted"
        self.key_provider = key_provider
        self.custom_db_storage = custom_db_storage
        self.last_resolved_keys: dict[str, str] = {}

    def discover(self) -> list[AccountStorage]:
        return discover_accounts(custom_path=self.custom_db_storage, core_only=True)

    def sync_account(
        self,
        account_wxid: Optional[str] = None,
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> tuple[PipelineReport, Optional[WeChatDataReader]]:
        def _log(msg: str) -> None:
            if progress_cb is not None:
                progress_cb(msg)

        _log("[1/4] 检测微信进程与数据目录...")
        process_status = detect_wechat_process()
        accounts = self.discover()
        if not accounts:
            self.last_resolved_keys = {}
            report = PipelineReport(
                process_status=process_status,
                account_wxid=account_wxid or "",
                db_storage_dir="",
                errors=["未找到微信 4.0 db_storage 目录，请指定 --db-storage 或使用 --demo 模式。"],
            )
            return report, None

        selected = accounts[0]
        if account_wxid:
            for acc in accounts:
                if acc.wxid == account_wxid:
                    selected = acc
                    break

        report = PipelineReport(
            process_status=process_status,
            account_wxid=selected.wxid,
            db_storage_dir=str(selected.db_storage_dir),
            discovered_count=len(selected.databases),
        )

        # Step 2: Resolve keys via KeyProvider hook
        _log(
            f"[2/4] 调用 KeyProvider 获取密钥 (账号={selected.wxid}, 库数={len(selected.databases)}, "
            f"进程运行={process_status.is_running}, PIDs={list(process_status.pids)})..."
        )
        keys_map = self.key_provider.get_keys(
            selected.databases,
            process_status=process_status,
        )
        self.last_resolved_keys = dict(keys_map)

        # Step 3: Safe file copy
        _log("[3/4] 拷贝数据库到工作目录...")
        copied_list = copy_databases(selected.databases, self.copy_root)
        report.copied_count = len(copied_list)

        # Step 4: Decrypt each copied DB
        _log("[4/4] 执行解密与导出...")
        for copied in copied_list:
            key = keys_map.get(copied.target.rel_path)
            if not copied.target.is_plaintext and not key:
                report.skipped_missing_key.append(copied.target.rel_path)
                continue
            try:
                decrypt_database(copied, key=key, decrypted_root=self.decrypted_root)
                report.decrypted_count += 1
            except DecryptionError as exc:
                report.errors.append(str(exc))

        decrypted_account_dir = self.decrypted_root / selected.wxid
        reader = WeChatDataReader(decrypted_account_dir) if decrypted_account_dir.exists() else None
        return report, reader
