"""Shared data models for the WeChatMsg2 pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class ProcessStatus:
    """Read-only status of the local WeChat desktop process."""

    is_running: bool
    process_name: Optional[str] = None
    pids: tuple[int, ...] = ()


@dataclass(frozen=True)
class DatabaseTarget:
    """Describes one WeChat 4.0 SQLite/WCDB database file discovered on disk."""

    rel_path: str
    db_name: str
    db_path: Path
    account_dir: Path
    wxid: str
    salt_hex: str = ""
    is_plaintext: bool = False


@dataclass(frozen=True)
class AccountStorage:
    """Represents a discovered WeChat 4.0 account db_storage directory."""

    wxid: str
    account_dir: Path
    db_storage_dir: Path
    databases: tuple[DatabaseTarget, ...] = ()


@dataclass(frozen=True)
class CopiedDatabase:
    """Represents a safely copied database (plus WAL/SHM sidecars if present)."""

    target: DatabaseTarget
    copied_path: Path
    wal_copied: bool = False
    shm_copied: bool = False


@dataclass(frozen=True)
class DecryptedDatabase:
    """Represents a decrypted plaintext SQLite database ready for querying."""

    target: DatabaseTarget
    decrypted_path: Path
    was_already_plaintext: bool = False


@dataclass(frozen=True)
class ContactInfo:
    """Normalized contact entry."""

    username: str
    nickname: str = ""
    remark: str = ""
    alias: str = ""
    contact_type: int = 0

    @property
    def display_name(self) -> str:
        return self.remark or self.nickname or self.alias or self.username


@dataclass(frozen=True)
class SessionItem:
    """Normalized chat session entry for the left sidebar."""

    username: str
    display_name: str
    unread_count: int = 0
    is_top: bool = False
    last_msg_time: int = 0
    summary: str = ""
    is_group: bool = False


@dataclass(frozen=True)
class MessageItem:
    """Normalized message entry for the chat timeline."""

    local_id: int
    svr_id: int
    talker: str
    sender: str
    sender_name: str
    is_sender: bool
    msg_type: int
    type_label: str
    sub_type: int
    create_time: int
    content: str
    raw_content: str = ""


@dataclass
class PipelineReport:
    """Diagnostic summary returned to the UI/CLI after syncing."""

    process_status: ProcessStatus
    account_wxid: str
    db_storage_dir: str
    discovered_count: int = 0
    copied_count: int = 0
    decrypted_count: int = 0
    skipped_missing_key: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
