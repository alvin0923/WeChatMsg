"""Step 5: Parse decrypted WeChat 4.0 SQLite databases into sessions and messages."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path
from typing import Any, Optional

from .models import ContactInfo, MessageItem, SessionItem

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

MSG_TYPE_LABELS: dict[int, str] = {
    1: "文本",
    3: "图片",
    34: "语音",
    42: "名片",
    43: "视频",
    47: "表情",
    48: "位置",
    49: "链接/文件/引用",
    50: "音视频通话",
    10000: "系统通知",
    10002: "撤回/拍一拍",
}


def _decode_content(raw: Any) -> str:
    """Decode text or zstd-compressed blob into a display string."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    if isinstance(raw, (bytes, bytearray, memoryview)):
        data = bytes(raw)
        if data.startswith(ZSTD_MAGIC):
            try:
                import zstandard as zstd

                data = zstd.ZstdDecompressor().decompress(data)
            except ImportError:
                return "[zstd 压缩内容 - 请安装 zstandard 解压]"
            except Exception:
                return f"[zstd 解压失败, {len(data)} bytes]"
        return data.decode("utf-8", errors="replace")
    return str(raw)


def _normalize_timestamp(ts: Any) -> int:
    if ts is None:
        return 0
    try:
        val = int(ts)
    except (TypeError, ValueError):
        return 0
    if val > 10_000_000_000:
        val //= 1000
    return val


def _list_tables(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
    ).fetchall()
    return [row[0] for row in rows]


def _get_columns(conn: sqlite3.Connection, table_name: str) -> list[str]:
    safe = table_name.replace('"', '""')
    rows = conn.execute(f'PRAGMA table_info("{safe}");').fetchall()
    return [row[1] for row in rows]


def _pick_col(columns: list[str], candidates: tuple[str, ...]) -> Optional[str]:
    lower_map = {c.lower(): c for c in columns}
    for cand in candidates:
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


def _pick_table(tables: list[str], candidates: tuple[str, ...]) -> Optional[str]:
    lower_map = {t.lower(): t for t in tables}
    for cand in candidates:
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


class WeChatDataReader:
    """Reads contacts, sessions, and messages from a decrypted db_storage directory."""

    def __init__(self, decrypted_account_dir: Path) -> None:
        self.root = decrypted_account_dir

    def _find_db(self, rel_candidates: tuple[str, ...]) -> Optional[Path]:
        for rel in rel_candidates:
            p = self.root / rel
            if p.exists() and p.is_file():
                return p
        return None

    def _find_message_dbs(self) -> list[Path]:
        msg_dir = self.root / "message"
        if not msg_dir.exists():
            return []
        return sorted(
            p for p in msg_dir.glob("message_*.db") if p.is_file()
        )

    def load_contacts(self) -> dict[str, ContactInfo]:
        db_path = self._find_db(("contact/contact.db", "contact.db"))
        if db_path is None:
            return {}

        contacts: dict[str, ContactInfo] = {}
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            tables = _list_tables(conn)
            table = _pick_table(tables, ("contact", "Friend", "stranger"))
            if not table:
                return contacts

            cols = _get_columns(conn, table)
            c_user = _pick_col(cols, ("username", "user_name", "wxid"))
            if not c_user:
                return contacts
            c_nick = _pick_col(cols, ("nick_name", "nickname", "nick"))
            c_remark = _pick_col(cols, ("remark", "con_remark"))
            c_alias = _pick_col(cols, ("alias",))
            c_type = _pick_col(cols, ("local_type", "type"))

            safe_table = table.replace('"', '""')
            for row in conn.execute(f'SELECT * FROM "{safe_table}";'):
                username = row[c_user]
                if not username:
                    continue
                contacts[username] = ContactInfo(
                    username=str(username),
                    nickname=str(row[c_nick] or "") if c_nick else "",
                    remark=str(row[c_remark] or "") if c_remark else "",
                    alias=str(row[c_alias] or "") if c_alias else "",
                    contact_type=int(row[c_type] or 0) if c_type else 0,
                )
        finally:
            conn.close()
        return contacts

    def list_sessions(self) -> list[SessionItem]:
        contacts = self.load_contacts()
        db_path = self._find_db(("session/session.db", "session.db"))
        sessions: list[SessionItem] = []

        if db_path is not None:
            conn = sqlite3.connect(str(db_path))
            conn.row_factory = sqlite3.Row
            try:
                tables = _list_tables(conn)
                table = _pick_table(tables, ("SessionTable", "session", "Session"))
                if table:
                    cols = _get_columns(conn, table)
                    c_user = _pick_col(cols, ("username", "talker", "chat_id", "user_name"))
                    c_unread = _pick_col(cols, ("unread_count", "un_read_count"))
                    c_top = _pick_col(cols, ("is_top", "sort_timestamp"))
                    c_time = _pick_col(
                        cols,
                        ("last_timestamp", "last_msg_time", "sort_timestamp", "update_time"),
                    )
                    c_summary = _pick_col(
                        cols,
                        ("summary", "last_msg_content", "content", "draft"),
                    )

                    if c_user:
                        safe_table = table.replace('"', '""')
                        for row in conn.execute(f'SELECT * FROM "{safe_table}";'):
                            username = str(row[c_user] or "").strip()
                            if not username:
                                continue
                            contact = contacts.get(username)
                            display_name = contact.display_name if contact else username
                            sessions.append(
                                SessionItem(
                                    username=username,
                                    display_name=display_name,
                                    unread_count=int(row[c_unread] or 0) if c_unread else 0,
                                    is_top=bool(row[c_top]) if c_top else False,
                                    last_msg_time=_normalize_timestamp(row[c_time]) if c_time else 0,
                                    summary=_decode_content(row[c_summary]) if c_summary else "",
                                    is_group=username.endswith("@chatroom"),
                                )
                            )
            finally:
                conn.close()

        # Fallback: derive sessions from message DBs if session.db yielded nothing
        if not sessions:
            sessions = self._derive_sessions_from_messages(contacts)

        sessions.sort(key=lambda s: (s.is_top, s.last_msg_time), reverse=True)
        return sessions

    def _derive_sessions_from_messages(
        self, contacts: dict[str, ContactInfo]
    ) -> list[SessionItem]:
        latest_by_talker: dict[str, tuple[int, str]] = {}
        for msg_db in self._find_message_dbs():
            conn = sqlite3.connect(str(msg_db))
            conn.row_factory = sqlite3.Row
            try:
                tables = _list_tables(conn)
                msg_table = _pick_table(tables, ("message", "MSG"))
                if msg_table:
                    cols = _get_columns(conn, msg_table)
                    c_talker = _pick_col(cols, ("talker", "chat_name", "str_talker", "username"))
                    c_time = _pick_col(cols, ("create_time", "CreateTime"))
                    c_content = _pick_col(cols, ("message_content", "content", "StrContent"))
                    if c_talker:
                        safe = msg_table.replace('"', '""')
                        order_clause = f'ORDER BY "{c_time}" DESC' if c_time else ""
                        for row in conn.execute(f'SELECT * FROM "{safe}" {order_clause};'):
                            talker = str(row[c_talker] or "").strip()
                            if not talker:
                                continue
                            ts = _normalize_timestamp(row[c_time]) if c_time else 0
                            content = _decode_content(row[c_content]) if c_content else ""
                            prev = latest_by_talker.get(talker)
                            if prev is None or ts > prev[0]:
                                latest_by_talker[talker] = (ts, content)
            finally:
                conn.close()

        return [
            SessionItem(
                username=talker,
                display_name=contacts[talker].display_name if talker in contacts else talker,
                last_msg_time=ts,
                summary=summary[:120],
                is_group=talker.endswith("@chatroom"),
            )
            for talker, (ts, summary) in latest_by_talker.items()
        ]

    def _load_name2id(self, conn: sqlite3.Connection) -> dict[int, str]:
        tables = _list_tables(conn)
        name2id_table = _pick_table(tables, ("Name2Id",))
        if not name2id_table:
            return {}
        cols = _get_columns(conn, name2id_table)
        c_user = _pick_col(cols, ("user_name", "username"))
        if not c_user:
            return {}
        mapping: dict[int, str] = {}
        safe = name2id_table.replace('"', '""')
        for row in conn.execute(f'SELECT rowid, "{c_user}" FROM "{safe}";'):
            if row[1]:
                mapping[int(row[0])] = str(row[1])
        return mapping

    def list_messages(
        self,
        talker: str,
        limit: int = 200,
        offset: int = 0,
    ) -> list[MessageItem]:
        contacts = self.load_contacts()
        items: list[MessageItem] = []
        talker_hash = hashlib.md5(talker.encode("utf-8")).hexdigest()
        sharded_table_candidate = f"Msg_{talker_hash}"

        for msg_db in self._find_message_dbs():
            conn = sqlite3.connect(str(msg_db))
            conn.row_factory = sqlite3.Row
            try:
                tables = _list_tables(conn)
                name2id = self._load_name2id(conn)

                # Strategy A: WeChat 4.0 per-talker Msg_<md5> table
                sharded_table = _pick_table(tables, (sharded_table_candidate,))
                if sharded_table:
                    items.extend(
                        self._read_message_rows(
                            conn=conn,
                            table=sharded_table,
                            talker=talker,
                            contacts=contacts,
                            name2id=name2id,
                            filter_by_talker=False,
                        )
                    )
                    continue

                # Strategy B: Unified message / MSG table
                unified_table = _pick_table(tables, ("message", "MSG"))
                if unified_table:
                    items.extend(
                        self._read_message_rows(
                            conn=conn,
                            table=unified_table,
                            talker=talker,
                            contacts=contacts,
                            name2id=name2id,
                            filter_by_talker=True,
                        )
                    )
            finally:
                conn.close()

        items.sort(key=lambda m: (m.create_time, m.local_id))
        if limit <= 0:
            return items[offset:]
        return items[offset : offset + limit]

    def _read_message_rows(
        self,
        conn: sqlite3.Connection,
        table: str,
        talker: str,
        contacts: dict[str, ContactInfo],
        name2id: dict[int, str],
        filter_by_talker: bool,
    ) -> list[MessageItem]:
        cols = _get_columns(conn, table)
        c_local_id = _pick_col(cols, ("local_id", "id", "localId"))
        c_svr_id = _pick_col(cols, ("server_id", "svr_id", "msg_svr_id", "MsgSvrID"))
        c_talker = _pick_col(cols, ("talker", "chat_name", "str_talker", "StrTalker"))
        c_sender_id = _pick_col(cols, ("real_sender_id", "sender_id"))
        c_sender = _pick_col(cols, ("sender", "sender_username"))
        c_is_sender = _pick_col(cols, ("is_sender", "IsSender"))
        c_type = _pick_col(cols, ("local_type", "type", "Type"))
        c_sub_type = _pick_col(cols, ("sub_type", "subtype", "SubType"))
        c_time = _pick_col(cols, ("create_time", "CreateTime"))
        c_content = _pick_col(cols, ("message_content", "content", "StrContent"))

        safe_table = table.replace('"', '""')
        if filter_by_talker:
            if not c_talker:
                return []
            rows = conn.execute(
                f'SELECT * FROM "{safe_table}" WHERE "{c_talker}" = ?;',
                (talker,),
            ).fetchall()
        else:
            rows = conn.execute(f'SELECT * FROM "{safe_table}";').fetchall()

        results: list[MessageItem] = []
        for idx, row in enumerate(rows):
            msg_type = int(row[c_type] or 1) if c_type else 1
            sub_type = int(row[c_sub_type] or 0) if c_sub_type else 0
            is_sender = bool(row[c_is_sender]) if c_is_sender else False

            sender = ""
            if c_sender and row[c_sender]:
                sender = str(row[c_sender])
            elif c_sender_id and row[c_sender_id] is not None:
                sender = name2id.get(int(row[c_sender_id]), "")
            if not sender:
                sender = "me" if is_sender else talker

            contact = contacts.get(sender)
            sender_name = "我" if is_sender else (contact.display_name if contact else sender)

            raw_content = _decode_content(row[c_content]) if c_content else ""
            type_label = MSG_TYPE_LABELS.get(msg_type, f"类型({msg_type})")
            display_content = raw_content if raw_content else f"[{type_label}]"

            results.append(
                MessageItem(
                    local_id=int(row[c_local_id] or idx) if c_local_id else idx,
                    svr_id=int(row[c_svr_id] or 0) if c_svr_id else 0,
                    talker=talker,
                    sender=sender,
                    sender_name=sender_name,
                    is_sender=is_sender,
                    msg_type=msg_type,
                    type_label=type_label,
                    sub_type=sub_type,
                    create_time=_normalize_timestamp(row[c_time]) if c_time else 0,
                    content=display_content,
                    raw_content=raw_content,
                )
            )
        return results
