"""Generates a sample plaintext WeChat 4.0 db_storage directory for immediate UI/pipeline verification."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path


def create_demo_db_storage(base_dir: Path) -> Path:
    """Create sample session.db, contact.db, and message_0.db under `base_dir/demo_wxid/db_storage`."""
    db_storage = base_dir / "wxid_demo_40" / "db_storage"
    (db_storage / "session").mkdir(parents=True, exist_ok=True)
    (db_storage / "contact").mkdir(parents=True, exist_ok=True)
    (db_storage / "message").mkdir(parents=True, exist_ok=True)

    now = int(time.time())

    # 1. contact/contact.db
    contact_db = db_storage / "contact" / "contact.db"
    if contact_db.exists():
        contact_db.unlink()
    c_conn = sqlite3.connect(str(contact_db))
    try:
        c_conn.execute(
            """
            CREATE TABLE contact (
                username TEXT PRIMARY KEY,
                nick_name TEXT,
                remark TEXT,
                alias TEXT,
                local_type INTEGER
            );
            """
        )
        c_conn.executemany(
            "INSERT INTO contact VALUES (?, ?, ?, ?, ?);",
            [
                ("wxid_alice_001", "Alice", "产品经理-Alice", "alice_wx", 1),
                ("wxid_bob_002", "Bob", "后端开发-Bob", "bob_dev", 1),
                ("48912345@chatroom", "WeChatMsg2 项目讨论群", "", "", 2),
            ],
        )
        c_conn.commit()
    finally:
        c_conn.close()

    # 2. session/session.db
    session_db = db_storage / "session" / "session.db"
    if session_db.exists():
        session_db.unlink()
    s_conn = sqlite3.connect(str(session_db))
    try:
        s_conn.execute(
            """
            CREATE TABLE SessionTable (
                username TEXT PRIMARY KEY,
                unread_count INTEGER,
                is_top INTEGER,
                last_timestamp INTEGER,
                summary TEXT
            );
            """
        )
        s_conn.executemany(
            "INSERT INTO SessionTable VALUES (?, ?, ?, ?, ?);",
            [
                ("48912345@chatroom", 2, 1, now - 60, "Bob: 最小版本框架已经跑通了！"),
                ("wxid_alice_001", 0, 0, now - 300, "下周二对齐一下需求细节"),
                ("wxid_bob_002", 1, 0, now - 1800, "[图片]"),
            ],
        )
        s_conn.commit()
    finally:
        s_conn.close()

    # 3. message/message_0.db
    msg_db = db_storage / "message" / "message_0.db"
    if msg_db.exists():
        msg_db.unlink()
    m_conn = sqlite3.connect(str(msg_db))
    try:
        m_conn.execute(
            """
            CREATE TABLE message (
                local_id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER,
                talker TEXT,
                sender TEXT,
                is_sender INTEGER,
                local_type INTEGER,
                sub_type INTEGER,
                create_time INTEGER,
                message_content TEXT
            );
            """
        )
        m_conn.executemany(
            """
            INSERT INTO message (
                server_id, talker, sender, is_sender, local_type, sub_type, create_time, message_content
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            [
                (1001, "48912345@chatroom", "wxid_alice_001", 0, 1, 0, now - 420, "大家看一下 4.0 数据库结构适配进度。"),
                (1002, "48912345@chatroom", "me", 1, 1, 0, now - 240, "拷贝、SQLCipher 解密接口和会话列表 UI 都搭好了，KeyProvider 钩子也留好了。"),
                (1003, "48912345@chatroom", "wxid_bob_002", 0, 1, 0, now - 60, "最小版本框架已经跑通了！"),
                (1004, "wxid_alice_001", "wxid_alice_001", 0, 1, 0, now - 360, "收到，Web 预览界面能正常分页拉取消息吗？"),
                (1005, "wxid_alice_001", "me", 1, 1, 0, now - 330, "可以，支持按会话查看、搜索关键词。"),
                (1006, "wxid_alice_001", "wxid_alice_001", 0, 1, 0, now - 300, "下周二对齐一下需求细节"),
                (1007, "wxid_bob_002", "wxid_bob_002", 0, 3, 0, now - 1800, ""),
            ],
        )
        m_conn.commit()
    finally:
        m_conn.close()

    return db_storage
