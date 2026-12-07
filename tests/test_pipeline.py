"""Unit tests for WeChatMsg2 pipeline (locator, key hook, copier, decryptor, parser)."""

from __future__ import annotations

import hashlib
import io
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from wechat_msg.copier import copy_databases
from wechat_msg.decryptor import build_sqlcipher_key_candidates, decrypt_database
from wechat_msg.demo import create_demo_db_storage
from wechat_msg.key_provider import (
    ChainedKeyProvider,
    DictKeyProvider,
    JsonFileKeyProvider,
    load_custom_key_provider,
)
from wechat_msg.locator import discover_accounts, inspect_db_header
from wechat_msg.models import DatabaseTarget
from wechat_msg.parser import WeChatDataReader
from wechat_msg.pipeline import SyncPipeline
from wechat_msg.server import AppState, make_handler


class TestPipeline(unittest.TestCase):
    def test_demo_end_to_end_pipeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_storage = create_demo_db_storage(tmp_path / "demo")

            accounts = discover_accounts(custom_path=db_storage)
            self.assertEqual(len(accounts), 1)
            self.assertEqual(accounts[0].wxid, "wxid_demo_40")
            self.assertEqual(len(accounts[0].databases), 3)

            pipeline = SyncPipeline(
                work_dir=tmp_path / "work",
                key_provider=DictKeyProvider({}),
                custom_db_storage=db_storage,
            )
            report, reader = pipeline.sync_account()
            self.assertEqual(report.discovered_count, 3)
            self.assertEqual(report.copied_count, 3)
            self.assertEqual(report.decrypted_count, 3)
            self.assertEqual(report.errors, [])
            self.assertIsNotNone(reader)

            sessions = reader.list_sessions()
            self.assertEqual(len(sessions), 3)
            self.assertEqual(sessions[0].username, "48912345@chatroom")
            self.assertTrue(sessions[0].is_top)

            msgs = reader.list_messages("wxid_alice_001")
            self.assertEqual(len(msgs), 3)
            self.assertEqual(msgs[1].sender_name, "我")
            self.assertTrue(msgs[1].is_sender)

    def test_key_provider_chain_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            keys_file = tmp_path / "keys.json"
            keys_file.write_text(
                json.dumps(
                    {
                        "session/session.db": "a" * 64,
                        "deadbeef" * 4: "b" * 64,
                    }
                ),
                encoding="utf-8",
            )

            t1 = DatabaseTarget(
                rel_path="session/session.db",
                db_name="session.db",
                db_path=tmp_path / "session.db",
                account_dir=tmp_path,
                wxid="wxid_test",
                salt_hex="1111" * 8,
            )
            t2 = DatabaseTarget(
                rel_path="contact/contact.db",
                db_name="contact.db",
                db_path=tmp_path / "contact.db",
                account_dir=tmp_path,
                wxid="wxid_test",
                salt_hex="deadbeef" * 4,
            )

            provider = ChainedKeyProvider(
                [
                    DictKeyProvider({"contact/contact.db": "c" * 64}),
                    JsonFileKeyProvider(keys_file),
                ]
            )
            resolved = provider.get_keys([t1, t2])
            self.assertEqual(resolved["session/session.db"], "a" * 64)
            self.assertEqual(resolved["contact/contact.db"], "c" * 64)

    def test_custom_plugin_loader(self) -> None:
        plugin_path = Path(__file__).resolve().parents[1] / "plugins" / "custom_key_provider.py"
        provider = load_custom_key_provider(plugin_path)
        self.assertIsNotNone(provider)

    def test_key_candidate_normalization(self) -> None:
        c1 = build_sqlcipher_key_candidates("a" * 64, salt_hex="b" * 32)
        self.assertEqual(c1[0], f"\"x'{'a' * 64}'\"")
        self.assertEqual(c1[1], f"\"x'{'a' * 64}{'b' * 32}'\"")

        c2 = build_sqlcipher_key_candidates("x'1234'")
        self.assertEqual(c2, ["\"x'1234'\""])

    def test_sharded_msg_md5_table_and_wal_copy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_storage = tmp_path / "wxid_shard" / "db_storage"
            (db_storage / "message").mkdir(parents=True)
            msg_db = db_storage / "message" / "message_0.db"

            talker = "wxid_friend_99"
            table_name = f"Msg_{hashlib.md5(talker.encode('utf-8')).hexdigest()}"

            conn = sqlite3.connect(str(msg_db))
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("CREATE TABLE Name2Id (user_name TEXT);")
            conn.execute("INSERT INTO Name2Id (user_name) VALUES (?);", (talker,))
            conn.execute(
                f"""
                CREATE TABLE "{table_name}" (
                    local_id INTEGER PRIMARY KEY,
                    server_id INTEGER,
                    real_sender_id INTEGER,
                    is_sender INTEGER,
                    local_type INTEGER,
                    sub_type INTEGER,
                    create_time INTEGER,
                    message_content TEXT
                );
                """
            )
            conn.execute(
                f'INSERT INTO "{table_name}" VALUES (1, 9001, 1, 0, 1, 0, 1700000000, "hello shard");'
            )
            conn.commit()
            conn.close()

            salt_hex, is_plain = inspect_db_header(msg_db)
            self.assertTrue(is_plain)
            self.assertEqual(salt_hex, "")

            accounts = discover_accounts(custom_path=db_storage)
            copied = copy_databases(accounts[0].databases, tmp_path / "copy")
            dec = decrypt_database(copied[0], key=None, decrypted_root=tmp_path / "dec")
            self.assertTrue(dec.was_already_plaintext)

            reader = WeChatDataReader(tmp_path / "dec" / "wxid_shard")
            msgs = reader.list_messages(talker)
            self.assertEqual(len(msgs), 1)
            self.assertEqual(msgs[0].content, "hello shard")
            self.assertEqual(msgs[0].sender, talker)

    def test_sqlcipher4_decrypt_roundtrip(self) -> None:
        from sqlcipher3 import dbapi2 as sqlcipher

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_storage = tmp_path / "wxid_enc" / "db_storage"
            (db_storage / "message").mkdir(parents=True)
            enc_db = db_storage / "message" / "message_0.db"
            raw_key_hex = "0123456789abcdef" * 4

            conn = sqlcipher.connect(str(enc_db))
            cur = conn.cursor()
            cur.execute(f"PRAGMA key = \"x'{raw_key_hex}'\";")
            cur.execute("PRAGMA cipher_page_size = 4096;")
            cur.execute("PRAGMA kdf_iter = 256000;")
            cur.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA512;")
            cur.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;")
            cur.execute("CREATE TABLE message (local_id INTEGER PRIMARY KEY, talker TEXT, message_content TEXT);")
            cur.execute("INSERT INTO message VALUES (1, 'wxid_1', 'secret hello');")
            conn.commit()
            conn.close()

            salt_hex, is_plain = inspect_db_header(enc_db)
            self.assertFalse(is_plain)
            self.assertEqual(len(salt_hex), 32)

            accounts = discover_accounts(custom_path=db_storage)
            copied = copy_databases(accounts[0].databases, tmp_path / "copy")
            dec = decrypt_database(copied[0], key=raw_key_hex, decrypted_root=tmp_path / "dec")
            self.assertFalse(dec.was_already_plaintext)

            plain_conn = sqlite3.connect(str(dec.decrypted_path))
            row = plain_conn.execute("SELECT talker, message_content FROM message;").fetchone()
            plain_conn.close()
            self.assertEqual(row, ("wxid_1", "secret hello"))

    def test_http_api_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_storage = create_demo_db_storage(tmp_path / "demo")
            pipeline = SyncPipeline(
                work_dir=tmp_path / "work",
                key_provider=DictKeyProvider({}),
                custom_db_storage=db_storage,
            )
            state = AppState(pipeline)
            state.sync()
            handler_cls = make_handler(state)

            def dispatch(method: str, path: str) -> dict:
                handler = handler_cls.__new__(handler_cls)
                handler.path = path
                handler.request_version = "HTTP/1.1"
                handler.requestline = f"{method} {path} HTTP/1.1"
                handler.command = method
                handler.headers = {}
                handler.wfile = io.BytesIO()
                handler.rfile = io.BytesIO()
                handler._headers_buffer = []
                if method == "GET":
                    handler.do_GET()
                else:
                    handler.do_POST()
                raw = handler.wfile.getvalue().decode("utf-8")
                _, body = raw.split("\r\n\r\n", 1)
                return json.loads(body)

            status_data = dispatch("GET", "/api/status")
            self.assertEqual(status_data["decrypted_count"], 3)

            sess_data = dispatch("GET", "/api/sessions")
            self.assertEqual(len(sess_data["sessions"]), 3)

            msg_data = dispatch("GET", "/api/messages?talker=wxid_alice_001")
            self.assertEqual(len(msg_data["messages"]), 3)

            sync_data = dispatch("POST", "/api/sync")
            self.assertEqual(sync_data["decrypted_count"], 3)

    def test_discover_accounts_prefers_most_recent_and_skips_fts(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "xwechat_files"
            old_msg_dir = root / "wxid_old" / "db_storage" / "message"
            new_msg_dir = root / "wxid_new" / "db_storage" / "message"
            old_msg_dir.mkdir(parents=True)
            new_msg_dir.mkdir(parents=True)

            old_db = old_msg_dir / "message_0.db"
            new_db = new_msg_dir / "message_0.db"
            fts_db = new_msg_dir / "message_fts.db"
            res_db = new_msg_dir / "message_resource.db"
            for p in (old_db, new_db, fts_db, res_db):
                p.write_bytes(b"SQLite format 3\x00")

            os.utime(old_db, (1000, 1000))
            os.utime(new_db, (2000, 2000))

            accounts = discover_accounts(custom_path=root, core_only=True)
            self.assertEqual([a.wxid for a in accounts], ["wxid_new", "wxid_old"])
            self.assertEqual([d.rel_path for d in accounts[0].databases], ["message/message_0.db"])

    def test_pipeline_progress_and_last_resolved_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            db_storage = create_demo_db_storage(tmp_path / "demo")
            logs: list[str] = []
            pipeline = SyncPipeline(
                work_dir=tmp_path / "work",
                key_provider=DictKeyProvider({"*": "a" * 64}),
                custom_db_storage=db_storage,
            )
            report, _ = pipeline.sync_account(progress_cb=logs.append)
            self.assertEqual(report.decrypted_count, 3)
            self.assertEqual(len(logs), 4)
            self.assertEqual(pipeline.last_resolved_keys, {})  # demo DBs are plaintext


if __name__ == "__main__":
    unittest.main()
