"""Step 4: Decrypt copied SQLCipher 4 databases into plaintext SQLite files."""

from __future__ import annotations

import shutil
import sqlite3
import string
from pathlib import Path
from typing import Optional

from .locator import SQLITE_HEADER
from .models import CopiedDatabase, DecryptedDatabase


class DecryptionError(RuntimeError):
    """Raised when a copied SQLCipher database cannot be decrypted."""


def _is_hex(value: str) -> bool:
    return bool(value) and all(ch in string.hexdigits for ch in value)


def build_sqlcipher_key_candidates(raw_key: str, salt_hex: str = "") -> list[str]:
    """Normalize user/plugin-supplied key into PRAGMA key literals to try."""
    cleaned = raw_key.strip()
    if not cleaned:
        return []

    if (cleaned.startswith("x'") or cleaned.startswith("X'")) and cleaned.endswith("'"):
        return [f'"{cleaned}"']

    if _is_hex(cleaned):
        lower = cleaned.lower()
        if len(lower) == 64:
            candidates = [f"\"x'{lower}'\""]
            if len(salt_hex) == 32 and _is_hex(salt_hex):
                candidates.append(f"\"x'{lower}{salt_hex.lower()}'\"")
            return candidates
        if len(lower) == 96:
            return [f"\"x'{lower}'\""]

    escaped = cleaned.replace("'", "''")
    return [f"'{escaped}'"]


def _is_plaintext_sqlite(db_path: Path) -> bool:
    try:
        with db_path.open("rb") as f:
            return f.read(16) == SQLITE_HEADER
    except OSError:
        return False


def _checkpoint_and_copy_plaintext(src_db: Path, dst_db: Path) -> None:
    """Copy a plaintext SQLite database and merge any WAL changes cleanly."""
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    if dst_db.exists():
        dst_db.unlink()

    wal_path = Path(f"{src_db}-wal")
    if wal_path.exists():
        conn = sqlite3.connect(str(src_db))
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            out_conn = sqlite3.connect(str(dst_db))
            try:
                conn.backup(out_conn)
            finally:
                out_conn.close()
        finally:
            conn.close()
    else:
        shutil.copy2(src_db, dst_db)


def decrypt_database(
    copied: CopiedDatabase,
    key: Optional[str],
    decrypted_root: Path,
) -> DecryptedDatabase:
    """Decrypt a copied database into `decrypted_root/<wxid>/<rel_path>`."""
    out_db = decrypted_root / copied.target.wxid / Path(copied.target.rel_path)
    out_db.parent.mkdir(parents=True, exist_ok=True)

    if copied.target.is_plaintext or _is_plaintext_sqlite(copied.copied_path):
        _checkpoint_and_copy_plaintext(copied.copied_path, out_db)
        return DecryptedDatabase(
            target=copied.target,
            decrypted_path=out_db,
            was_already_plaintext=True,
        )

    if not key:
        raise DecryptionError(f"Missing decryption key for {copied.target.rel_path}")

    try:
        from sqlcipher3 import dbapi2 as sqlcipher
    except ImportError as exc:
        raise DecryptionError(
            "sqlcipher3 is not installed. Run `pip install sqlcipher3` to decrypt encrypted databases."
        ) from exc

    key_candidates = build_sqlcipher_key_candidates(key, copied.target.salt_hex)
    if not key_candidates:
        raise DecryptionError(f"Empty key provided for {copied.target.rel_path}")

    last_error: Optional[Exception] = None
    for pragma_key in key_candidates:
        if out_db.exists():
            out_db.unlink()
        conn = sqlcipher.connect(str(copied.copied_path))
        try:
            cur = conn.cursor()
            cur.execute(f"PRAGMA key = {pragma_key};")
            cur.execute("PRAGMA cipher_page_size = 4096;")
            cur.execute("PRAGMA kdf_iter = 256000;")
            cur.execute("PRAGMA cipher_hmac_algorithm = HMAC_SHA512;")
            cur.execute("PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;")
            cur.execute("SELECT count(*) FROM sqlite_master;")
            cur.fetchone()

            out_escaped = str(out_db).replace("'", "''")
            cur.execute(f"ATTACH DATABASE '{out_escaped}' AS plaintext KEY '';")
            cur.execute("SELECT sqlcipher_export('plaintext');")
            cur.execute("DETACH DATABASE plaintext;")
            return DecryptedDatabase(
                target=copied.target,
                decrypted_path=out_db,
                was_already_plaintext=False,
            )
        except Exception as exc:
            last_error = exc
        finally:
            conn.close()

    raise DecryptionError(
        f"Failed to decrypt {copied.target.rel_path}: {last_error}"
    ) from last_error
