"""Step 3: Safely copy WeChat databases and WAL/SHM sidecars into working cache."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Iterable

from .models import CopiedDatabase, DatabaseTarget


def _copy_file_safe(src: Path, dst: Path) -> None:
    """Copy a file to dst, falling back to binary stream copy if metadata copy fails."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copy2(src, dst)
    except OSError:
        with src.open("rb") as f_src, dst.open("wb") as f_dst:
            shutil.copyfileobj(f_src, f_dst, length=1024 * 1024)


def copy_database(target: DatabaseTarget, copy_root: Path) -> CopiedDatabase:
    """Copy one .db file along with -wal and -shm sidecar files if they exist."""
    dest_db = copy_root / target.wxid / Path(target.rel_path)
    _copy_file_safe(target.db_path, dest_db)

    wal_src = Path(f"{target.db_path}-wal")
    shm_src = Path(f"{target.db_path}-shm")
    wal_copied = False
    shm_copied = False

    if wal_src.exists() and wal_src.is_file():
        _copy_file_safe(wal_src, Path(f"{dest_db}-wal"))
        wal_copied = True

    if shm_src.exists() and shm_src.is_file():
        _copy_file_safe(shm_src, Path(f"{dest_db}-shm"))
        shm_copied = True

    return CopiedDatabase(
        target=target,
        copied_path=dest_db,
        wal_copied=wal_copied,
        shm_copied=shm_copied,
    )


def copy_databases(
    targets: Iterable[DatabaseTarget],
    copy_root: Path,
) -> list[CopiedDatabase]:
    """Copy all discovered DatabaseTargets into `copy_root`."""
    copied: list[CopiedDatabase] = []
    for target in targets:
        copied.append(copy_database(target, copy_root))
    return copied
